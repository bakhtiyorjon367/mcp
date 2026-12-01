"""The MCP endpoint, written by hand so every byte on the wire is visible.

One URL — POST /mcp (Streamable HTTP). The server is "dual-era":

  modern 2026-07-28  stateless. Every request carries its protocol version and client capabilities in
                     params._meta, plus the headers MCP-Protocol-Version / Mcp-Method / Mcp-Name.
                     No initialize, no Mcp-Session-Id. Results carry resultType (+ ttlMs/cacheScope).
  legacy ≤2025-11-25 initialize handshake → the server mints an Mcp-Session-Id (kept in memory) that
                     the client sends on every later request.

Authorization (this endpoint is an OAuth 2.1 *resource server*):
  lazy   (default)  connect, tools/list and whoami work without a token; list_files / read_file answer
                    HTTP 401 + WWW-Authenticate → Claude shows a "Connect" card → sign-in popup → retry.
  always            every request needs a valid token (Claude asks you to sign in when you connect).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from dataclasses import dataclass

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from .config import (ALL_PROTOCOL_VERSIONS, LEGACY_PROTOCOL_VERSIONS, MODERN_PROTOCOL_VERSIONS, SCOPE_FILES_READ,
                     config)
from .db import user_ref
from .deps import load_user, origin_of, rt, settings_now, token_revocation
from .events import app_names, check, lab, stored, token_checks
from .files import find_file, list_files, read_text
from .store import LegacyMcpSession, short_session_id
from .tokens import inspect_token

router = APIRouter()
log = logging.getLogger("lab.mcp")

META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"
META_CLIENT_CAPS = "io.modelcontextprotocol/clientCapabilities"
META_SERVER_INFO = "io.modelcontextprotocol/serverInfo"

SERVER_INFO = {"name": "chuncheon-files", "title": "MCP Auth Lab · chuncheon.uz", "version": "1.0.0"}
INSTRUCTIONS = (
    "This server holds the .txt and .md files the user uploaded at chuncheon.uz. Call list_files to see them "
    "and read_file to read one by id or name; large files come back in pages (use offset to continue). "
    "whoami explains what the server knows about the current caller and works without signing in."
)
READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
TOOLS = [
    {
        "name": "whoami",
        "title": "Who am I?",
        "description": "Show what this MCP server knows about the caller: whether an access token was sent and its "
                       "decoded claims, which client and protocol version is talking, and where the request came "
                       "from. Works without signing in.",
        "inputSchema": {"type": "object", "additionalProperties": False},
        "annotations": {"title": "Who am I?", **READ_ONLY},
    },
    {
        "name": "list_files",
        "title": "List my files",
        "description": "List the .txt and .md files the signed-in user uploaded to chuncheon.uz (id, name, size, "
                       "characters, upload time). Requires the user to sign in.",
        "inputSchema": {"type": "object", "additionalProperties": False},
        "annotations": {"title": "List my files", **READ_ONLY},
    },
    {
        "name": "read_file",
        "title": "Read a file",
        "description": "Read one of the signed-in user's files by id or exact name. Large files are returned in "
                       "pages: pass offset (a character position) to continue where the previous page ended. "
                       "Requires the user to sign in.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string", "description": "File id from list_files, or the exact file name"},
                "offset": {"type": "integer", "minimum": 0, "default": 0,
                           "description": "Character offset to start reading from"},
                "max_chars": {"type": "integer", "minimum": 1, "maximum": 100000, "default": 30000,
                              "description": "Maximum number of characters to return (≤ 100000)"},
            },
            "required": ["file"],
            "additionalProperties": False,
        },
        "annotations": {"title": "Read a file", **READ_ONLY},
    },
]
PROTECTED_TOOLS = {"list_files", "read_file"}


@dataclass
class Caller:
    auth: str                    # none | valid | invalid
    inspection: dict | None
    claims: dict
    user: dict | None
    auth_method: str | None
    client_info: dict | None
    era: str = "legacy"
    protocol_version: str | None = None
    session_id: str | None = None
    origin: dict | None = None


# ---------------------------------------------------------------- helpers

def rpc_result(rid, result: dict, headers: dict | None = None) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": result}, headers=headers)


def rpc_error(rid, code: int, message: str, status: int = 200, data=None) -> JSONResponse:
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    body = {"jsonrpc": "2.0", "error": err}
    if rid is not None:
        body["id"] = rid
    return JSONResponse(body, status_code=status)


def challenge(status: int, error: str, description: str) -> JSONResponse:
    prm = f"{config.public_base_url}/.well-known/oauth-protected-resource/mcp"
    header = (f'Bearer error="{error}", error_description="{description}", '
              f'resource_metadata="{prm}", scope="{SCOPE_FILES_READ}"')
    return JSONResponse({"error": error, "error_description": description}, status_code=status,
                        headers={"WWW-Authenticate": header})


def decode_header_value(value: str | None) -> str | None:
    if value and value.startswith("=?base64?") and value.endswith("?="):
        try:
            return base64.b64decode(value[9:-2]).decode()
        except Exception:
            return None
    return value


def modern_meta(result: dict, cacheable: bool = False, ttl_ms: int = 300_000) -> dict:
    out = {"resultType": "complete", **result, "_meta": {META_SERVER_INFO: SERVER_INFO}}
    if cacheable:
        out.update(ttlMs=ttl_ms, cacheScope="public")
    return out


async def authenticate(request: Request) -> tuple[str, dict | None, dict, dict | None]:
    """→ (auth status, token inspection, claims, user). Uses the same decoder as everything else."""
    runtime = rt()
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        return "none", None, {}, None
    raw = header[7:].strip()
    info = inspect_token(raw, runtime.keys, config, expected_audience=config.mcp_resource, expected_typ="at+jwt")
    claims = info.get("claims") or {}
    revoked = token_revocation(claims) if info["valid"] else None
    if revoked:
        info = {**info, "valid": False, "error": revoked[0],
                "checks": info["checks"] + [{"name": "revocation", "ok": False, "detail": revoked[1]}]}
    elif info["valid"]:
        info = {**info, "checks": info["checks"] + [
            {"name": "revocation", "ok": True, "detail": "not revoked — its jti and sign-in session aren't on the deny list"}]}
    if not info["valid"]:
        return "invalid", info, claims, None
    user = await load_user(claims.get("sub"))
    if not user:
        return "invalid", {**info, "valid": False, "error": "unknown_user", "checks": info["checks"] + [
            {"name": "user", "ok": False, "detail": f"sub {claims.get('sub')} is not a user any more"}]}, claims, None
    return "valid", {**info, "checks": info["checks"] + [
        {"name": "user", "ok": True, "detail": f"sub {claims.get('sub')} → {user['username']}"}]}, claims, user


# ---------------------------------------------------------------- tools

async def run_tool(name: str, args: dict, caller: Caller) -> tuple[dict, str]:
    """Returns (CallToolResult without resultType, short summary)."""
    db = rt().db

    def text_result(text: str, is_error: bool = False) -> dict:
        return {"content": [{"type": "text", "text": text}], "isError": is_error}

    if name == "whoami":
        exp = caller.claims.get("exp")
        info = {
            "authenticated": caller.auth == "valid",
            "user": ({"username": caller.user["username"], "name": caller.user.get("name"),
                      "email": caller.user.get("email"), "role": caller.user.get("role"),
                      "signed_in_with": caller.auth_method} if caller.user else None),
            "access_token": ({k: caller.claims.get(k) for k in
                              ("iss", "aud", "sub", "client_id", "scope", "amr", "idp", "sid", "jti")}
                             | {"expires_in_seconds": int(exp - time.time()) if exp else None}
                             if caller.auth == "valid" else None),
            "token_checks": [f"{'✓' if c['ok'] else '✗'} {c['name']}: {c['detail']}"
                             for c in (caller.inspection or {}).get("checks", [])],
            "client": {"clientInfo": caller.client_info, "protocol_era": caller.era,
                       "protocol_version": caller.protocol_version,
                       "mcp_session_id": short_session_id(caller.session_id) if caller.session_id else None},
            "request_origin": {k: (caller.origin or {}).get(k) for k in ("label", "ip", "user_agent")},
            "note": ("You are signed in: every MCP request carries 'Authorization: Bearer <JWT>' and this server "
                     "verifies its signature, audience and expiry locally."
                     if caller.auth == "valid" else
                     "Anonymous: no access token was sent. Calling list_files will make the server answer 401"
                     + (", which makes Claude show a Connect button and open the sign-in popup."
                        if app_names((caller.origin or {}).get("kind"))[0] == "Claude" else
                        " — the app has to sign in before it can use the file tools.")),
        }
        return text_result(json.dumps(info, indent=2, ensure_ascii=False)), \
            f"whoami → {'signed in as ' + caller.user['username'] if caller.user else 'anonymous'}"

    owner_id = str(caller.user["_id"])
    if name == "list_files":
        files = await list_files(db, owner_id)
        if not files:
            return text_result(f"{caller.user['username']} has no files yet. Upload .txt or .md files at "
                               f"{config.public_base_url} (click the MCP server icon)."), "list_files → 0 files"
        lines = [f"{len(files)} file(s) for {caller.user['username']}:"]
        for f in files:
            lines.append(f"- {f['name']} — id {f['id']}, {f['size']:,} bytes, {f['chars']:,} chars, "
                         f"uploaded {f['uploaded_at'][:16].replace('T', ' ')} UTC")
        lines.append("Use read_file with an id or exact name to read one.")
        return text_result("\n".join(lines)), f"list_files → {len(files)} files"

    if name == "read_file":
        ref = args.get("file")
        offset, max_chars = args.get("offset", 0), args.get("max_chars", 30000)
        if not isinstance(ref, str) or not ref.strip():
            return text_result("Argument 'file' (an id or exact file name) is required.", True), "read_file → bad args"
        if not isinstance(offset, int) or offset < 0 or not isinstance(max_chars, int) or not 1 <= max_chars <= 100000:
            return text_result("offset must be an integer ≥ 0 and max_chars an integer between 1 and 100000.", True), \
                "read_file → bad args"
        doc = await find_file(db, owner_id, ref)
        if not doc:
            return text_result(f"No file {ref!r} for {caller.user['username']}. Call list_files to see the "
                               f"available names and ids.", True), "read_file → not found"
        text = await read_text(db, doc)
        total = len(text)
        if offset > total:
            return text_result(f"offset {offset:,} is past the end of the file ({total:,} chars).", True), \
                "read_file → offset past end"
        end = min(total, offset + max_chars)
        more = (f" — {total - end:,} chars remain; call read_file again with offset={end}" if end < total
                else " — end of file")
        header = f"[{doc['filename']}] characters {offset:,}–{end:,} of {total:,}{more}"
        return text_result(f"{header}\n\n{text[offset:end]}"), f"read_file {doc['filename']} → {end - offset:,} chars"

    raise KeyError(name)


# ---------------------------------------------------------------- legacy session ids

SESSION_RESTORE_WINDOW = 24 * 3600   # older session ids are not rebuilt after a restart
HEX = set("0123456789abcdef")


def _session_mac(head: str) -> str:
    key = rt().keys.derived_secret("mcp-session-id")
    return hmac.new(key, head.encode(), hashlib.sha256).hexdigest()[:12]


def new_session_id() -> str:
    """32 lowercase hex characters: creation minute (8) + random (12) + HMAC of both (12).

    The same shape as a UUID's hex form, which every client carries intact — Gemini could not bring a longer
    id (with dots) back after its sign-in step. Sessions live in memory; the HMAC lets a restarted server
    recognise its own ids and rebuild the session instead of answering 404 (which made every client
    re-initialize after each deploy). The id grants nothing: every request is still checked by its token."""
    head = f"{int(time.time() // 60):08x}{secrets.token_hex(6)}"
    return head + _session_mac(head)


def signed_session_created_at(session_id: str) -> float | None:
    """When this server issued `session_id` (signature checked, under 24 h old), else None."""
    if len(session_id) != 32 or not set(session_id) <= HEX:
        return None
    head, mac = session_id[:20], session_id[20:]
    if not hmac.compare_digest(mac, _session_mac(head)):
        return None
    created = int(head[:8], 16) * 60
    return created if time.time() - created <= SESSION_RESTORE_WINDOW else None


def _what_is_wrong_with(session_id: str) -> str:
    """For an unknown id: did the client cut it short or change its case? (Evidence instead of guesses.)"""
    issued = rt().mem.mcp_sessions
    if any(known.startswith(session_id) for known in issued):
        return f" — it is the first {len(session_id)} characters of a session this server issued: the client cut it short"
    if any(known.lower() == session_id.lower() for known in issued):
        return " — it matches an issued session except for upper/lower case: the client changed it"
    return ""


def restore_session(session_id: str, request: Request, ann: dict) -> LegacyMcpSession | None:
    """A session id that isn't in memory: rebuild it if this server signed it (it restarted), else None → 404."""
    mem = rt().mem
    if session_id in mem.ended_mcp_sessions:
        check(ann, "Mcp-Session-Id", False, "this session was ended (DELETE or a revoked connection) → 404")
        return None
    created = signed_session_created_at(session_id)
    if created is None:
        problem = _what_is_wrong_with(session_id)
        check(ann, "Mcp-Session-Id", False, f"unknown ({len(session_id)} characters){problem} → 404: the client starts "
              f"over with initialize")
        log.warning("unknown Mcp-Session-Id from %s: %d chars%s", origin_of(request)["label"], len(session_id), problem)
        return None
    header_version = request.headers.get("mcp-protocol-version")
    version = header_version if header_version in LEGACY_PROTOCOL_VERSIONS else LEGACY_PROTOCOL_VERSIONS[0]
    session = LegacyMcpSession(id=session_id, protocol_version=version, client_info=None, capabilities=None,
                               created_at=float(created), origin_label=origin_of(request)["label"], last_seen=time.time())
    mem.mcp_sessions[session_id] = session
    check(ann, "Mcp-Session-Id", True, "not in memory (the server restarted), but signed by this server "
          "→ session rebuilt, no 404")
    stored(ann, "MCP session", f"{short_session_id(session_id)} rebuilt in server memory (protocol {version})")
    return session


# ---------------------------------------------------------------- endpoint

def _allowed_origin(origin: str) -> bool:
    origin = origin.rstrip("/")
    return origin == config.public_base_url or origin in config.mcp_allowed_origins


@router.post("/mcp")
@router.post("/mcp/")
async def mcp_post(request: Request):
    ann = lab(request)
    ann["kind"] = "mcp"
    origin_header = request.headers.get("origin")
    if origin_header and not _allowed_origin(origin_header):
        ann.update(step="mcp.forbidden_origin", title="Blocked browser Origin",
                   notes=[f"Origin {origin_header} is not allowed (DNS-rebinding protection required by the MCP spec)."])
        return rpc_error(None, -32600, f"Origin {origin_header} is not allowed", status=403)

    body = await request.body()
    try:
        message = json.loads(body)
    except Exception:
        auth, inspection, claims, user = await authenticate(request)
        if auth != "valid":
            # Anonymous and unparseable: say how to sign in before anything else. ChatGPT probes a URL exactly
            # like this — an empty POST without a token — and stops at a 400.
            app, _ = app_names(origin_of(request)["kind"])
            probe = not body.strip()
            if inspection:
                token_checks(ann, inspection)
            check(ann, "access token", False, ("rejected" if auth == "invalid" else "none")
                  + (" — an empty POST asks whether sign-in is needed" if probe else "")
                  + " → 401 + WWW-Authenticate")
            ann.update(step="mcp.auth_probe" if probe else "mcp.parse_error", auth=auth, token=inspection,
                       title="Empty POST without a token (sign-in probe)" if probe else "Unparseable body without a token",
                       summary=f"401 · {app} asked whether this endpoint needs sign-in → yes, here's where",
                       notes=[
                           f"{app} sent {'an empty POST' if probe else 'a body that is not JSON'} without a token — the way "
                           "clients ask whether a URL needs OAuth.",
                           "Answer: 401 + WWW-Authenticate pointing at the resource metadata and scope files:read. "
                           "(A 400 Parse error here made ChatGPT give up before signing in.)",
                           "Valid JSON-RPC without a token still works in lazy mode: initialize, tools/list, whoami.",
                       ])
            return challenge(401, "invalid_token", "Sign in to use this MCP server")
        ann.update(step="mcp.parse_error", title="Unparseable body", auth=auth, token=inspection)
        return rpc_error(None, -32700, "Parse error", status=400)
    if isinstance(message, list):
        ann.update(step="mcp.batch", title=f"JSON-RPC batch of {len(message)}",
                   notes=["Batches existed only in protocol 2025-03-26 and are not supported here."])
        return rpc_error(None, -32600, "JSON-RPC batches are not supported", status=400)
    if not isinstance(message, dict):
        return rpc_error(None, -32600, "Invalid Request", status=400)

    method = message.get("method")
    rid = message.get("id")
    is_request = method is not None and "id" in message
    params = message.get("params") if isinstance(message.get("params"), dict) else {}
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    modern_version = meta.get(META_VERSION)
    tool_name = params.get("name") if method == "tools/call" else None
    ann.update(mcp_method=method, tool_name=tool_name, step=f"mcp.{method}" if method else "mcp.client_response",
               title=f"{method} · {tool_name}" if tool_name else (method or "JSON-RPC response from client"))

    session_id = request.headers.get("mcp-session-id")
    session = None
    if session_id and not modern_version:
        session = rt().mem.mcp_sessions.get(session_id)
        if session:
            check(ann, "Mcp-Session-Id", True, f"{short_session_id(session_id)} — issued by this server at initialize "
                  f"(protocol {session.protocol_version})")
        else:
            session = restore_session(session_id, request, ann)
    client_info = meta.get(META_CLIENT_INFO) or (params.get("clientInfo") if method == "initialize" else None) \
        or (session.client_info if session else None)
    ann["client_info"] = client_info

    # ---- 1. authentication (lazy or always)
    auth, inspection, claims, user = await authenticate(request)
    auth_method = "google" if "fed" in (claims.get("amr") or []) else ("password" if user else None)
    ann.update(auth=auth, token=inspection, user=user_ref(user, auth_method), client_id=claims.get("client_id"))
    mode = settings_now()["mcp_auth_mode"]
    needs_auth = mode == "always" or (method == "tools/call" and tool_name in PROTECTED_TOOLS)
    app, _ = app_names(origin_of(request)["kind"])
    what = tool_name or method or "this message"
    if inspection:
        token_checks(ann, inspection)
    if auth == "invalid":
        check(ann, "access token", False, f"rejected ({(inspection or {}).get('error') or 'invalid'}) → 401 + WWW-Authenticate")
    elif auth == "none":
        check(ann, "access token", False if needs_auth else None,
              f"none, but {what} needs the user's account → 401 + WWW-Authenticate" if needs_auth
              else f"none — {what} works without one ({mode} mode)")
    if auth == "invalid":
        reason = (inspection or {}).get("error") or "invalid"
        ann.update(summary=f"401 · token rejected ({reason})", notes=[
            f"A bearer token was sent but failed the '{reason}' check → 401. {app} should refresh the token "
            "(or ask the user to reconnect) and retry.",
        ])
        return challenge(401, "invalid_token", f"The access token was rejected: {reason}")
    if needs_auth and auth == "none":
        why = "this tool needs the user's account" if mode == "lazy" else "this server requires sign-in for every request"
        ann.update(summary=f"401 · sign-in required · {tool_name or method}", notes=[
            f"No Authorization header and {why} → HTTP 401 with a WWW-Authenticate challenge.",
            "The challenge points at /.well-known/oauth-protected-resource/mcp and asks for scope files:read.",
            *(["Claude now shows a Connect card; after the sign-in popup it retries this exact call with a token."
               if mode == "lazy" else "Claude now starts OAuth discovery and opens the sign-in popup.",
               "A 200 with isError:true would NOT trigger Claude's sign-in — only a transport-level 401 does."]
              if app == "Claude" else
              ["Gemini doesn't open a sign-in popup from the chat: it reports the tool as not authorized "
               "(TOOL_AUTHORIZATION_STATUS_NOT_SET) and you connect the app in Gemini's settings, then it retries."]
              if app == "Gemini" else
              [f"{app} has to follow the challenge (OAuth discovery → sign-in) before it can retry this call."]),
        ])
        return challenge(401, "invalid_token", "Authentication required for this tool")
    if needs_auth and auth == "valid":
        check(ann, "scope", SCOPE_FILES_READ in str(claims.get("scope", "")).split(),
              f"token scope {claims.get('scope')!r} — {what} needs {SCOPE_FILES_READ}")
    if needs_auth and SCOPE_FILES_READ not in str(claims.get("scope", "")).split():
        ann.update(summary="403 · insufficient_scope", notes=["Token is valid but lacks files:read → 403 step-up challenge."])
        return challenge(403, "insufficient_scope", "This tool needs the files:read scope")

    caller = Caller(auth=auth, inspection=inspection, claims=claims, user=user, auth_method=auth_method,
                    client_info=client_info, origin=origin_of(request, client_info))

    # ---- 2. which protocol era?
    if method == "initialize":
        return legacy_initialize(request, message, params, caller, ann)
    if modern_version is not None:
        return await modern_request(request, message, method, params, meta, modern_version, caller, ann)
    return await legacy_request(request, message, method, params, session_id, session, caller, ann)


def legacy_initialize(request: Request, message: dict, params: dict, caller: Caller, ann: dict) -> JSONResponse:
    requested = params.get("protocolVersion")
    negotiated = requested if requested in LEGACY_PROTOCOL_VERSIONS else LEGACY_PROTOCOL_VERSIONS[0]
    now = time.time()
    session = LegacyMcpSession(id=new_session_id(), protocol_version=negotiated, client_info=params.get("clientInfo"),
                               capabilities=params.get("capabilities"), created_at=now, last_seen=now, requests=1,
                               origin_label=(caller.origin or {}).get("label", ""),
                               user_id=str(caller.user["_id"]) if caller.user else None,
                               username=caller.user["username"] if caller.user else None)
    rt().mem.mcp_sessions[session.id] = session
    stored(ann, "MCP session", f"{short_session_id(session.id)} in server memory · protocol {negotiated} · "
           "signed, so a restarted server can rebuild it")
    name = (params.get("clientInfo") or {}).get("name", "client")
    ann.update(era="legacy", protocol_version=negotiated,
               summary=f"200 · {name} · protocol {negotiated} · session {short_session_id(session.id)}", notes=[
        f"Legacy handshake: {name} asked for protocol {requested}; the server answered {negotiated}.",
        f"The server minted Mcp-Session-Id {short_session_id(session.id)} — kept in memory, and signed so a restarted "
        "server can rebuild it instead of answering 404.",
        "Next the client sends notifications/initialized, then tools/list. (Protocol 2026-07-28 drops all of this.)",
        "No token needed here in lazy mode." if caller.auth == "none" else f"Token present: {caller.user['username']}.",
    ])
    result = {"protocolVersion": negotiated, "capabilities": {"tools": {"listChanged": False}},
              "serverInfo": SERVER_INFO, "instructions": INSTRUCTIONS}
    return rpc_result(message.get("id"), result, headers={"Mcp-Session-Id": session.id})


async def legacy_request(request: Request, message: dict, method, params: dict, session_id: str | None,
                         session: LegacyMcpSession | None, caller: Caller, ann: dict):
    rid = message.get("id")
    is_request = method is not None and "id" in message
    ann["era"] = "legacy"
    header_version = request.headers.get("mcp-protocol-version")
    if session_id and not session:
        ann.update(summary="404 · unknown Mcp-Session-Id", notes=[
            "This Mcp-Session-Id is unknown: not issued by this server, older than 24 h, or ended with DELETE.",
            "Per the 2025 spec the client must start over with initialize.",
        ])
        return rpc_error(rid, -32001, "Session not found — send initialize again", status=404)
    if not session:
        if header_version in MODERN_PROTOCOL_VERSIONS:
            ann.update(era="modern", protocol_version=header_version,
                       notes=["Modern header but no _meta.protocolVersion in the body → malformed request."])
            return rpc_error(rid, -32602, f"Missing params._meta['{META_VERSION}']", status=400)
        ann.update(summary="400 · no session", notes=["Legacy request without Mcp-Session-Id: initialize first."])
        return rpc_error(rid, -32600, "Bad Request: missing Mcp-Session-Id (call initialize first)", status=400)

    if session.user_id and caller.user and session.user_id != str(caller.user["_id"]):
        check(ann, "session owner", False, f"session of {session.username}, token of {caller.user['username']} → 404")
        ann["notes"] = ["Session belongs to a different user than this token → treated as unknown."]
        return rpc_error(rid, -32001, "Session not found", status=404)
    if caller.user and not session.user_id:
        session.user_id, session.username = str(caller.user["_id"]), caller.user["username"]
    session.requests += 1
    session.last_seen = time.time()
    caller.era, caller.protocol_version, caller.session_id = "legacy", session.protocol_version, session.id
    ann["protocol_version"] = session.protocol_version
    if header_version and header_version not in LEGACY_PROTOCOL_VERSIONS:
        return rpc_error(rid, -32600, f"Unsupported MCP-Protocol-Version {header_version}", status=400)

    if not is_request:
        ann.update(summary=f"202 · {method or 'response'}", notes=[
            "Notification (no id) → 202 Accepted with an empty body." if method else
            "The client sent a JSON-RPC response; this server never sends requests, so it is ignored."])
        return Response(status_code=202)

    ann.setdefault("notes", []).append(f"Legacy request inside session {short_session_id(session.id)} (protocol {session.protocol_version}).")
    if method == "ping":
        return rpc_result(rid, {})
    if method == "tools/list":
        ann["summary"] = f"200 · {len(TOOLS)} tools · {caller.user['username'] if caller.user else 'anonymous'}"
        ann["notes"].append(f"{app_names((caller.origin or {}).get('kind'))[0]} turns these tool definitions into "
                            "the tool list the model sees.")
        return rpc_result(rid, {"tools": TOOLS})
    if method == "tools/call":
        return await _tools_call(rid, params, caller, ann, modern=False)
    if method in ("resources/list", "resources/templates/list", "prompts/list"):
        key = {"resources/list": "resources", "resources/templates/list": "resourceTemplates", "prompts/list": "prompts"}[method]
        return rpc_result(rid, {key: []})
    if method == "logging/setLevel":
        return rpc_result(rid, {})
    return rpc_error(rid, -32601, f"Method not found: {method}")


async def modern_request(request: Request, message: dict, method, params: dict, meta: dict, version, caller: Caller,
                         ann: dict):
    rid = message.get("id")
    is_request = method is not None and "id" in message
    ann.update(era="modern", protocol_version=str(version))
    caller.era, caller.protocol_version = "modern", str(version)
    if version not in MODERN_PROTOCOL_VERSIONS:
        ann["notes"] = [f"Requested {version!r} per-request, which this server does not speak in stateless mode."]
        return rpc_error(rid, -32022, "Unsupported protocol version", status=400,
                         data={"supported": ALL_PROTOCOL_VERSIONS, "requested": version})
    mismatches = []
    if request.headers.get("mcp-protocol-version") != version:
        mismatches.append(f"MCP-Protocol-Version header {request.headers.get('mcp-protocol-version')!r} ≠ _meta {version!r}")
    if is_request and request.headers.get("mcp-method") != method:
        mismatches.append(f"Mcp-Method header {request.headers.get('mcp-method')!r} ≠ body method {method!r}")
    if method in ("tools/call", "prompts/get", "resources/read"):
        body_name = params.get("uri") if method == "resources/read" else params.get("name")
        header_name = decode_header_value(request.headers.get("mcp-name"))
        if header_name != body_name:
            mismatches.append(f"Mcp-Name header {header_name!r} ≠ body {body_name!r}")
    if mismatches:
        ann["notes"] = ["Header/body mismatch → -32020 (intermediaries route on headers, so they must agree)."] + mismatches
        return rpc_error(rid, -32020, "Header mismatch: " + "; ".join(mismatches), status=400)
    if META_CLIENT_CAPS not in meta:
        return rpc_error(rid, -32602, f"Missing params._meta['{META_CLIENT_CAPS}']", status=400)
    if not is_request:
        return Response(status_code=202)

    ann["notes"] = [f"Stateless {version} request: protocol version, clientInfo and capabilities travel inside "
                    "params._meta on every call — no initialize, no Mcp-Session-Id.",
                    "Mirrored headers (MCP-Protocol-Version, Mcp-Method, Mcp-Name) were checked against the body ✓"]
    if request.headers.get("mcp-session-id"):
        ann["notes"].append("An Mcp-Session-Id header was sent and ignored (sessions don't exist in this protocol).")
    if method == "server/discover":
        ann["summary"] = f"200 · supports {', '.join(ALL_PROTOCOL_VERSIONS)}"
        return rpc_result(rid, modern_meta({"supportedVersions": ALL_PROTOCOL_VERSIONS,
                                            "capabilities": {"tools": {"listChanged": False}},
                                            "instructions": INSTRUCTIONS}, cacheable=True, ttl_ms=3_600_000))
    if method == "tools/list":
        ann["summary"] = f"200 · {len(TOOLS)} tools · {caller.user['username'] if caller.user else 'anonymous'}"
        return rpc_result(rid, modern_meta({"tools": TOOLS}, cacheable=True))
    if method == "tools/call":
        return await _tools_call(rid, params, caller, ann, modern=True)
    ann["notes"].append(f"{method} is not implemented → 404 with JSON-RPC -32601.")
    return rpc_error(rid, -32601, f"Method not found: {method}", status=404)


async def _tools_call(rid, params: dict, caller: Caller, ann: dict, modern: bool):
    name = params.get("name")
    args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
    if name not in {t["name"] for t in TOOLS}:
        return rpc_error(rid, -32602, f"Unknown tool: {name}", status=200)
    result, summary = await run_tool(name, args, caller)
    chars = sum(len(c.get("text", "")) for c in result["content"])
    ann["summary"] = f"200 · {caller.user['username'] if caller.user else 'anonymous'} · {summary}"
    app, cloud = app_names((caller.origin or {}).get("kind"))
    ann.setdefault("notes", []).append(
        f"Tool result: {chars:,} characters of text go back to {cloud}, where the model reads them"
        + (" (claude.ai keeps tool results under ~150,000 characters)." if app == "Claude" else "."))
    return rpc_result(rid, modern_meta(result) if modern else result)


@router.get("/mcp")
@router.get("/mcp/")
async def mcp_get(request: Request):
    method = request.headers.get("mcp-method")
    if method or "json" in request.headers.get("content-type", ""):
        # POST-only headers on a body-less GET: a POST that went through a 301/302 and came back as a GET.
        app, _ = app_names(origin_of(request)["kind"])
        sent = ", ".join(f"{h}: {request.headers[h]}" for h in ("mcp-method", "mcp-protocol-version", "content-type")
                         if h in request.headers)
        lab(request).update(
            kind="mcp", step="mcp.redirected_post", mcp_method=method,
            title=f"GET /mcp · a POST{f' ({method})' if method else ''} that lost its body in a redirect",
            summary=f"405 · {app}'s server URL redirects — it must be exactly {config.mcp_resource}",
            notes=[
                f"This GET carries POST-only headers ({sent}) but no body. The client POSTed to a URL that answered "
                "with a redirect, and HTTP clients turn a redirected POST into a GET — the JSON-RPC message is lost.",
                f"http:// and www. addresses are redirected to {config.public_base_url}, so the connector's URL must be "
                f"exactly {config.mcp_resource}.",
            ])
        return Response(status_code=405, headers={"Allow": "POST, DELETE"})
    lab(request).update(kind="mcp", step="mcp.http_get", title="GET /mcp (no standalone SSE stream)", notes=[
        "Legacy clients may open a GET stream for server-initiated messages; this server has none → 405.",
        "Protocol 2026-07-28 removed the GET endpoint entirely (subscriptions/listen replaces it).",
    ])
    return Response(status_code=405, headers={"Allow": "POST, DELETE"})


@router.delete("/mcp")
@router.delete("/mcp/")
async def mcp_delete(request: Request):
    ann = lab(request)
    ann.update(kind="mcp", step="mcp.http_delete", title="DELETE /mcp (end legacy session)")
    session_id = request.headers.get("mcp-session-id")
    if not session_id:
        return Response(status_code=405, headers={"Allow": "POST"})
    mem = rt().mem
    session = mem.mcp_sessions.pop(session_id, None)
    known = session is not None or (session_id not in mem.ended_mcp_sessions and signed_session_created_at(session_id) is not None)
    if known:
        mem.ended_mcp_sessions[session_id] = time.time()   # ended stays ended: never rebuilt from its signature
        stored(ann, "MCP session", f"{short_session_id(session_id)} ended — the client starts a new one with initialize")
    ann["notes"] = [f"Legacy session {short_session_id(session_id)} {'ended' if known else 'was not found'}."]
    return Response(status_code=200 if known else 404)
