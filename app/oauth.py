"""The OAuth 2.1 authorization server (this app plays both roles: AS and MCP resource server).

Discovery  : /.well-known/oauth-protected-resource[/mcp]   (RFC 9728, describes the MCP resource)
             /.well-known/oauth-authorization-server        (RFC 8414)
             /.well-known/openid-configuration              (OIDC Discovery — same document)
             /.well-known/jwks.json                         (public key that verifies our tokens)
Clients    : POST /register (Dynamic Client Registration, RFC 7591)  — or —
             Client ID Metadata Documents: client_id is an https URL we fetch at /authorize
Sign-in    : GET /authorize → login page (password or Google) → consent page → 302 back to the app (Claude, ChatGPT…)
Tokens     : POST /token (authorization_code + PKCE, refresh_token with rotation), POST /revoke, GET /userinfo
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import socket
import time
from datetime import timedelta
from urllib.parse import unquote, urlencode, urlsplit

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from .config import ROOT, SCOPE_DESCRIPTIONS, SCOPE_FILES_READ, config
from .db import user_ref, utcnow, verify_password
from .deps import SESSION_COOKIE, browser_session, load_user, origin_of, rt, settings_now, token_revocation
from .events import CLOUD_KINDS, app_names, iso, lab, redact_headers, shrink
from .store import AuthCode, BrowserSession, OAuthFlow
from .tokens import (canonical_resource, inspect_token, issue_access_token, issue_id_token, issue_session_token,
                     new_id, pkce_s256, redact_secret)

router = APIRouter()
templates = Jinja2Templates(directory=str(ROOT / "app" / "templates"))

SUPPORTED_SCOPES = ["files:read", "openid", "profile", "email", "offline_access"]
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
CSRF_COOKIE = "lab_csrf"
_csrf_key = secrets.token_bytes(32)   # in memory: a restart invalidates half-finished forms


# ================================================================ discovery documents

def protected_resource_metadata() -> dict:
    return {
        "resource": config.mcp_resource,
        "authorization_servers": [config.issuer],
        "scopes_supported": [SCOPE_FILES_READ],
        "bearer_methods_supported": ["header"],
        "resource_name": "MCP Auth Lab (chuncheon.uz)",
        "resource_documentation": f"{config.public_base_url}/",
    }


def authorization_server_metadata() -> dict:
    base = config.public_base_url
    md = {
        "issuer": config.issuer,
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/token",
        "registration_endpoint": f"{base}/register",
        "revocation_endpoint": f"{base}/revoke",
        "userinfo_endpoint": f"{base}/userinfo",
        "jwks_uri": f"{base}/.well-known/jwks.json",
        "scopes_supported": SUPPORTED_SCOPES,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": True,
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "name",
                             "preferred_username", "email", "amr", "idp", "role"],
        "service_documentation": f"{base}/",
    }
    if settings_now()["client_registration"] == "cimd_and_dcr":
        md["client_id_metadata_document_supported"] = True
    return md


@router.get("/.well-known/oauth-protected-resource")
@router.get("/.well-known/oauth-protected-resource/mcp")
async def prm(request: Request):
    app, _ = app_names(origin_of(request)["kind"])
    notes = [
        f"{app} found this document through the WWW-Authenticate header of a 401, or by probing the well-known path.",
        f"authorization_servers[0] tells {app} which OAuth server issues tokens for this MCP endpoint.",
    ]
    if app == "Claude":
        notes.append("Claude only uses the first entry and caches this document for ~5 minutes per server URL.")
    if not request.url.path.endswith("/mcp"):
        notes.append(f"Root form (no /mcp suffix): clients fetch it when they were given {config.public_base_url} instead of "
                     f"{config.mcp_resource}, or as a fallback. Either way, resource names the MCP endpoint: {config.mcp_resource}.")
    lab(request).update(title="Protected Resource Metadata (RFC 9728)", notes=notes)
    return JSONResponse(protected_resource_metadata())


@router.get("/.well-known/oauth-authorization-server")
@router.get("/.well-known/openid-configuration")
async def as_metadata(request: Request):
    md = authorization_server_metadata()
    app, _ = app_names(origin_of(request)["kind"])
    flavour = "OpenID Connect Discovery" if request.url.path.endswith("openid-configuration") else "RFC 8414"
    notes = [f"Authorization Server Metadata ({flavour}): where to send the user, where to get tokens, what is supported."]
    if md.get("client_id_metadata_document_supported"):
        notes.append(f"client_id_metadata_document_supported: true + 'none' auth → {app} can identify itself with an "
                     "https client_id URL (CIMD) instead of calling /register.")
    else:
        notes.append(f"No CIMD advertised → {app} falls back to Dynamic Client Registration (POST /register).")
    lab(request).update(title=f"Authorization Server Metadata · {flavour}", notes=notes)
    return JSONResponse(md)


@router.get("/.well-known/jwks.json")
async def jwks(request: Request):
    lab(request).update(title="JWKS — public key for verifying our tokens", notes=[
        "Anyone can verify a token this server signed by checking its RS256 signature against this key (matched by kid).",
        "The MCP endpoint does the same check locally — no network call per request.",
    ])
    return JSONResponse(rt().keys.jwks())


# ================================================================ client registration

def _is_loopback_http(uri: str) -> bool:
    parts = urlsplit(uri)
    return parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1", "::1")


def _valid_redirect_uri(uri: str) -> bool:
    parts = urlsplit(uri)
    if parts.fragment or not parts.scheme or not parts.netloc:
        return False
    return parts.scheme == "https" or _is_loopback_http(uri)


def redirect_matches(requested: str, registered: list[str]) -> bool:
    for reg in registered:
        if requested == reg:
            return True
        r, q = urlsplit(reg), urlsplit(requested)
        # RFC 8252 §7.3: loopback redirects match with the port ignored (Claude Code uses an ephemeral port)
        if _is_loopback_http(requested) and r.scheme == "http" and r.hostname == q.hostname \
                and (r.path or "/") == (q.path or "/") and r.query == q.query:
            return True
    return False


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


@router.post("/register")
async def register(request: Request):
    ann = lab(request)
    ann["title"] = "Dynamic Client Registration (RFC 7591)"
    try:
        body = await request.json()
        assert isinstance(body, dict)
    except Exception:
        return JSONResponse({"error": "invalid_client_metadata", "error_description": "Body must be a JSON object"},
                            status_code=400)
    redirect_uris = body.get("redirect_uris")
    if not isinstance(redirect_uris, list) or not redirect_uris or not all(isinstance(u, str) for u in redirect_uris):
        return JSONResponse({"error": "invalid_redirect_uri", "error_description": "redirect_uris must be a non-empty list"},
                            status_code=400)
    bad = [u for u in redirect_uris if not _valid_redirect_uri(u)]
    if bad:
        return JSONResponse({"error": "invalid_redirect_uri",
                             "error_description": f"Only https or http://localhost redirect URIs are allowed: {bad}"},
                            status_code=400)
    grant_types = body.get("grant_types") or ["authorization_code"]
    if not set(grant_types) <= {"authorization_code", "refresh_token"}:
        return JSONResponse({"error": "invalid_client_metadata",
                             "error_description": "grant_types may only contain authorization_code and refresh_token"},
                            status_code=400)
    auth_method = body.get("token_endpoint_auth_method") or "client_secret_basic"
    if auth_method not in ("none", "client_secret_post", "client_secret_basic"):
        return JSONResponse({"error": "invalid_client_metadata",
                             "error_description": f"Unsupported token_endpoint_auth_method {auth_method!r}"},
                            status_code=400)

    client_id = new_id("dcr", 16)
    secret = secrets.token_urlsafe(32) if auth_method != "none" else None
    origin = origin_of(request)
    client_name = str(body.get("client_name") or "")[:120] or None
    application_type = body.get("application_type") or ("native" if all(_is_loopback_http(u) for u in redirect_uris) else "web")
    doc = {
        "client_id": client_id,
        "client_secret_hash": _hash_secret(secret) if secret else None,
        "client_name": client_name,
        "redirect_uris": redirect_uris,
        "grant_types": grant_types,
        "response_types": body.get("response_types") or ["code"],
        "token_endpoint_auth_method": auth_method,
        "application_type": application_type,
        "scope": body.get("scope"),
        "registration": "dcr",
        "created_at": utcnow(),
        "last_used_at": None,
        "origin_label": origin["label"],
        "metadata": shrink(body),
    }
    await rt().db.oauth_clients.insert_one(doc)
    response = {
        "client_id": client_id,
        "client_id_issued_at": int(time.time()),
        "client_name": client_name,
        "redirect_uris": redirect_uris,
        "grant_types": grant_types,
        "response_types": doc["response_types"],
        "token_endpoint_auth_method": auth_method,
        "application_type": application_type,
    }
    if secret:
        response["client_secret"] = secret
        response["client_secret_expires_at"] = 0
    if doc["scope"]:
        response["scope"] = doc["scope"]
    ann.update(client_id=client_id, client_name=client_name, summary=f"201 · registered {client_name or client_id}", notes=[
        f"A brand-new client_id was minted for {client_name or 'this client'} ({'public client, no secret' if not secret else 'confidential client with a secret'}).",
        "DCR is deprecated in MCP 2026-07-28 in favour of Client ID Metadata Documents"
        + (" — Claude registers a new client on every fresh connection." if app_names(origin_of(request)["kind"])[0] == "Claude" else "."),
        f"Registered redirect URIs: {', '.join(redirect_uris)}",
    ])
    return JSONResponse(response, status_code=201, headers=NO_STORE)


def _host_allowed(host: str) -> bool:
    allowed = config.cimd_allowed_hosts
    return not allowed or host.lower() in allowed


async def _public_host(host: str) -> bool:
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return False
    addrs = {info[4][0] for info in infos}
    return bool(addrs) and all(ipaddress.ip_address(a.split("%")[0]).is_global for a in addrs)


async def resolve_cimd(client_id_url: str, request: Request) -> tuple[dict | None, str | None]:
    """Fetch a Client ID Metadata Document (the client_id IS an https URL). Returns (client, error)."""
    runtime = rt()
    parts = urlsplit(client_id_url)
    if parts.scheme != "https" or not parts.hostname or parts.path in ("", "/") or parts.fragment or parts.username:
        return None, "client_id URL must be https with a path and no fragment or credentials"
    if not _host_allowed(parts.hostname):
        return None, f"CIMD host {parts.hostname} is not in CIMD_ALLOWED_HOSTS"

    cached = await runtime.db.oauth_clients.find_one({"client_id": client_id_url, "registration": "cimd"})
    if cached and cached.get("fetched_at") and (utcnow() - cached["fetched_at"]).total_seconds() < 600:
        return cached, None
    if not await _public_host(parts.hostname):
        return None, f"{parts.hostname} does not resolve to a public address"

    started, t0 = time.time(), time.perf_counter()
    req_headers = {"accept": "application/json", "user-agent": "mcp-auth-lab/1.0 (+https://chuncheon.uz)"}
    status, body_text, doc, error, res_headers = None, "", None, None, {}
    try:
        async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
            resp = await client.get(client_id_url, headers=req_headers)
        status, res_headers = resp.status_code, dict(resp.headers)
        body_text = resp.text[:16384]
        if status != 200:
            error = f"metadata document returned HTTP {status}"
        else:
            doc = json.loads(body_text)
            if not isinstance(doc, dict) or doc.get("client_id") != client_id_url:
                error, doc = "document's client_id does not equal its URL", None
            elif not isinstance(doc.get("redirect_uris"), list):
                error, doc = "document has no redirect_uris", None
    except Exception as exc:
        error = f"could not fetch metadata document: {exc}"

    host = parts.hostname.lower()
    cloud_hosts = ("claude.ai", "claude.com", "anthropic.com", "chatgpt.com", "openai.com")
    to_node = "anthropic" if host.endswith(cloud_hosts) else "client"
    app, _ = app_names(client_id=client_id_url, client_name=(doc or {}).get("client_name"))
    # Metadata-document clients can't hold a shared secret, and this server doesn't verify private_key_jwt
    # client assertions — so whatever the document asks for, the client is treated as public (PKCE only).
    declared = str((doc or {}).get("token_endpoint_auth_method") or "none")
    also = [m for m in (doc or {}).get("token_endpoint_auth_methods_supported") or [] if m != declared]
    await runtime.hub.publish({
        "kind": "oauth", "step": "oauth.cimd_fetch", "from": "oauth", "to": to_node,
        "title": f"Fetch client metadata · {host}",
        "summary": f"{status or 'error'} · {doc.get('client_name') if doc else error}",
        "status": status, "duration_ms": round((time.perf_counter() - t0) * 1000, 1), "ts": iso(started),
        "origin": {"kind": "script", "label": "This server (outgoing request)", "ip": None,
                   "user_agent": req_headers["user-agent"], "client_info": None},
        "client_id": client_id_url, "client_name": doc.get("client_name") if doc else None,
        "request": {"method": "GET", "url": client_id_url, "headers": req_headers, "body": None},
        "response": {"status": status, "headers": redact_headers(res_headers),
                     "body": doc if doc is not None else (body_text[:2000] or None)},
        "notes": [
            f"Client ID Metadata Document: instead of registering, {app} uses an https URL as its client_id.",
            "This server fetched that URL to learn the client's name and allowed redirect URIs — so no client database is needed.",
            *([f"The document asks for token_endpoint_auth_method={declared}"
               + (f" (it also accepts {', '.join(map(str, also))})" if also else "")
               + f". This server doesn't verify client assertions, so {app} is a public client here: PKCE alone protects the code."]
              if doc and declared != "none" else []),
            *( [f"Rejected: {error}"] if error else [] ),
        ],
    })
    if error or doc is None:
        return None, error
    client_doc = {
        "client_id": client_id_url,
        "client_name": str(doc.get("client_name") or host)[:120],
        "redirect_uris": [u for u in doc["redirect_uris"] if isinstance(u, str)],
        "grant_types": doc.get("grant_types") or ["authorization_code"],
        "token_endpoint_auth_method": "none",
        "declared_auth_method": declared,
        "application_type": doc.get("application_type"),
        "registration": "cimd",
        "client_secret_hash": None,
        "metadata": shrink(doc),
        "fetched_at": utcnow(),
        "origin_label": host,
    }
    await runtime.db.oauth_clients.update_one(
        {"client_id": client_id_url},
        {"$set": client_doc, "$setOnInsert": {"created_at": utcnow(), "last_used_at": None}},
        upsert=True,
    )
    return client_doc, None


async def get_client(client_id: str | None, request: Request) -> tuple[dict | None, str | None]:
    if not client_id:
        return None, "missing client_id"
    if client_id.startswith("https://"):
        if settings_now()["client_registration"] != "cimd_and_dcr":
            cached = await rt().db.oauth_clients.find_one({"client_id": client_id})
            if cached:
                return cached, None
            return None, "Client ID Metadata Documents are switched off (Client registration: DCR only)"
        return await resolve_cimd(client_id, request)
    client = await rt().db.oauth_clients.find_one({"client_id": client_id})
    return (client, None) if client else (None, f"unknown client_id {client_id!r}")


# ================================================================ browser session helpers

def _csrf_for(*parts: str) -> str:
    return hmac.new(_csrf_key, "|".join(parts).encode(), hashlib.sha256).hexdigest()[:32]


def start_browser_session(request: Request, response: Response, user: dict, auth_method: str,
                          google_id_token: str | None = None) -> BrowserSession:
    runtime = rt()
    now = time.time()
    origin = origin_of(request)
    sid = secrets.token_urlsafe(24)
    session = BrowserSession(sid=sid, user_id=str(user["_id"]), username=user["username"], auth_method=auth_method,
                             auth_time=int(now), created_at=now, expires_at=now + config.session_ttl,
                             ip=origin["ip"], user_agent=origin["user_agent"], origin_label=origin["label"],
                             last_seen=now, google_id_token=google_id_token)
    runtime.mem.browser_sessions[sid] = session
    token, _claims = issue_session_token(runtime.keys, config, user=user, sid=sid, auth_method=auth_method,
                                         auth_time=int(now), ttl=config.session_ttl)
    response.set_cookie(SESSION_COOKIE, token, max_age=config.session_ttl, httponly=True,
                        secure=config.cookie_secure, samesite="lax", path="/")
    return session


def end_browser_session(request: Request, response: Response) -> BrowserSession | None:
    session, _ = browser_session(request)
    if session:
        rt().mem.browser_sessions.pop(session.sid, None)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return session


def _safe_next(next_url: str | None) -> str:
    if not next_url or not next_url.startswith("/") or next_url.startswith("//"):
        return "/"
    return next_url


def _redirect_with(redirect_uri: str, params: dict) -> str:
    params = {k: v for k, v in params.items() if v is not None}
    return redirect_uri + ("&" if "?" in redirect_uri else "?") + urlencode(params)


def page(request: Request, template: str, status: int = 200, **ctx) -> HTMLResponse:
    response = templates.TemplateResponse(request, template, {"cfg": config, **ctx}, status_code=status)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    response.headers["Cache-Control"] = "no-store"
    return response


def _login_page(request: Request, *, flow: OAuthFlow | None = None, next_url: str = "/", error: str | None = None,
                status: int = 200) -> HTMLResponse:
    csrf = request.cookies.get(CSRF_COOKIE) or secrets.token_urlsafe(16)
    response = page(request, "login.html", status=status, flow=flow, next_url=next_url, error=error, csrf=csrf,
                    google_enabled=config.google_enabled, sample_users=["admin", "alice", "bobur", "jisoo", "dilnoza"])
    response.set_cookie(CSRF_COOKIE, csrf, httponly=True, secure=config.cookie_secure, samesite="lax", path="/")
    return response


def _consent_page(request: Request, flow: OAuthFlow, session: BrowserSession, client: dict | None) -> HTMLResponse:
    scopes = flow.scope.split()
    redirect_host = urlsplit(flow.redirect_uri).hostname or flow.redirect_uri
    if flow.registration == "cimd":
        app_name = urlsplit(flow.client_id).hostname
        app_detail = f"Identified by its Client ID Metadata Document ({flow.client_id}); it calls itself “{flow.client_name}”."
    else:
        app_name = flow.client_name or "Unnamed client"
        app_detail = f"Self-registered via Dynamic Client Registration as {flow.client_id} — the name is not verified."
    return page(request, "consent.html", flow=flow, session=session, scopes=[(s, SCOPE_DESCRIPTIONS.get(s, s)) for s in scopes],
                app_name=app_name, app_detail=app_detail, redirect_host=redirect_host,
                loopback=_is_loopback_http(flow.redirect_uri), csrf=_csrf_for(session.sid, flow.flow_id))


# ================================================================ /authorize

def _error_page(request: Request, title: str, detail: str, status: int = 400) -> HTMLResponse:
    return page(request, "message.html", status=status, title=title, detail=detail)


@router.get("/authorize")
async def authorize(request: Request):
    runtime = rt()
    q = dict(request.query_params)
    ann = lab(request)
    ann["title"] = "Authorization request (sign-in popup opens)"
    client, err = await get_client(q.get("client_id"), request)
    if not client:
        ann["notes"] = [f"Rejected before redirecting: {err}"]
        return _error_page(request, "Unknown application", err or "missing client_id")
    ann.update(client_id=client["client_id"], client_name=client.get("client_name"))
    redirect_uri = q.get("redirect_uri") or (client["redirect_uris"][0] if len(client["redirect_uris"]) == 1 else "")
    if not redirect_uri or not redirect_matches(redirect_uri, client["redirect_uris"]):
        ann["notes"] = [f"redirect_uri {redirect_uri!r} is not registered for this client — never redirect to it."]
        return _error_page(request, "Redirect URI not allowed",
                           f"{redirect_uri or '(none)'} is not one of {client['redirect_uris']}")

    def fail(error: str, description: str):
        ann["notes"] = [f"Error sent back to the client: {error} — {description}"]
        return RedirectResponse(_redirect_with(redirect_uri, {"error": error, "error_description": description,
                                                              "state": q.get("state"), "iss": config.issuer}), 302)

    if q.get("response_type") != "code":
        return fail("unsupported_response_type", "only response_type=code is supported")
    if not q.get("code_challenge"):
        return fail("invalid_request", "PKCE is required: send code_challenge")
    if q.get("code_challenge_method", "plain") != "S256":
        return fail("invalid_request", "code_challenge_method must be S256")
    resource = canonical_resource(q.get("resource") or config.mcp_resource)
    if resource != canonical_resource(config.mcp_resource):
        return fail("invalid_target", f"this server only issues tokens for {config.mcp_resource}")

    requested = (q.get("scope") or "").split()
    scopes = [s for s in requested if s in SUPPORTED_SCOPES]
    if SCOPE_FILES_READ not in scopes:
        scopes.insert(0, SCOPE_FILES_READ)
    dropped = [s for s in requested if s not in SUPPORTED_SCOPES]

    now = time.time()
    origin = origin_of(request)
    flow = OAuthFlow(flow_id=new_id("flw"), client_id=client["client_id"], client_name=client.get("client_name"),
                     registration=client.get("registration", "dcr"), redirect_uri=redirect_uri, scope=" ".join(scopes),
                     state=q.get("state"), code_challenge=q["code_challenge"], resource=resource, nonce=q.get("nonce"),
                     created_at=now, expires_at=now + config.flow_ttl, ip=origin["ip"], user_agent=origin["user_agent"],
                     origin_label=origin["label"])
    runtime.mem.flows[flow.flow_id] = flow
    await runtime.db.oauth_clients.update_one({"client_id": client["client_id"]}, {"$set": {"last_used_at": utcnow()}})

    app, cloud = app_names(client_id=client["client_id"], client_name=client.get("client_name"))
    notes = [
        f"This request came straight from the user's browser ({origin['label']}), not from {cloud}.",
        f"PKCE: {app} keeps a secret code_verifier and only sent its SHA-256 hash (code_challenge={q['code_challenge'][:12]}…).",
        f"resource={resource} — the token will be bound to this audience (RFC 8707).",
        f"Scopes granted on approval: {' '.join(scopes)}" + (f" (ignored unknown: {' '.join(dropped)})" if dropped else ""),
    ]
    ann.update(flow_id=flow.flow_id, notes=notes)

    session, _ = browser_session(request)
    if session and "login" not in (q.get("prompt") or ""):
        user = await load_user(session.user_id)
        if user:
            flow.status, flow.user_id, flow.username = "authenticated", session.user_id, session.username
            ann["user"] = user_ref(user, session.auth_method)
            ann["attribute"] = {"user": ann["user"], "flow_id": flow.flow_id, "client_id": client["client_id"]}
            notes.append(f"SSO: this browser already has a chuncheon.uz session for {session.username} "
                         f"({session.auth_method}) → no password needed, straight to consent.")
            ann["summary"] = f"200 · consent page · SSO session for {session.username}"
            return _consent_page(request, flow, session, client)
    notes.append("No sign-in session cookie in this browser → show the login page.")
    ann["summary"] = f"200 · login page · {origin['label']}"
    return _login_page(request, flow=flow)


@router.get("/authorize/consent")
async def consent_page(request: Request, flow: str = ""):
    ann = lab(request)
    ann.update(step="oauth.consent_page", title="Consent page")
    f = rt().mem.flows.get(flow)
    if not f or f.status in ("expired", "completed", "denied"):
        return _error_page(request, "This sign-in request expired", "Close this window and try connecting again.")
    session, _ = browser_session(request)
    if not session:
        return _login_page(request, flow=f)
    user = await load_user(session.user_id)
    ann.update(flow_id=f.flow_id, client_id=f.client_id, client_name=f.client_name, user=user_ref(user, session.auth_method))
    return _consent_page(request, f, session, None)


@router.get("/authorize/switch")
async def switch_account(request: Request, flow: str = ""):
    ann = lab(request)
    ann.update(step="oauth.switch_account", title="Use a different account")
    f = rt().mem.flows.get(flow)
    response = _login_page(request, flow=f) if f else RedirectResponse("/login", 303)
    end_browser_session(request, response)
    return response


@router.post("/authorize/consent")
async def consent_submit(request: Request):
    runtime = rt()
    form = dict(await request.form())
    ann = lab(request)
    ann.update(step="oauth.consent", title="Consent decision")
    flow = runtime.mem.flows.get(str(form.get("flow_id", "")))
    session, _ = browser_session(request)
    if not flow or not session or flow.status in ("expired", "completed", "denied"):
        return _error_page(request, "This sign-in request expired", "Close this window and try connecting again.")
    if not hmac.compare_digest(str(form.get("csrf", "")), _csrf_for(session.sid, flow.flow_id)):
        ann["notes"] = ["CSRF check failed — the form was not issued to this browser session."]
        return _error_page(request, "Request blocked", "The consent form did not come from this browser session.", 403)
    user = await load_user(session.user_id)
    uref = user_ref(user, session.auth_method)
    ann.update(flow_id=flow.flow_id, client_id=flow.client_id, client_name=flow.client_name, user=uref)
    ann["attribute"] = {"user": uref, "flow_id": flow.flow_id, "client_id": flow.client_id}

    if form.get("decision") != "allow":
        flow.status = "denied"
        location = _redirect_with(flow.redirect_uri, {"error": "access_denied", "error_description": "The user said no",
                                                      "state": flow.state, "iss": config.issuer})
        ann.update(summary=f"302 · denied by {session.username}", notes=["The user clicked Deny → error=access_denied goes back to the client."])
        return RedirectResponse(location, 302)

    code = secrets.token_urlsafe(32)
    runtime.mem.codes[code] = AuthCode(code=code, flow_id=flow.flow_id, client_id=flow.client_id,
                                       redirect_uri=flow.redirect_uri, scope=flow.scope, resource=flow.resource,
                                       code_challenge=flow.code_challenge, user_id=session.user_id,
                                       auth_method=session.auth_method, auth_time=session.auth_time, sid=session.sid,
                                       nonce=flow.nonce, expires_at=time.time() + config.auth_code_ttl)
    flow.status, flow.user_id, flow.username = "approved", session.user_id, session.username
    location = _redirect_with(flow.redirect_uri, {"code": code, "state": flow.state, "iss": config.issuer})
    redirect_host = urlsplit(flow.redirect_uri).hostname or ""
    ann.update(summary=f"302 · approved by {session.username} → {redirect_host}", notes=[
        f"{session.username} approved: a one-time authorization code (valid {config.auth_code_ttl // 60} min) is minted.",
        f"The browser is sent back to {flow.redirect_uri} with ?code, ?state and ?iss (RFC 9207 issuer, guards against mix-up attacks).",
        "The code is useless on its own: whoever redeems it must also present the PKCE code_verifier.",
    ])
    if not _is_loopback_http(flow.redirect_uri):
        ann["followups"] = [{
            "kind": "oauth", "step": "oauth.callback_redirect", "from": "client", "to": "anthropic", "observed": False,
            "title": f"Browser delivers the code to {redirect_host}",
            "summary": "reconstructed · the MCP server never sees this request",
            "request": {"method": "GET", "url": location.replace(code, redact_secret(code, 8)), "headers": {}, "body": None},
            "response": None,
            "notes": [
                f"Reconstructed from our 302 Location header — this hop goes from the browser to {redirect_host} "
                f"({app_names(client_id=flow.client_id, client_name=flow.client_name)[1]}), not to us.",
                f"{app_names(client_id=flow.client_id, client_name=flow.client_name)[0]}'s backend now holds the code "
                "and the PKCE verifier, and will call /token next.",
            ],
        }]
    else:
        ann["notes"].append("Loopback redirect: the browser hands the code to a local listener (Claude Code) on this machine.")
    return RedirectResponse(location, 302)


# ================================================================ /login (popup and dashboard)

@router.get("/login")
async def login_form(request: Request, next: str = "/", flow: str = ""):
    ann = lab(request)
    f = rt().mem.flows.get(flow) if flow else None
    ann.update(step="login.page" if f else "dashboard.login_page", kind="login" if f else "dashboard",
               title="Login page", flow_id=f.flow_id if f else None)
    session, _ = browser_session(request)
    if session and not f:
        return RedirectResponse(_safe_next(next), 303)
    return _login_page(request, flow=f, next_url=_safe_next(next))


@router.post("/login")
async def login_submit(request: Request):
    runtime = rt()
    form = dict(await request.form())
    ann = lab(request)
    flow = runtime.mem.flows.get(str(form.get("flow_id", ""))) if form.get("flow_id") else None
    next_url = _safe_next(str(form.get("next") or "/"))
    ann.update(step="login.password" if flow else "dashboard.login", kind="login" if flow else "dashboard",
               title="Password sign-in", flow_id=flow.flow_id if flow else None,
               client_id=flow.client_id if flow else None, client_name=flow.client_name if flow else None)
    if not form.get("csrf") or form.get("csrf") != request.cookies.get(CSRF_COOKIE):
        ann["notes"] = ["CSRF double-submit check failed (form token ≠ cookie)."]
        return _login_page(request, flow=flow, next_url=next_url, error="Your form expired — please try again.", status=400)
    username = str(form.get("username", "")).strip().lower()
    user = await runtime.db.users.find_one({"username": username})
    if not user or not verify_password(str(form.get("password", "")), user.get("password_hash")):
        ann.update(summary=f"401 · wrong username or password ({username or 'empty'})",
                   notes=["Password check failed (scrypt hash comparison). Nothing is issued."])
        return _login_page(request, flow=flow, next_url=next_url, error="Wrong username or password.", status=401)

    target = f"/authorize/consent?flow={flow.flow_id}" if flow else next_url
    response = RedirectResponse(target, 303)
    session = start_browser_session(request, response, user, "password")
    uref = user_ref(user, "password")
    ann.update(user=uref, summary=f"303 · {user['username']} signed in with a password", notes=[
        "Password verified against the scrypt hash stored in MongoDB.",
        f"A browser session ({session.sid[:8]}…) now lives in server memory; the cookie holds a signed JWT pointing at it.",
        "Because the session is shared by this whole browser, the next sign-in popup skips the password (SSO).",
    ])
    if flow:
        flow.status, flow.user_id, flow.username = "authenticated", str(user["_id"]), user["username"]
        ann["attribute"] = {"user": uref, "flow_id": flow.flow_id, "client_id": flow.client_id}
    return response


@router.post("/logout")
async def logout_post(request: Request):
    ann = lab(request)
    ann.update(step="dashboard.logout", kind="dashboard", title="Sign out")
    response = Response(status_code=204)
    session = end_browser_session(request, response)
    if session:
        ann["user"] = user_ref(await load_user(session.user_id), session.auth_method)
    return response


@router.get("/logout")
async def logout_get(request: Request):
    ann = lab(request)
    ann.update(step="dashboard.logout", kind="dashboard", title="Sign out")
    response = RedirectResponse("/", 303)
    end_browser_session(request, response)
    return response


# ================================================================ /token

def _oauth_error(error: str, description: str, status: int = 400) -> JSONResponse:
    headers = dict(NO_STORE)
    if status == 401:
        headers["WWW-Authenticate"] = 'Basic realm="token"'
    return JSONResponse({"error": error, "error_description": description}, status_code=status, headers=headers)


async def _form(request: Request) -> dict:
    ct = request.headers.get("content-type", "")
    if "json" in ct:
        try:
            data = await request.json()
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}
    return {k: str(v) for k, v in (await request.form()).items()}


def _client_credentials(request: Request, form: dict) -> tuple[str | None, str | None, str]:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            cid, _, secret = base64.b64decode(auth[6:]).decode().partition(":")
            return unquote(cid), unquote(secret), "client_secret_basic"
        except Exception:
            return None, None, "client_secret_basic"
    if form.get("client_secret"):
        return form.get("client_id"), form.get("client_secret"), "client_secret_post"
    return form.get("client_id"), None, "none"


async def _authenticate_client(request: Request, form: dict) -> tuple[dict | None, JSONResponse | None, str]:
    client_id, secret, method = _client_credentials(request, form)
    if not client_id:
        return None, _oauth_error("invalid_client", "client authentication failed: no client_id", 401), method
    client = await rt().db.oauth_clients.find_one({"client_id": client_id})
    if not client:
        return None, _oauth_error("invalid_client", f"unknown client {client_id}", 401), method
    if client.get("client_secret_hash"):
        if not secret or not hmac.compare_digest(_hash_secret(secret), client["client_secret_hash"]):
            return None, _oauth_error("invalid_client", "client secret missing or wrong", 401), method
    return client, None, method


async def _mint(request: Request, *, user: dict, client: dict, scope: str, resource: str, auth_method: str,
                auth_time: int, sid: str | None, nonce: str | None, family_id: str | None) -> tuple[dict, dict]:
    runtime = rt()
    ttl = settings_now()["access_token_ttl"]
    access, access_claims = issue_access_token(runtime.keys, config, user=user, client_id=client["client_id"],
                                               scope=scope, resource=resource, auth_method=auth_method,
                                               auth_time=auth_time, sid=sid, ttl=ttl)
    refresh = "rt_" + secrets.token_urlsafe(32)
    family_id = family_id or new_id("fam", 9)
    await runtime.db.refresh_tokens.insert_one({
        "id": new_id("rtk", 6), "token_hash": hashlib.sha256(refresh.encode()).hexdigest(), "family_id": family_id,
        "client_id": client["client_id"], "client_name": client.get("client_name"), "user_id": str(user["_id"]),
        "username": user["username"], "scope": scope, "resource": resource, "auth_method": auth_method,
        "auth_time": auth_time, "sid": sid, "status": "active", "created_at": utcnow(),
        # the access token issued with it — lets an admin revoke the connection before that token expires
        "access_jti": access_claims["jti"], "access_exp": float(access_claims["exp"]),
        "expires_at": utcnow() + timedelta(seconds=config.refresh_token_ttl),
    })
    body = {"access_token": access, "token_type": "Bearer", "expires_in": ttl, "scope": scope, "refresh_token": refresh}
    issued = {
        "access_token": inspect_token(access, runtime.keys, config, expected_audience=resource, expected_typ="at+jwt"),
        "refresh_token": redact_secret(refresh, 8),
    }
    if "openid" in scope.split():
        id_token, _ = issue_id_token(runtime.keys, config, user=user, client_id=client["client_id"], nonce=nonce,
                                     auth_method=auth_method, auth_time=auth_time, ttl=ttl)
        body["id_token"] = id_token
        issued["id_token"] = inspect_token(id_token, runtime.keys, config, expected_audience=client["client_id"])
    return body, {**issued, "family_id": family_id}


@router.post("/token")
async def token(request: Request):
    runtime = rt()
    form = await _form(request)
    ann = lab(request)
    grant = form.get("grant_type")
    ann.update(step="oauth.refresh" if grant == "refresh_token" else "oauth.token",
               title="Token request · " + (grant or "no grant_type"))
    client, error_response, method = await _authenticate_client(request, form)
    if error_response:
        ann["notes"] = ["Client authentication failed."]
        return error_response
    ann.update(client_id=client["client_id"], client_name=client.get("client_name"))
    app, _ = app_names(client_id=client["client_id"], client_name=client.get("client_name"))
    caller_kind = origin_of(request)["kind"]
    auth_note = ("public client: no secret, PKCE protects the code" if method == "none"
                 else f"client authenticated with {method}")

    if grant == "authorization_code":
        code = runtime.mem.codes.get(form.get("code", ""))
        if not code or code.client_id != client["client_id"]:
            return _oauth_error("invalid_grant", "unknown or foreign authorization code")
        ann.update(flow_id=code.flow_id, user=user_ref(await load_user(code.user_id), code.auth_method))
        if code.used:
            if code.family_id:
                await runtime.db.refresh_tokens.update_many({"family_id": code.family_id}, {"$set": {"status": "revoked"}})
            if code.access_jti:
                runtime.mem.revoked_jtis[code.access_jti] = code.access_exp
            ann["notes"] = ["The code was already redeemed — replay! The access and refresh tokens minted from it "
                            "are revoked (OAuth 2.1 §4.1.3)."]
            return _oauth_error("invalid_grant", "authorization code already used")
        if code.expires_at < time.time():
            return _oauth_error("invalid_grant", "authorization code expired")
        if form.get("redirect_uri") and form["redirect_uri"] != code.redirect_uri:
            return _oauth_error("invalid_grant", "redirect_uri does not match the authorization request")
        verifier = form.get("code_verifier") or ""
        computed = pkce_s256(verifier) if verifier else ""
        if not verifier or not hmac.compare_digest(computed, code.code_challenge):
            ann["notes"] = [f"PKCE failed: SHA-256(code_verifier) = {computed or '(no verifier)'} ≠ code_challenge {code.code_challenge}"]
            return _oauth_error("invalid_grant", "PKCE verification failed")
        if form.get("resource") and canonical_resource(form["resource"]) != code.resource:
            return _oauth_error("invalid_target", "resource does not match the authorization request")
        code.used = True
        user = await load_user(code.user_id)
        if not user:
            return _oauth_error("invalid_grant", "user no longer exists")
        body, issued = await _mint(request, user=user, client=client, scope=code.scope, resource=code.resource,
                                   auth_method=code.auth_method, auth_time=code.auth_time, sid=code.sid,
                                   nonce=code.nonce, family_id=None)
        code.family_id = issued.pop("family_id")
        access_claims = issued["access_token"].get("claims") or {}
        code.access_jti, code.access_exp = access_claims.get("jti"), float(access_claims.get("exp", 0))
        flow = runtime.mem.flows.get(code.flow_id)
        if flow:
            flow.status = "completed"
        uref = user_ref(user, code.auth_method)
        ann.update(user=uref, issued=issued, summary=f"200 · tokens for {user['username']} · {client.get('client_name') or client['client_id']}",
                   attribute={"user": uref, "flow_id": code.flow_id, "client_id": client["client_id"]}, notes=[
            f"PKCE verified: base64url(SHA-256(code_verifier)) = {computed} — matches the code_challenge sent to /authorize ✓",
            f"Client: {auth_note}.",
            f"Access token: an RS256 JWT for audience {code.resource}, valid {body['expires_in'] // 60} min. The MCP endpoint will check its signature, aud and exp on every call.",
            "Refresh token: opaque, stored hashed in MongoDB, rotated on every use"
            + (" (Claude refreshes ~5 min before expiry or on a 401)." if app == "Claude" else "."),
            f"This request came from {app_names(caller_kind)[1]} — the browser never sees these tokens."
            if caller_kind in CLOUD_KINDS else
            "This request came directly from the client (not through an AI provider's cloud).",
        ])
        return JSONResponse(body, headers=NO_STORE)

    if grant == "refresh_token":
        raw = form.get("refresh_token") or ""
        doc = await runtime.db.refresh_tokens.find_one({"token_hash": hashlib.sha256(raw.encode()).hexdigest()})
        if not doc or doc["client_id"] != client["client_id"]:
            return _oauth_error("invalid_grant", "unknown refresh token")
        user = await load_user(doc["user_id"])
        uref = user_ref(user, doc.get("auth_method"))
        ann["user"] = uref
        if doc["status"] == "rotated":
            await runtime.db.refresh_tokens.update_many({"family_id": doc["family_id"]}, {"$set": {"status": "revoked"}})
            ann["notes"] = ["Reuse of an already-rotated refresh token → the whole token family is revoked (theft detection)."]
            return _oauth_error("invalid_grant", "refresh token already used")
        expires_at = doc["expires_at"]
        if doc["status"] != "active" or (expires_at and expires_at < utcnow()):
            return _oauth_error("invalid_grant", "refresh token revoked or expired")
        scope = doc["scope"]
        if form.get("scope"):
            wanted = form["scope"].split()
            if not set(wanted) <= set(scope.split()):
                return _oauth_error("invalid_scope", "cannot widen scope on refresh")
            scope = " ".join(wanted)
        if form.get("resource") and canonical_resource(form["resource"]) != doc["resource"]:
            return _oauth_error("invalid_target", "resource does not match the original grant")
        if not user:
            return _oauth_error("invalid_grant", "user no longer exists")
        await runtime.db.refresh_tokens.update_one({"_id": doc["_id"]}, {"$set": {"status": "rotated", "rotated_at": utcnow()}})
        body, issued = await _mint(request, user=user, client=client, scope=scope, resource=doc["resource"],
                                   auth_method=doc.get("auth_method", "password"), auth_time=doc.get("auth_time", 0),
                                   sid=doc.get("sid"), nonce=None, family_id=doc["family_id"])
        issued.pop("family_id", None)
        ann.update(issued=issued, summary=f"200 · refreshed for {user['username']}", notes=[
            "Refresh grant: the old refresh token is marked 'rotated' and a new pair is returned.",
            f"Client: {auth_note}.",
            f"No user interaction — this is how {app} stays connected after the access token expires.",
        ])
        return JSONResponse(body, headers=NO_STORE)

    return _oauth_error("unsupported_grant_type", f"grant_type {grant!r} is not supported")


@router.post("/revoke")
async def revoke(request: Request):
    runtime = rt()
    form = await _form(request)
    ann = lab(request)
    ann["title"] = "Token revocation (RFC 7009)"
    client, error_response, _ = await _authenticate_client(request, form)
    if error_response:
        return error_response
    raw = form.get("token") or ""
    if raw.startswith("rt_"):
        doc = await runtime.db.refresh_tokens.find_one({"token_hash": hashlib.sha256(raw.encode()).hexdigest()})
        if doc and doc["client_id"] == client["client_id"]:
            await runtime.db.refresh_tokens.update_many({"family_id": doc["family_id"]}, {"$set": {"status": "revoked"}})
            ann["notes"] = ["Refresh token family revoked."]
    else:
        info = inspect_token(raw, runtime.keys, config)
        claims = info.get("claims") or {}
        if info["issuer_kind"] == "self" and claims.get("jti"):
            runtime.mem.revoked_jtis[claims["jti"]] = float(claims.get("exp", time.time() + 3600))
            ann["notes"] = ["Access token jti added to the in-memory deny list until it expires."]
    return Response(status_code=200, headers=NO_STORE)


@router.get("/userinfo")
@router.post("/userinfo")
async def userinfo(request: Request):
    runtime = rt()
    ann = lab(request)
    ann["title"] = "OpenID Connect UserInfo"
    auth = request.headers.get("authorization", "")
    raw = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    info = inspect_token(raw, runtime.keys, config, expected_audience=config.mcp_resource) if raw else None
    ann["token"] = info
    if not info or not info["valid"] or token_revocation(info["claims"] or {}):
        return JSONResponse({"error": "invalid_token"}, status_code=401,
                            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
    user = await load_user(info["claims"]["sub"])
    if not user:
        return JSONResponse({"error": "invalid_token"}, status_code=401)
    ann["user"] = user_ref(user, "google" if "fed" in info["claims"].get("amr", []) else "password")
    return JSONResponse({"sub": str(user["_id"]), "preferred_username": user["username"], "name": user.get("name"),
                         "email": user.get("email"), "picture": user.get("avatar_url"), "role": user.get("role"),
                         "amr": info["claims"].get("amr")})

