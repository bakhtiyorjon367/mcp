"""Dashboard JSON API (cookie-authenticated, same origin) + the live event stream."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from datetime import datetime
from urllib.parse import urlsplit

from bson import ObjectId
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool

from .config import (ALLOWED_EXTENSIONS, ANTHROPIC_EGRESS_RANGES, LEGACY_PROTOCOL_VERSIONS, MODERN_PROTOCOL_VERSIONS,
                     config)
from .db import UserError, create_user, update_user, user_public, user_ref, utcnow
from .deps import browser_session, load_user, origin_of, rt, settings_now
from .events import iso, openai_ranges_info
from .files import FileError, delete_file, file_info, find_file, list_files, quota, read_text, save_file
from .store import short_session_id
from .tokens import inspect_token

router = APIRouter(prefix="/api")


def err(status: int, code: str, detail: str) -> JSONResponse:
    return JSONResponse({"error": code, "detail": detail}, status_code=status)


def jsonable(value):
    if isinstance(value, dict):
        return {k: jsonable(v) for k, v in value.items() if k not in ("_id", "client_secret_hash", "token_hash")}
    if isinstance(value, list):
        return [jsonable(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, ObjectId):
        return str(value)
    return value


async def viewer(request: Request) -> tuple[dict | None, object | None]:
    session, _ = browser_session(request)
    if not session:
        return None, None
    user = await load_user(session.user_id)
    return user, session


def session_handle(sid: str) -> str:
    """A stable public name for a browser session, so the dashboard never sees the session id itself."""
    return hashlib.sha256(sid.encode()).hexdigest()[:16]


def viewer_ref(user: dict) -> dict:
    return {"id": str(user["_id"]), "username": user["username"], "role": user.get("role", "user")}


# ---------------------------------------------------------------- config / me / settings

@router.get("/config")
async def get_config():
    return {
        "issuer": config.issuer,
        "mcp_url": config.mcp_resource,
        "google_enabled": config.google_enabled,
        "max_upload_bytes": config.max_upload_bytes,
        "allowed_extensions": ALLOWED_EXTENSIONS,
        "protocol_versions": {"modern": MODERN_PROTOCOL_VERSIONS, "legacy": LEGACY_PROTOCOL_VERSIONS},
        "anthropic_egress_ranges": ANTHROPIC_EGRESS_RANGES,
        "openai_egress": openai_ranges_info(),
        "settings": settings_now(),
    }


@router.get("/me")
async def me(request: Request):
    session, inspection = browser_session(request)
    if not session:
        return {"authenticated": False}
    user = await load_user(session.user_id)
    if not user:
        return {"authenticated": False}
    google = None
    if session.google_id_token:
        g = await run_in_threadpool(inspect_token, session.google_id_token, rt().keys, config,
                                    expected_audience=config.google_client_id or None)
        google = {"id_token": g}
    return {
        "authenticated": True,
        "user": user_public(user),
        "session": {
            "sid": session.sid[:8] + "…",
            "auth_method": session.auth_method,
            "created_at": iso(session.created_at),
            "expires_at": iso(session.expires_at),
            "ip": session.ip,
            "user_agent": session.user_agent,
            "origin_label": session.origin_label,
        },
        "token": inspection,
        "google": google,
    }


@router.get("/settings")
async def get_settings():
    return settings_now()


@router.put("/settings")
async def put_settings(request: Request):
    user, _ = await viewer(request)
    if not user:
        return err(401, "not_authenticated", "Sign in first.")
    if user.get("role") != "admin":
        return err(403, "forbidden", "Only admins can change lab settings.")
    body = await request.json()
    allowed = {"mcp_auth_mode": {"lazy", "always"}, "client_registration": {"cimd_and_dcr", "dcr_only"}}
    store = rt().mem.settings
    for key, options in allowed.items():
        if key in body:
            if body[key] not in options:
                return err(400, "invalid_setting", f"{key} must be one of {sorted(options)}")
            store[key] = body[key]
    if "access_token_ttl" in body:
        ttl = int(body["access_token_ttl"])
        if not 60 <= ttl <= 86400:
            return err(400, "invalid_setting", "access_token_ttl must be between 60 and 86400 seconds")
        store["access_token_ttl"] = ttl
    current = settings_now()
    await rt().db.settings.update_one({"_id": "lab"}, {"$set": current}, upsert=True)
    rt().hub.broadcast_raw("settings", current)
    return current


# ---------------------------------------------------------------- files

@router.get("/files")
async def files_list(request: Request):
    user, _ = await viewer(request)
    if not user:
        return err(401, "not_authenticated", "Sign in to see your files.")
    owner = str(user["_id"])
    return {"files": await list_files(rt().db, owner), "quota": await quota(rt().db, config, owner)}


@router.post("/files")
async def files_upload(request: Request):
    user, session = await viewer(request)
    if not user:
        return err(401, "not_authenticated", "Sign in to upload files.")
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > config.max_upload_bytes + 1024 * 1024:
        return err(413, "too_large", f"The limit is {config.max_upload_bytes // 1048576} MB per file.")
    try:
        form = await request.form(max_files=1, max_fields=5)
    except Exception as exc:
        return err(400, "bad_form", f"Could not read the upload: {exc}")
    upload = form.get("file")
    if upload is None or not hasattr(upload, "read"):
        return err(400, "missing_file", "Send the file in a multipart field named 'file'.")
    data = await upload.read(config.max_upload_bytes + 1)
    try:
        info = await save_file(rt().db, config, str(user["_id"]), upload.filename, data)
    except FileError as exc:
        return err(exc.status, exc.code, exc.detail)
    await rt().hub.publish({
        "kind": "dashboard", "step": "dashboard.upload", "from": "dashboard", "to": "mcp",
        "title": f"Upload · {info['name']}", "summary": f"201 · {user['username']} · {info['size']:,} bytes",
        "status": 201, "user": user_ref(user, session.auth_method), "origin": origin_of(request),
        "request": {"method": "POST", "url": f"{config.public_base_url}/api/files", "headers": {},
                    "body": None, "body_note": f"multipart upload of {info['name']} ({info['size']:,} bytes)"},
        "response": {"status": 201, "headers": {}, "body": {"file": info}},
        "notes": ["Validated: extension, ≤ 20 MB, UTF-8 text, no NUL bytes, per-user quota.",
                  "Stored in MongoDB GridFS (a single document is capped at 16 MB, so GridFS splits files into chunks)."],
    })
    return JSONResponse({"file": info}, status_code=201)


@router.get("/files/{file_id}")
async def files_get(request: Request, file_id: str):
    user, _ = await viewer(request)
    if not user:
        return err(401, "not_authenticated", "Sign in first.")
    doc = await find_file(rt().db, str(user["_id"]), file_id)
    if not doc:
        return err(404, "not_found", "No such file.")
    text = await read_text(rt().db, doc)
    return {"file": file_info(doc), "preview": text[:4000], "truncated": len(text) > 4000}


@router.get("/files/{file_id}/raw")
async def files_raw(request: Request, file_id: str):
    user, _ = await viewer(request)
    if not user:
        return err(401, "not_authenticated", "Sign in first.")
    doc = await find_file(rt().db, str(user["_id"]), file_id)
    if not doc:
        return err(404, "not_found", "No such file.")
    text = await read_text(rt().db, doc)
    return PlainTextResponse(text, headers={"Content-Disposition": f"inline; filename*=UTF-8''{doc['filename']}"})


@router.delete("/files/{file_id}")
async def files_delete(request: Request, file_id: str):
    user, session = await viewer(request)
    if not user:
        return err(401, "not_authenticated", "Sign in first.")
    doc = await find_file(rt().db, str(user["_id"]), file_id)
    if not doc or not await delete_file(rt().db, str(user["_id"]), file_id):
        return err(404, "not_found", "No such file.")
    await rt().hub.publish({
        "kind": "dashboard", "step": "dashboard.delete", "from": "dashboard", "to": "mcp",
        "title": f"Delete · {doc['filename']}", "summary": f"204 · {user['username']}", "status": 204,
        "user": user_ref(user, session.auth_method), "origin": origin_of(request),
        "request": {"method": "DELETE", "url": f"{config.public_base_url}/api/files/{file_id}", "headers": {}, "body": None},
        "response": {"status": 204, "headers": {}, "body": None},
    })
    return Response(status_code=204)


# ---------------------------------------------------------------- events

@router.get("/events")
async def events_list(request: Request, limit: int = 200):
    user, _ = await viewer(request)
    if not user:
        return err(401, "not_authenticated", "Sign in to watch live traffic.")
    return {"events": jsonable(await rt().hub.recent(viewer_ref(user), limit))}


@router.delete("/events")
async def events_clear(request: Request):
    user, _ = await viewer(request)
    if not user or user.get("role") != "admin":
        return err(403, "forbidden", "Only admins can clear the log.")
    await rt().hub.clear()
    return Response(status_code=204)


@router.get("/events/stream")
async def events_stream(request: Request):
    user, session = await viewer(request)
    if not user:
        return err(401, "not_authenticated", "Sign in to watch live traffic.")
    hub = rt().hub
    sub_id, queue = hub.subscribe(viewer_ref(user), sid=session.sid)

    async def generate():
        try:
            hello = {"viewer": {"username": user["username"], "role": user.get("role", "user")}, "server_time": iso()}
            yield f"event: hello\ndata: {json.dumps(hello)}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    name, data = await asyncio.wait_for(queue.get(), timeout=15)
                    yield f"event: {name}\ndata: {json.dumps(jsonable(data), ensure_ascii=False)}\n\n"
                    if name == "session-ended":
                        break
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            hub.unsubscribe(sub_id)

    return StreamingResponse(generate(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.get("/events/{event_id}")
async def events_get(request: Request, event_id: str):
    user, _ = await viewer(request)
    if not user:
        return err(401, "not_authenticated", "Sign in first.")
    doc = await rt().hub.get(event_id, viewer_ref(user))
    if not doc:
        return err(404, "not_found", "No such event (or not yours to see).")
    return jsonable(doc)


# ---------------------------------------------------------------- sessions / clients / decode

@router.get("/sessions")
async def sessions(request: Request):
    user, current = await viewer(request)
    if not user:
        return err(401, "not_authenticated", "Sign in first.")
    mem = rt().mem
    is_admin = user.get("role") == "admin"
    uid = str(user["_id"])

    def mine(owner_id: str | None) -> bool:
        return is_admin or owner_id == uid

    query = {} if is_admin else {"user_id": uid}
    grants = [doc async for doc in rt().db.refresh_tokens.find(query).sort("created_at", 1).limit(1000)]
    roles = await _roles({s.user_id for s in mem.browser_sessions.values()} | {g.get("user_id") for g in grants})

    def manageable(owner_id: str | None) -> bool:
        # Admins manage other users' sign-ins — never their own, and never another admin's.
        return is_admin and bool(owner_id) and owner_id != uid and roles.get(owner_id, "user") != "admin"

    browser = [{
        "sid_short": s.sid[:8] + "…", "username": s.username, "auth_method": s.auth_method,
        "created_at": iso(s.created_at), "last_seen": iso(s.last_seen or s.created_at), "ip": s.ip,
        "origin_label": s.origin_label, "current": current is not None and s.sid == current.sid,
        **({"handle": session_handle(s.sid)} if manageable(s.user_id) else {}),
    } for s in mem.browser_sessions.values() if mine(s.user_id)]
    flows = [{
        "flow_id": f.flow_id, "client_name": f.client_name, "client_id": f.client_id, "status": f.status,
        "created_at": iso(f.created_at), "username": f.username, "ip": f.ip, "origin_label": f.origin_label,
        "scope": f.scope, "redirect_host": urlsplit(f.redirect_uri).hostname or f.redirect_uri,
    } for f in mem.flows.values() if mine(f.user_id)]
    mcp = [{
        "id_short": short_session_id(m.id), "protocol_version": m.protocol_version, "client_info": m.client_info,
        "username": m.username, "created_at": iso(m.created_at), "last_seen": iso(m.last_seen or m.created_at),
        "requests": m.requests,
    } for m in mem.mcp_sessions.values() if mine(m.user_id)]
    # One row per app sign-in: a refresh-token family (every refresh rotates the token inside the family).
    families: dict[str, list[dict]] = {}
    for g in grants:
        families.setdefault(g["family_id"], []).append(g)
    now = utcnow()
    connections = []
    for family_id, docs in families.items():
        first, last = docs[0], docs[-1]
        live = any(d.get("status", "active") == "active" and d["expires_at"] > now for d in docs)
        status = "active" if live else ("revoked" if any(d.get("status") == "revoked" for d in docs) else "expired")
        connections.append({
            "family": family_id, "client_name": first.get("client_name"), "client_id": first.get("client_id"),
            "username": first.get("username"), "status": status, "rotations": len(docs) - 1,
            "connected_at": first["created_at"].isoformat(), "last_refresh": last["created_at"].isoformat(),
            "expires_at": last["expires_at"].isoformat(),
            "revocable": status == "active" and manageable(first.get("user_id")),
        })
    connections.sort(key=lambda c: c["last_refresh"], reverse=True)
    return {
        "browser_sessions": browser, "oauth_flows": flows, "mcp_sessions": mcp, "connections": connections,
        "notes": [
            "Browser sessions, OAuth flows, authorization codes and legacy MCP sessions live only in this server's memory — a restart wipes them.",
            "MCP 2026-07-28 is stateless: modern clients never create an MCP session; identity rides on the bearer token instead.",
            "App connections are refresh-token families, the one piece of grant state kept in MongoDB — so Claude "
            "and ChatGPT stay connected across restarts. Each refresh replaces the token (the old one becomes 'rotated').",
            *(["Admins can delete another user's browser session (they sign in again, and apps connected through it "
               "are cut off) or revoke one app connection (only that app must sign in again). Admin accounts are "
               "never listed as deletable."] if is_admin else []),
        ],
    }


async def _roles(user_ids: set) -> dict[str, str]:
    ids = [ObjectId(i) for i in user_ids if i and ObjectId.is_valid(i)]
    return {str(u["_id"]): u.get("role", "user")
            async for u in rt().db.users.find({"_id": {"$in": ids}}, {"role": 1})} if ids else {}


@router.delete("/connections/{family_id}")
async def revoke_connection(request: Request, family_id: str):
    """Admin: revoke one app connection (refresh-token family) — only that app has to sign in again."""
    user, _ = await viewer(request)
    if not user:
        return err(401, "not_authenticated", "Sign in first.")
    if user.get("role") != "admin":
        return err(403, "forbidden", "Only admins can revoke other people's app connections.")
    runtime = rt()
    docs = [d async for d in runtime.db.refresh_tokens.find({"family_id": family_id}).sort("created_at", 1)]
    if not docs:
        return err(404, "not_found", "No such app connection.")
    owner = await load_user(docs[0].get("user_id"))
    if docs[0].get("user_id") == str(user["_id"]) or (owner or {}).get("role") == "admin":
        return err(403, "forbidden", "Admin connections can't be revoked here.")

    # 1. no more refreshes: every refresh token of the family is revoked
    result = await runtime.db.refresh_tokens.update_many(
        {"family_id": family_id, "status": {"$in": ["active", "rotated"]}},
        {"$set": {"status": "revoked", "revoked_at": utcnow(), "revoked_reason": "revoked by an admin"}})
    # 2. and its access tokens that are still valid are refused right away
    now = time.time()
    denied = 0
    for d in docs:
        if d.get("access_jti") and (d.get("access_exp") or 0) > now:
            runtime.mem.revoked_jtis[d["access_jti"]] = d["access_exp"]
            denied += 1
    app_name = docs[0].get("client_name") or docs[0].get("client_id")
    username = docs[0].get("username")
    body = {"revoked": True, "username": username, "client_name": app_name,
            "revoked_refresh_tokens": result.modified_count, "denied_access_tokens": denied}
    await runtime.hub.publish({
        "kind": "dashboard", "step": "dashboard.connection_revoked", "from": "dashboard", "to": "oauth",
        "title": f"Connection revoked · {username} · {app_name}",
        "summary": f"200 · {user['username']} revoked {username}'s {app_name} connection", "status": 200,
        "user": user_ref(owner, docs[0].get("auth_method")), "origin": origin_of(request),
        "client_id": docs[0].get("client_id"), "client_name": app_name,
        "request": {"method": "DELETE", "url": f"{config.public_base_url}/api/connections/{family_id}", "headers": {},
                    "body": None},
        "response": {"status": 200, "headers": {}, "body": body},
        "notes": [
            f"All {len(docs)} refresh token(s) of this connection are revoked: {app_name} can't get new access tokens.",
            f"{denied} access token(s) still in date were put on the deny list, so its next MCP call gets 401 and "
            f"{app_name} asks {username} to sign in again." if denied else
            f"No access token still in date — {app_name} is cut off as soon as it next needs one.",
            f"{username}'s other apps and browser session are untouched.",
        ],
    })
    return body


@router.delete("/sessions/{handle}")
async def delete_session(request: Request, handle: str):
    """Admin: end one browser session and everything that was issued through it."""
    user, current = await viewer(request)
    if not user:
        return err(401, "not_authenticated", "Sign in first.")
    if user.get("role") != "admin":
        return err(403, "forbidden", "Only admins can end other people's sessions.")
    runtime = rt()
    mem = runtime.mem
    session = next((s for s in mem.browser_sessions.values() if session_handle(s.sid) == handle), None)
    if not session:
        return err(404, "not_found", "No such session — it may have expired already.")
    owner = await load_user(session.user_id)
    if session.user_id == str(user["_id"]) or (owner or {}).get("role") == "admin":
        return err(403, "forbidden", "Admin sessions can't be deleted here — use Sign out for your own.")

    # 1. the browser session: the dashboard and the sign-in popup ask this user to sign in again
    mem.browser_sessions.pop(session.sid, None)
    # 2. unredeemed authorization codes from it can no longer be exchanged
    for code in [c for c, info in mem.codes.items() if info.sid == session.sid]:
        del mem.codes[code]
    # 3. refresh tokens minted through it: apps can't renew their access
    result = await runtime.db.refresh_tokens.update_many(
        {"sid": session.sid, "status": "active"},
        {"$set": {"status": "revoked", "revoked_at": utcnow(), "revoked_reason": "session deleted by an admin"}})
    # 4. access tokens carrying this sid are refused at /mcp and /userinfo (they live an hour at most)
    mem.revoked_sids[session.sid] = max(session.expires_at, time.time() + 3600)
    # 5. its open dashboards are told and their live streams close
    streams = runtime.hub.end_session(session.sid)

    target = user_ref(owner, session.auth_method) or {
        "id": session.user_id, "username": session.username, "name": session.username, "role": "user",
        "auth_method": session.auth_method}
    summary = (f"200 · {user['username']} ended {session.username}'s session · "
               f"{result.modified_count} refresh token(s) revoked")
    body = {"deleted": True, "username": session.username, "revoked_refresh_tokens": result.modified_count,
            "closed_streams": streams, "self": current is not None and current.sid == session.sid}
    await runtime.hub.publish({
        "kind": "dashboard", "step": "dashboard.session_deleted", "from": "dashboard", "to": "oauth",
        "title": f"Session deleted · {session.username}", "summary": summary, "status": 200,
        "user": target, "origin": origin_of(request),
        "request": {"method": "DELETE", "url": f"{config.public_base_url}/api/sessions/{handle}", "headers": {}, "body": None},
        "response": {"status": 200, "headers": {}, "body": body},
        "notes": [
            f"The browser session is gone: {session.username}'s next request to the dashboard or the sign-in page asks "
            "them to sign in again.",
            f"{result.modified_count} refresh token(s) issued through this session were revoked, so connected apps "
            "can't renew their access.",
            "Access tokens carrying this session id (their sid claim) are refused from now on: Claude or ChatGPT get "
            "401 on their next MCP call and have to sign in again.",
        ],
    })
    return body


# ---------------------------------------------------------------- users (admins): who may sign in at all

async def _admin(request: Request) -> tuple[dict | None, JSONResponse | None]:
    user, _ = await viewer(request)
    if not user:
        return None, err(401, "not_authenticated", "Sign in first.")
    if user.get("role") != "admin":
        return user, err(403, "forbidden", "Only admins can manage users.")
    return user, None


async def _body(request: Request) -> dict:
    try:
        data = await request.json()
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


async def _user_event(request: Request, admin: dict, target: dict | None, step: str, title: str, summary: str,
                      status: int, body: dict, notes: list[str]) -> None:
    await rt().hub.publish({
        "kind": "dashboard", "step": step, "from": "dashboard", "to": "oauth", "title": title,
        "summary": f"{status} · {admin['username']} · {summary}", "status": status,
        "user": user_ref(target) if target else None, "origin": origin_of(request),
        "request": {"method": request.method, "url": str(request.url), "headers": {}, "body": None},
        "response": {"status": status, "headers": {}, "body": body}, "notes": notes,
    })


@router.get("/users")
async def users_list(request: Request):
    admin, denied = await _admin(request)
    if denied:
        return denied
    files: dict[str, int] = {}
    async for f in rt().db.files_meta.find({}, {"metadata.owner_id": 1}):
        owner = (f.get("metadata") or {}).get("owner_id")
        files[owner] = files.get(owner, 0) + 1
    users = []
    async for u in rt().db.users.find({}).sort("created_at", 1):
        public = user_public(u)
        me = public["id"] == str(admin["_id"])
        users.append({
            **public, "files": files.get(public["id"], 0), "self": me,
            "editable": me or u.get("role") != "admin", "deletable": not me and u.get("role") != "admin",
            "google_linked_at": u["google_linked_at"].isoformat() if u.get("google_linked_at") else None,
        })
    return {"users": users, "notes": [
        "Only these accounts can sign in: with their login and password, or with Google.",
        "Google: the first sign-in must come from a Google account whose verified email matches the user's email — "
        "then Google's sub (a permanent account id) is saved, and later sign-ins are matched by sub.",
        "Changing a user's email unlinks Google, so their next Google sign-in has to match the new address.",
    ]}


@router.post("/users")
async def users_create(request: Request):
    admin, denied = await _admin(request)
    if denied:
        return denied
    body = await _body(request)
    try:
        user = await create_user(rt().db, username=str(body.get("username", "")), name=str(body.get("name", "")),
                                 email=str(body.get("email", "")), password=str(body.get("password", "")),
                                 role=str(body.get("role") or "user"))
    except UserError as exc:
        return err(exc.status, exc.code, exc.detail)
    public = user_public(user)
    await _user_event(request, admin, user, "dashboard.user_created", f"User added · {user['username']}",
                      f"added {user['username']} <{user['email']}>", 201, {"user": public}, [
                          f"{user['username']} can now sign in with their password.",
                          f"Their first Google sign-in must use {user['email']}; after that Google's sub is saved.",
                      ])
    return JSONResponse({"user": public}, status_code=201)


@router.patch("/users/{user_id}")
async def users_update(request: Request, user_id: str):
    admin, denied = await _admin(request)
    if denied:
        return denied
    target = await load_user(user_id)
    if not target:
        return err(404, "not_found", "No such user.")
    me = target["_id"] == admin["_id"]
    if target.get("role") == "admin" and not me:
        return err(403, "forbidden", "Other admins can't be changed here.")
    body = await _body(request)
    role = body.get("role")
    if me and role not in (None, "admin"):
        return err(403, "forbidden", "You can't remove your own admin role.")
    try:
        updated = await update_user(rt().db, target, name=body.get("name"), email=body.get("email"),
                                    password=body.get("password") or None, role=role)
    except UserError as exc:
        return err(exc.status, exc.code, exc.detail)
    changed = [k for k in ("name", "email", "role") if body.get(k) is not None and updated.get(k) != target.get(k)]
    if body.get("password"):
        changed.append("password")
    unlinked = bool(target.get("google_sub")) and not updated.get("google_sub")
    public = user_public(updated)
    await _user_event(request, admin, updated, "dashboard.user_updated", f"User changed · {updated['username']}",
                      f"changed {', '.join(changed) or 'nothing'} for {updated['username']}", 200, {"user": public}, [
                          f"Changed: {', '.join(changed) or 'nothing'}.",
                          *(["The email changed, so the Google link was removed: the next Google sign-in must "
                             "match the new address."] if unlinked else []),
                      ])
    return {"user": public, "google_unlinked": unlinked}


@router.delete("/users/{user_id}")
async def users_delete(request: Request, user_id: str):
    admin, denied = await _admin(request)
    if denied:
        return denied
    target = await load_user(user_id)
    if not target:
        return err(404, "not_found", "No such user.")
    if target["_id"] == admin["_id"] or target.get("role") == "admin":
        return err(403, "forbidden", "Admins can't be deleted here.")
    runtime = rt()
    mem = runtime.mem
    uid = str(target["_id"])
    # signed out everywhere: browser sessions (and their live dashboards), legacy MCP sessions, pending codes
    sids = [s.sid for s in mem.browser_sessions.values() if s.user_id == uid]
    for sid in sids:
        mem.browser_sessions.pop(sid, None)
        mem.revoked_sids[sid] = time.time() + 3600
        runtime.hub.end_session(sid)
    for key in [k for k, m in mem.mcp_sessions.items() if m.user_id == uid]:
        del mem.mcp_sessions[key]
        mem.ended_mcp_sessions[key] = time.time()
    for key in [k for k, c in mem.codes.items() if c.user_id == uid]:
        del mem.codes[key]
    # app connections: no more refreshes, and in-date access tokens are refused
    grants = [g async for g in runtime.db.refresh_tokens.find({"user_id": uid})]
    for g in grants:
        if g.get("access_jti") and (g.get("access_exp") or 0) > time.time():
            mem.revoked_jtis[g["access_jti"]] = g["access_exp"]
    await runtime.db.refresh_tokens.update_many(
        {"user_id": uid, "status": {"$in": ["active", "rotated"]}},
        {"$set": {"status": "revoked", "revoked_at": utcnow(), "revoked_reason": "user deleted by an admin"}})
    connections = len({g["family_id"] for g in grants if g.get("status") == "active"})
    files = 0
    async for f in runtime.db.files_meta.find({"metadata.owner_id": uid}, {"_id": 1}):
        files += await delete_file(runtime.db, uid, str(f["_id"]))
    await runtime.db.users.delete_one({"_id": target["_id"]})
    body = {"deleted": True, "username": target["username"], "sessions_ended": len(sids),
            "connections_revoked": connections, "files_deleted": files}
    await _user_event(request, admin, target, "dashboard.user_deleted", f"User deleted · {target['username']}",
                      f"deleted {target['username']}", 200, body, [
                          f"{target['username']} can't sign in any more — with a password or with Google.",
                          f"{len(sids)} browser session(s) ended and {connections} app connection(s) revoked; "
                          "their access tokens stop working at once (the user they name no longer exists).",
                          f"{files} file(s) deleted.",
                      ])
    return body


@router.get("/clients")
async def clients(request: Request):
    user, _ = await viewer(request)
    if not user:
        return err(401, "not_authenticated", "Sign in first.")
    if user.get("role") == "admin":
        query = {}
    else:
        ids = await rt().db.refresh_tokens.distinct("client_id", {"user_id": str(user["_id"])})
        query = {"client_id": {"$in": ids}}
    out = []
    async for doc in rt().db.oauth_clients.find(query).sort("created_at", -1).limit(100):
        out.append(jsonable({
            "client_id": doc["client_id"], "client_name": doc.get("client_name"),
            "registration": doc.get("registration", "dcr"), "redirect_uris": doc.get("redirect_uris", []),
            "token_endpoint_auth_method": doc.get("token_endpoint_auth_method"),
            "declared_auth_method": doc.get("declared_auth_method"),
            "application_type": doc.get("application_type"), "created_at": doc.get("created_at"),
            "last_used_at": doc.get("last_used_at"), "origin_label": doc.get("origin_label", ""),
            "metadata": doc.get("metadata") or {},
        }))
    return {"clients": out}


@router.post("/decode")
async def decode(request: Request):
    try:
        body = await request.json()
        raw = str(body.get("token", "")).strip()
    except Exception:
        return err(400, "bad_request", "Send JSON {\"token\": \"…\"}")
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    if not raw or len(raw) > 20000:
        return err(400, "bad_request", "Paste a JWT (header.payload.signature).")
    started = time.perf_counter()
    result = await run_in_threadpool(inspect_token, raw, rt().keys, config)
    result["checks"].append({"name": "timing", "ok": True, "detail": f"decoded in {(time.perf_counter() - started) * 1000:.1f} ms"})
    return result
