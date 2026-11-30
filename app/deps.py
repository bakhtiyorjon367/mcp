"""Shared runtime objects (created in main.py's lifespan) and small request helpers."""

from __future__ import annotations

import time
from dataclasses import dataclass

from bson import ObjectId
from fastapi import Request

from .config import Config, config
from .db import Database
from .events import EventHub, classify_origin, request_ip
from .store import BrowserSession, MemoryStore, store
from .tokens import KeyRing, inspect_token

SESSION_COOKIE = "lab_session"


@dataclass
class Runtime:
    cfg: Config
    db: Database
    keys: KeyRing
    hub: EventHub
    mem: MemoryStore


_runtime: Runtime | None = None


def set_runtime(rt: Runtime) -> None:
    global _runtime
    _runtime = rt


def rt() -> Runtime:
    assert _runtime is not None, "runtime not initialised"
    return _runtime


def settings_now() -> dict:
    """Admin-switchable settings (kept in memory, persisted to Mongo by the settings API)."""
    s = store.settings
    return {
        "mcp_auth_mode": s.get("mcp_auth_mode", config.mcp_auth_mode),
        "client_registration": s.get("client_registration", config.client_registration),
        "access_token_ttl": int(s.get("access_token_ttl", config.access_token_ttl)),
    }


def token_revocation(claims: dict) -> tuple[str, str] | None:
    """(error, detail) when an otherwise valid access token was revoked before it expired."""
    mem = rt().mem
    if claims.get("jti") in mem.revoked_jtis:
        return "revoked", "jti is on the deny list"
    if claims.get("sid") and claims["sid"] in mem.revoked_sids:
        return "session_ended", "an admin deleted the sign-in session this token was issued through"
    return None


def origin_of(request: Request, client_info: dict | None = None) -> dict:
    return classify_origin(request_ip(request.scope, config), request.headers.get("user-agent"), client_info)


async def load_user(user_id: str | None) -> dict | None:
    if not user_id:
        return None
    try:
        return await rt().db.users.find_one({"_id": ObjectId(user_id)})
    except Exception:
        return None


def browser_session(request: Request) -> tuple[BrowserSession | None, dict | None]:
    """The SSO session cookie → (in-memory session, decoded token). Uses the single decoder."""
    raw = request.cookies.get(SESSION_COOKIE)
    if not raw:
        return None, None
    runtime = rt()
    inspection = inspect_token(raw, runtime.keys, runtime.cfg, expected_audience=runtime.cfg.dashboard_audience,
                               expected_typ="at+jwt")
    if not inspection["valid"]:
        return None, inspection
    sid = (inspection["claims"] or {}).get("sid")
    session = runtime.mem.browser_sessions.get(sid or "")
    if not session or session.expires_at < time.time():
        inspection = {**inspection, "valid": False, "error": "session_gone",
                      "checks": inspection["checks"] + [{"name": "session", "ok": False,
                                                         "detail": "sid not found in server memory (signed out or server restarted)"}]}
        return None, inspection
    session.last_seen = time.time()
    inspection["checks"].append({"name": "session", "ok": True, "detail": f"sid {sid[:8]}… is alive in server memory"})
    return session, inspection
