"""In-memory state. Restarting the server wipes all of it — that is the point of "session in memory".

  * browser_sessions — who is signed in on chuncheon.uz in a given browser (the SSO session cookie)
  * flows            — OAuth authorization requests in progress (one per sign-in popup)
  * codes            — one-time authorization codes waiting to be exchanged at /token
  * google_states    — state/nonce/PKCE for the hop to Google and back
  * mcp_sessions     — Mcp-Session-Id sessions, only for legacy (initialize-based) MCP clients;
                       MCP 2026-07-28 is stateless and never creates one
  * revoked_jtis     — access tokens revoked before they expire (JWTs are otherwise stateless)
  * revoked_sids     — sign-in sessions an admin deleted: access tokens carrying that `sid` are refused
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class BrowserSession:
    sid: str
    user_id: str
    username: str
    auth_method: str            # password | google
    auth_time: int
    created_at: float
    expires_at: float
    ip: str | None
    user_agent: str | None
    origin_label: str
    last_seen: float = 0.0
    google_id_token: str | None = None   # Google's raw ID token, kept to show what Google sent


@dataclass
class OAuthFlow:
    flow_id: str
    client_id: str
    client_name: str | None
    registration: str           # dcr | cimd
    redirect_uri: str
    scope: str
    state: str | None
    code_challenge: str
    resource: str
    nonce: str | None
    created_at: float
    expires_at: float
    ip: str | None
    user_agent: str | None
    origin_label: str
    status: str = "started"     # started | authenticated | approved | denied | completed | expired
    user_id: str | None = None
    username: str | None = None


@dataclass
class AuthCode:
    code: str
    flow_id: str
    client_id: str
    redirect_uri: str
    scope: str
    resource: str
    code_challenge: str
    user_id: str
    auth_method: str
    auth_time: int
    sid: str | None
    nonce: str | None
    expires_at: float
    used: bool = False
    family_id: str | None = None   # refresh-token family minted from this code (for replay revocation)
    access_jti: str | None = None  # access token minted from this code (deny-listed on replay)
    access_exp: float = 0.0


@dataclass
class GoogleState:
    state: str
    nonce: str
    code_verifier: str
    flow_id: str | None
    next_url: str
    created_at: float


def short_session_id(session_id: str) -> str:
    """For display: signed ids (ms1.<payload>.<signature>) all start alike, so show part of the signature."""
    return (session_id.rsplit(".", 1)[-1] if session_id.startswith("ms1.") else session_id)[:8] + "…"


@dataclass
class LegacyMcpSession:
    id: str
    protocol_version: str
    client_info: dict | None
    capabilities: dict | None
    created_at: float
    origin_label: str
    user_id: str | None = None
    username: str | None = None
    last_seen: float = 0.0
    requests: int = 0


@dataclass
class MemoryStore:
    browser_sessions: dict[str, BrowserSession] = field(default_factory=dict)
    flows: dict[str, OAuthFlow] = field(default_factory=dict)
    codes: dict[str, AuthCode] = field(default_factory=dict)
    google_states: dict[str, GoogleState] = field(default_factory=dict)
    mcp_sessions: dict[str, LegacyMcpSession] = field(default_factory=dict)
    ended_mcp_sessions: dict[str, float] = field(default_factory=dict)   # id → when it was ended (never rebuilt)
    revoked_jtis: dict[str, float] = field(default_factory=dict)
    revoked_sids: dict[str, float] = field(default_factory=dict)
    settings: dict[str, Any] = field(default_factory=dict)

    def sweep(self) -> None:
        now = time.time()
        for sid in [k for k, s in self.browser_sessions.items() if s.expires_at < now]:
            del self.browser_sessions[sid]
        for fid, flow in list(self.flows.items()):
            if flow.expires_at < now:
                if flow.status in ("started", "authenticated"):
                    flow.status = "expired"
                if flow.expires_at < now - 3600:
                    del self.flows[fid]
        for code in [k for k, c in self.codes.items() if c.expires_at < now - 600]:
            del self.codes[code]
        for state in [k for k, g in self.google_states.items() if g.created_at < now - 900]:
            del self.google_states[state]
        for mid in [k for k, m in self.mcp_sessions.items() if (m.last_seen or m.created_at) < now - 6 * 3600]:
            del self.mcp_sessions[mid]
        for mid in [k for k, ended in self.ended_mcp_sessions.items() if ended < now - 24 * 3600]:
            del self.ended_mcp_sessions[mid]
        for jti in [k for k, exp in self.revoked_jtis.items() if exp < now]:
            del self.revoked_jtis[jti]
        for sid in [k for k, until in self.revoked_sids.items() if until < now]:
            del self.revoked_sids[sid]


store = MemoryStore()
