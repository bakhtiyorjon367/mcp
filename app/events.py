"""Traffic capture: every request to a protocol endpoint becomes an "event" the dashboard can replay.

CaptureMiddleware records the raw HTTP exchange (headers, body, status) for the protocol paths.
Route handlers add meaning by writing into `lab(request)` — step name, user, flow id, decoded
token, notes. EventHub stores events in MongoDB and pushes them to dashboards over SSE.
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import logging
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import httpx
from starlette.requests import Request

from .config import ANTHROPIC_EGRESS_RANGES, OPENAI_CONNECTOR_RANGES_URL, Config
from .tokens import new_id, redact_jwt, redact_secret, redact_token_value

log = logging.getLogger("lab.events")

CAPTURE_PREFIXES = ("/.well-known/", "/authorize", "/token", "/register", "/revoke", "/userinfo",
                    "/mcp", "/oauth/google/", "/login", "/logout")
MAX_CAPTURE_BYTES = 512 * 1024      # read at most this much of a body into memory
MAX_STRING_CHARS = 6000             # long strings inside stored payloads get shortened
ANTHROPIC_NETS = [ipaddress.ip_network(r) for r in ANTHROPIC_EGRESS_RANGES]

# Callers drawn on the diagram's top node: the AI provider's cloud that runs the model and the MCP
# client (Anthropic for Claude, OpenAI for ChatGPT, Google for Gemini). Events keep the node id
# "anthropic" for it.
CLOUD_KINDS = ("anthropic", "openai", "google")

# Gemini calls from Google's own address blocks (not Google Cloud customers' ranges). Its MCP client
# sends the user-agent "Google"; its OAuth client (DCR /register, /token) sends "OpenAuth".
GOOGLE_NETS = [ipaddress.ip_network(r) for r in (
    "66.249.64.0/19", "108.177.0.0/17", "64.233.160.0/19", "66.102.0.0/20", "72.14.192.0/18", "74.125.0.0/16",
    "173.194.0.0/16", "209.85.128.0/17", "216.58.192.0/19", "216.239.32.0/19", "172.217.0.0/16", "142.250.0.0/15",
    "2001:4860::/32", "2404:6800::/32", "2607:f8b0::/32", "2a00:1450::/32",
)]
GEMINI_USER_AGENTS = ("google", "openauth")

# OpenAI publishes the addresses ChatGPT apps (connectors) call from — ~400 prefixes, so they ship as a
# snapshot file and refresh_openai_ranges() swaps in the current list when the server starts.
OPENAI_SNAPSHOT = Path(__file__).with_name("chatgpt_connectors.json")


def _parse_prefixes(doc: Any) -> list:
    nets = []
    for prefix in doc.get("prefixes", []) if isinstance(doc, dict) else []:
        try:
            nets.append(ipaddress.ip_network(prefix.get("ipv4Prefix") or prefix.get("ipv6Prefix")))
        except (AttributeError, TypeError, ValueError):
            pass
    return nets


def _load_openai_snapshot() -> tuple[list, str | None]:
    try:
        doc = json.loads(OPENAI_SNAPSHOT.read_text())
    except (OSError, ValueError):
        return [], None
    return _parse_prefixes(doc), doc.get("creationTime")


OPENAI_NETS, OPENAI_RANGES_AS_OF = _load_openai_snapshot()


async def refresh_openai_ranges() -> None:
    """Best effort: replace the bundled snapshot with OpenAI's current list."""
    global OPENAI_NETS, OPENAI_RANGES_AS_OF
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(OPENAI_CONNECTOR_RANGES_URL, headers={"accept": "application/json"})
        resp.raise_for_status()
        doc = resp.json()
    except Exception as exc:   # offline, blocked or not JSON: keep the snapshot
        log.info("OpenAI connector ranges not refreshed (%s) — using the bundled snapshot", exc)
        return
    nets = _parse_prefixes(doc)
    if nets:
        OPENAI_NETS, OPENAI_RANGES_AS_OF = nets, doc.get("creationTime")
        log.info("OpenAI connector ranges: %d prefixes (list of %s)", len(nets), OPENAI_RANGES_AS_OF)


def openai_ranges_info() -> dict:
    return {"source": OPENAI_CONNECTOR_RANGES_URL, "prefixes": len(OPENAI_NETS), "as_of": OPENAI_RANGES_AS_OF}


APP_NAMES = {
    "anthropic": ("Claude", "Anthropic's cloud"),
    "openai": ("ChatGPT", "OpenAI's cloud"),
    "google": ("Gemini", "Google's cloud"),
    "claude-code": ("Claude Code", "your machine"),
}


def app_names(origin_kind: str | None = None, client_id: str | None = None,
              client_name: str | None = None) -> tuple[str, str]:
    """(app, where its requests come from) for event notes — from the caller's origin, else the OAuth client."""
    if origin_kind in APP_NAMES:
        return APP_NAMES[origin_kind]
    text = f"{client_id or ''} {client_name or ''}".lower()
    if "claude code" in text or "claude-code" in text:
        return APP_NAMES["claude-code"]
    if "chatgpt" in text or "openai" in text:
        return APP_NAMES["openai"]
    if "claude" in text or "anthropic" in text:
        return APP_NAMES["anthropic"]
    if "gemini" in text or (client_name or "").strip().lower() == "google":   # Gemini registers as "Google"
        return APP_NAMES["google"]
    return (client_name or "The client"), "the client's backend"


def lab(request: Request) -> dict:
    """Annotations a handler attaches to the event being captured for this request."""
    return request.scope.setdefault("lab", {})


def check(ann: dict, name: str, ok: bool | None, detail: str = "") -> bool:
    """Record one thing the server checked while handling this request (✓ ok, ✗ failed, • just a fact).
    Returns ok, so a handler can write `if not check(ann, ...): return error`."""
    ann.setdefault("checks", []).append({"name": name, "ok": ok, "detail": detail})
    return bool(ok)


def stored(ann: dict, name: str, detail: str) -> None:
    """Record something the server created, changed or deleted while handling this request."""
    ann.setdefault("stored", []).append({"name": name, "detail": detail})


def token_checks(ann: dict, info: dict, label: str = "access token") -> None:
    """Copy a token inspection's checks (signature, iss, aud, exp, …) into this event's checks."""
    for c in info.get("checks") or []:
        check(ann, f"{label} · {c['name']}", c["ok"], c["detail"])


def iso(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


# ---------------------------------------------------------------- where did a request come from?

def request_ip(scope: dict, cfg: Config) -> str | None:
    headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
    if cfg.trust_proxy_headers:
        if headers.get("x-real-ip"):
            return headers["x-real-ip"].strip()
        if headers.get("x-forwarded-for"):
            return headers["x-forwarded-for"].split(",")[0].strip()
    client = scope.get("client")
    return client[0] if client else None


def describe_browser(ua: str) -> str:
    u = ua.lower()
    if "iphone" in u or "ipad" in u:
        os_name = "iOS"
    elif "android" in u:
        os_name = "Android"
    elif "macintosh" in u or "mac os x" in u:
        os_name = "macOS"
    elif "windows" in u:
        os_name = "Windows"
    elif "linux" in u:
        os_name = "Linux"
    else:
        os_name = "unknown OS"
    if "claude/" in u and "electron" in u:
        app = "Claude Desktop (embedded window)"
    elif "claude" in u and ("iphone" in u or "android" in u):
        app = "Claude mobile (in-app browser)"
    elif "edg/" in u:
        app = "Edge"
    elif "crios/" in u or ("chrome/" in u and "chromium" not in u):
        app = "Chrome"
    elif "firefox/" in u or "fxios/" in u:
        app = "Firefox"
    elif "safari/" in u:
        app = "Safari"
    else:
        app = "Browser"
    return f"{app} on {os_name}"


def classify_origin(ip: str | None, ua: str | None, client_info: dict | None = None) -> dict:
    ua_l = (ua or "").lower()
    name = str((client_info or {}).get("name", "")).lower()
    addr = None
    if ip:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            pass
    if addr and any(addr in net for net in ANTHROPIC_NETS):
        kind, label = "anthropic", "Anthropic cloud (claude.ai · Desktop · mobile connector)"
    elif addr and any(addr in net for net in OPENAI_NETS):
        kind, label = "openai", "OpenAI cloud (ChatGPT app · web · desktop · mobile)"
    elif "claude-ai" in name or "claude-user" in ua_l or "anthropic" in ua_l:
        kind, label = "anthropic", "Anthropic cloud (by user-agent; IP outside the published range)"
    elif ua_l.startswith(("openai-mcp", "openai-connectors")) or "chatgpt" in name or name.startswith("openai"):
        kind, label = "openai", "OpenAI cloud (by user-agent; IP not in OpenAI's published list)"
    elif addr and any(addr in net for net in GOOGLE_NETS) and (ua_l in GEMINI_USER_AGENTS or "gemini" in name):
        kind, label = "google", "Google cloud (Gemini)"
    elif ua_l == "google" or "gemini" in name:
        kind, label = "google", "Google cloud (Gemini · by user-agent; IP outside Google's address blocks)"
    elif "claude-code" in name or "claude code" in name or "claude-code" in ua_l:
        kind, label = "claude-code", "Claude Code (direct from your machine)"
    elif "inspector" in name or "inspector" in ua_l:
        kind, label = "inspector", "MCP Inspector (direct)"
    elif ua_l.startswith("mozilla/"):
        kind, label = "browser", describe_browser(ua or "")
    elif ua_l:
        kind, label = "script", f"Script / SDK ({(ua or '').split(' ')[0][:40]})"
    else:
        kind, label = "unknown", "Unknown client (no user-agent)"
    return {"kind": kind, "label": label, "ip": ip, "user_agent": ua, "client_info": client_info}


# ---------------------------------------------------------------- redaction

def redact_headers(raw_headers: list[tuple[bytes, bytes]] | dict) -> dict[str, str]:
    items = raw_headers.items() if isinstance(raw_headers, dict) else (
        (k.decode("latin-1"), v.decode("latin-1")) for k, v in raw_headers
    )
    out: dict[str, str] = {}
    for key, value in items:
        k = key.lower()
        if k in ("authorization", "proxy-authorization"):
            scheme, _, cred = value.partition(" ")
            if scheme.lower() == "bearer":
                value = f"Bearer {redact_jwt(cred.strip())}"
            elif scheme.lower() == "basic":
                try:
                    client_id = base64.b64decode(cred).decode().split(":", 1)[0]
                    value = f"Basic ‹{client_id}:secret redacted›"
                except Exception:
                    value = "Basic ‹redacted›"
            else:
                value = redact_secret(value)
        elif k == "cookie":
            value = "; ".join(
                f"{part.split('=', 1)[0].strip()}=‹redacted›" for part in value.split(";") if part.strip()
            )
        elif k == "set-cookie":
            name, _, rest = value.partition("=")
            attrs = rest.split(";", 1)[1] if ";" in rest else ""
            value = f"{name}=‹redacted›;{attrs}"
        elif k in ("x-api-key", "x-auth-token"):
            value = redact_secret(value)
        out[k] = value if k not in out else f"{out[k]}, {value}"
    return out


SECRET_FIELDS = {"password": "mask", "client_secret": "secret", "refresh_token": "token", "access_token": "token",
                 "id_token": "token", "token": "token", "client_assertion": "token", "subject_token": "token"}


def redact_value(key: str, value: Any) -> Any:
    mode = SECRET_FIELDS.get(key)
    if mode is None or not isinstance(value, str):
        return value
    if mode == "mask":
        return "••••••••"
    if mode == "secret":
        return redact_secret(value)
    return redact_token_value(value)


def shrink(obj: Any) -> Any:
    """Redact secrets and shorten huge strings while keeping the JSON structure."""
    if isinstance(obj, dict):
        return {k: shrink(redact_value(k, v)) for k, v in obj.items()}
    if isinstance(obj, list):
        if len(obj) > 200:
            return [shrink(v) for v in obj[:200]] + [f"… {len(obj) - 200} more items"]
        return [shrink(v) for v in obj]
    return _short(obj)


def _short(value: Any) -> Any:
    if isinstance(value, str) and len(value) > MAX_STRING_CHARS:
        return value[:MAX_STRING_CHARS] + f"… ‹{len(value) - MAX_STRING_CHARS:,} more chars not stored in the log›"
    return value


def parse_body(raw: bytes, content_type: str, truncated: bool) -> tuple[Any, str | None]:
    if not raw:
        return None, None
    ct = content_type.lower()
    note = "body larger than 512 KB — only the start was captured" if truncated else None
    if "multipart/form-data" in ct:
        return None, f"multipart upload ({len(raw):,} bytes) — file contents not stored in the log"
    if "application/x-www-form-urlencoded" in ct:
        return shrink(dict(parse_qsl(raw.decode("utf-8", "replace"), keep_blank_values=True))), note
    if "json" in ct:
        try:
            return shrink(json.loads(raw)), note
        except Exception:
            pass
    if "text/html" in ct:
        return None, f"HTML page ({len(raw):,} bytes) — rendered in the browser"
    if "text/event-stream" in ct:
        return _short(raw.decode("utf-8", "replace")), note
    try:
        return _short(raw.decode("utf-8")), note
    except UnicodeDecodeError:
        return None, f"binary body ({len(raw):,} bytes)"


# ---------------------------------------------------------------- event hub

EVENT_DEFAULTS = {
    "kind": "dashboard", "step": "unknown", "title": "", "summary": "", "from": "client", "to": "oauth",
    "observed": True, "status": None, "duration_ms": None, "user": None,
    "origin": {"kind": "unknown", "label": "", "ip": None, "user_agent": None, "client_info": None},
    "era": None, "protocol_version": None, "mcp_method": None, "tool_name": None, "flow_id": None,
    "client_id": None, "client_name": None, "auth": None,
    "request": {"headers": {}, "body": None}, "response": None, "token": None, "issued": None,
    "checks": [], "stored": [], "notes": [],
}


class EventHub:
    """Streams every captured event ONCE to the dashboards that may see it — with its full payload.

    Nothing is written to the database. The hub keeps the last few hundred events in memory only to
    attach anonymous steps to the user once they sign in, and so a dashboard whose connection dropped
    can fill the gap. A freshly loaded dashboard starts empty; a restart clears the buffer.
    """

    def __init__(self, db, cfg: Config, keep: int = 300):
        self.db = db
        self.cfg = cfg
        self.seq = 0
        self._recent: deque[dict] = deque(maxlen=keep)
        self._subs: dict[int, tuple[asyncio.Queue, dict | None, str | None]] = {}   # queue, viewer, session id
        self._next_sub = 0

    async def init(self) -> None:
        # Earlier versions stored events in MongoDB; drop that collection so nothing lingers.
        try:
            await self.db.db.drop_collection("events")
        except Exception:
            pass

    @staticmethod
    def visible(ev: dict, viewer: dict | None) -> bool:
        if not viewer:
            return False
        if viewer.get("role") == "admin":
            return True
        user = ev.get("user") or {}
        return bool(user) and user.get("id") == viewer.get("id")

    async def publish(self, ev: dict) -> dict:
        full = {**EVENT_DEFAULTS, **ev}
        self.seq += 1
        full["seq"] = self.seq
        full["id"] = full.get("id") or new_id("evt")
        full["ts"] = full.get("ts") or iso()
        self._recent.append(full)
        self._broadcast(full)
        return full

    def _broadcast(self, ev: dict) -> None:
        for queue, viewer, _sid in list(self._subs.values()):
            if self.visible(ev, viewer):
                self._offer(queue, ("lab-event", ev))

    def broadcast_raw(self, name: str, data: dict) -> None:
        for queue, _viewer, _sid in list(self._subs.values()):
            self._offer(queue, (name, data))

    def end_session(self, sid: str) -> int:
        """Tell every live stream of one sign-in session that it is over (they close). Returns how many."""
        ended = 0
        for queue, _viewer, sub_sid in list(self._subs.values()):
            if sub_sid == sid:
                self._offer(queue, ("session-ended", {"reason": "An admin ended this session. Sign in again."}))
                ended += 1
        return ended

    @staticmethod
    def _offer(queue: asyncio.Queue, item: tuple) -> None:
        try:
            queue.put_nowait(item)
        except asyncio.QueueFull:
            pass

    def subscribe(self, viewer: dict | None, sid: str | None = None) -> tuple[int, asyncio.Queue]:
        self._next_sub += 1
        queue: asyncio.Queue = asyncio.Queue(maxsize=500)
        self._subs[self._next_sub] = (queue, viewer, sid)
        return self._next_sub, queue

    def unsubscribe(self, sub_id: int) -> None:
        self._subs.pop(sub_id, None)

    async def attribute(self, user: dict, *, flow_id: str | None = None, client_id: str | None = None) -> int:
        """Retroactive attribution: once someone signs in, earlier anonymous events of the same
        OAuth flow (and the registration of the client that started it) become theirs — and are
        streamed again to that user's dashboard."""
        changed = 0
        for ev in self._recent:
            if ev.get("user"):
                continue
            same_flow = flow_id and ev.get("flow_id") == flow_id
            same_client = client_id and ev.get("client_id") == client_id and ev.get("step") in ("oauth.register", "oauth.cimd_fetch")
            if same_flow or same_client:
                ev["user"] = user
                self._broadcast(ev)
                changed += 1
        return changed

    async def recent(self, viewer: dict, limit: int = 200) -> list[dict]:
        visible = [ev for ev in reversed(self._recent) if self.visible(ev, viewer)]
        return visible[: max(1, min(limit, len(self._recent) or 1))]

    async def get(self, event_id: str, viewer: dict) -> dict | None:
        for ev in self._recent:
            if ev["id"] == event_id:
                return ev if self.visible(ev, viewer) else None
        return None

    async def clear(self) -> None:
        self._recent.clear()


# ---------------------------------------------------------------- capture middleware

def default_step(method: str, path: str) -> tuple[str, str, str]:
    """(kind, step, to) for requests a handler didn't annotate."""
    if path.startswith("/.well-known/oauth-protected-resource"):
        return "discovery", "discovery.protected_resource", "mcp"
    if path in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration") or \
            path.startswith("/.well-known/oauth-authorization-server") or path.startswith("/.well-known/openid-configuration"):
        return "discovery", "discovery.authorization_server", "oauth"
    if path.startswith("/.well-known/jwks"):
        return "discovery", "discovery.jwks", "oauth"
    if path.startswith("/.well-known/"):
        return "discovery", "discovery.other", "oauth"
    if path.startswith("/mcp"):
        return "mcp", f"mcp.http_{method.lower()}", "mcp"
    if path.startswith("/register"):
        return "oauth", "oauth.register", "oauth"
    if path.startswith("/authorize"):
        return "oauth", "oauth.authorize", "oauth"
    if path.startswith("/token"):
        return "oauth", "oauth.token", "oauth"
    if path.startswith("/revoke"):
        return "oauth", "oauth.revoke", "oauth"
    if path.startswith("/userinfo"):
        return "oauth", "oauth.userinfo", "oauth"
    if path.startswith("/oauth/google/start"):
        return "google", "google.start", "oauth"
    if path.startswith("/oauth/google/callback"):
        return "google", "google.callback", "oauth"
    if path.startswith("/logout"):
        return "dashboard", "dashboard.logout", "mcp"
    return "login", "login.page", "oauth"


BROWSER_ENDPOINTS = ("/authorize", "/login", "/oauth/google/")


class CaptureMiddleware:
    def __init__(self, app, hub_getter, cfg: Config):
        self.app = app
        self.hub_getter = hub_getter   # the hub is created in the lifespan, after middleware is built
        self.cfg = cfg

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        # POST / is captured too: it's what a client sends when it was given the bare domain instead of /mcp.
        wrong_url = path == "/" and scope.get("method") == "POST"
        if scope["type"] != "http" or not (path.startswith(CAPTURE_PREFIXES) or wrong_url):
            await self.app(scope, receive, send)
            return

        started = time.time()
        t0 = time.perf_counter()
        scope["lab"] = {}
        req_body = bytearray()
        req_truncated = False
        res: dict[str, Any] = {"status": None, "headers": [], "body": bytearray(), "truncated": False}

        async def recv():
            nonlocal req_truncated
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                if len(req_body) + len(chunk) <= MAX_CAPTURE_BYTES:
                    req_body.extend(chunk)
                else:
                    req_truncated = True
            return message

        async def snd(message):
            if message["type"] == "http.response.start":
                res["status"] = message["status"]
                res["headers"] = message.get("headers", [])
            elif message["type"] == "http.response.body":
                chunk = message.get("body", b"")
                if len(res["body"]) + len(chunk) <= MAX_CAPTURE_BYTES:
                    res["body"].extend(chunk)
                else:
                    res["truncated"] = True
            await send(message)

        try:
            await self.app(scope, recv, snd)
        finally:
            try:
                await self._record(scope, started, t0, bytes(req_body), req_truncated, res)
            except Exception as exc:
                log.exception("capture failed: %s", exc)

    async def _record(self, scope, started, t0, req_body, req_truncated, res) -> None:
        ann: dict = scope.get("lab", {})
        if ann.get("skip"):
            return
        method = scope.get("method", "GET")
        path = scope.get("path", "")
        query_string = scope.get("query_string", b"").decode("latin-1")
        raw_headers = scope.get("headers", [])
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in raw_headers}
        ip = request_ip(scope, self.cfg)
        origin = classify_origin(ip, headers.get("user-agent"), ann.get("client_info"))

        kind, step, to = default_step(method, path)
        kind = ann.get("kind", kind)
        step = ann.get("step", step)
        if path.startswith(BROWSER_ENDPOINTS):
            frm = "client"
        else:
            frm = "anthropic" if origin["kind"] in CLOUD_KINDS else "client"
        if kind == "dashboard":
            frm = "dashboard"

        req_ct = headers.get("content-type", "")
        req_parsed, req_note = parse_body(req_body, req_ct, req_truncated)
        res_headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in res["headers"]}
        res_parsed, res_note = parse_body(bytes(res["body"]), res_headers.get("content-type", ""), res["truncated"])

        user = ann.get("user")
        status = res["status"]
        title = ann.get("title") or f"{method} {path}"
        summary = ann.get("summary")
        if not summary and isinstance(res_parsed, dict) and res_parsed.get("error"):
            error = res_parsed["error"]
            if isinstance(error, dict):   # JSON-RPC error object
                summary = f"{status} · JSON-RPC {error.get('code')}: {str(error.get('message', ''))[:90]}"
            else:                         # OAuth error
                summary = f"{status} · {error}" + (f" — {res_parsed['error_description']}" if res_parsed.get("error_description") else "")
        if not summary:
            summary = " · ".join(
                str(x) for x in (status, (user or {}).get("username") or "anonymous", origin["label"]) if x is not None
            )
        event = {
            "kind": kind,
            "step": step,
            "title": title,
            "summary": summary,
            "from": ann.get("from", frm),
            "to": ann.get("to", to),
            "observed": True,
            "status": status,
            "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            "ts": iso(started),
            "user": user,
            "origin": origin,
            "era": ann.get("era"),
            "protocol_version": ann.get("protocol_version"),
            "mcp_method": ann.get("mcp_method"),
            "tool_name": ann.get("tool_name"),
            "flow_id": ann.get("flow_id"),
            "client_id": ann.get("client_id"),
            "client_name": ann.get("client_name"),
            "auth": ann.get("auth"),
            "request": {
                "method": method,
                "url": f"{self.cfg.public_base_url}{path}" + (f"?{query_string}" if query_string else ""),
                "headers": redact_headers(raw_headers),
                "query": shrink(dict(parse_qsl(query_string, keep_blank_values=True))),
                "body": req_parsed,
                **({"body_note": req_note} if req_note else {}),
            },
            "response": {
                "status": status,
                "headers": redact_headers(res["headers"]),
                "body": res_parsed,
                **({"body_note": res_note} if res_note else {}),
            },
            "token": ann.get("token"),
            "issued": ann.get("issued"),
            "checks": ann.get("checks", []),
            "stored": ann.get("stored", []),
            "notes": ann.get("notes", []),
        }
        hub: EventHub = self.hub_getter()
        await hub.publish(event)
        for follow in ann.get("followups", []):
            follow.setdefault("origin", origin)
            follow.setdefault("user", user)
            follow.setdefault("flow_id", ann.get("flow_id"))
            follow.setdefault("client_id", ann.get("client_id"))
            follow.setdefault("client_name", ann.get("client_name"))
            await hub.publish(follow)
        if ann.get("attribute"):
            await hub.attribute(**ann["attribute"])
