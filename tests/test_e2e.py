"""End-to-end: start the real server, then play Claude's part (and the browser's) over HTTP.

Needs a local MongoDB (mongodb://127.0.0.1:27017); uses the database `mcp_auth_lab_test`.
Run:  .venv/bin/pytest -q
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

ROOT = Path(__file__).resolve().parent.parent
CALLBACK = "https://claude.ai/api/mcp/auth_callback"
PASSWORD = "test-user-pass"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


SERVER_ENV: dict[str, str] = {}   # the test server's environment, for starting a second process like it


@contextlib.contextmanager
def restarted_server():
    """A second server process with the same signing key and database but empty memory — like after a deploy."""
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port), "--log-level", "warning"],
                            cwd=ROOT, env={**SERVER_ENV, "PUBLIC_BASE_URL": url})
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{url}/healthz").status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        yield url
    finally:
        proc.terminate()
        proc.wait(10)


@pytest.fixture(scope="session")
def base(tmp_path_factory):
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    env = {**os.environ, "PUBLIC_BASE_URL": url, "MONGO_DB": "mcp_auth_lab_test", "SEED_USER_PASSWORD": PASSWORD,
           "SEED_ADMIN_PASSWORD": "test-admin-pass", "ACCESS_TOKEN_TTL": "900", "MCP_AUTH_MODE": "lazy",
           "JWT_PRIVATE_KEY_FILE": str(tmp_path_factory.mktemp("keys") / "k.pem")}
    SERVER_ENV.update(env)
    subprocess.run([sys.executable, "-c", "import pymongo; pymongo.MongoClient().drop_database('mcp_auth_lab_test')"],
                   check=True, env=env)
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port), "--log-level", "warning"],
                            cwd=ROOT, env=env)
    for _ in range(100):
        try:
            if httpx.get(f"{url}/healthz").status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    # The app seeds only admin and alice; the multi-user tests add their people the way an admin would.
    admin = admin_browser(url)
    for username in ("bobur", "jisoo", "dilnoza"):
        r = admin.post("/api/users", json={"username": username, "name": username.title(),
                                           "email": f"{username}@example.com", "password": PASSWORD})
        assert r.status_code == 201, r.text
    yield url
    proc.terminate()
    proc.wait(10)


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def rpc(method: str, rid: int | None = 1, **params) -> dict:
    msg = {"jsonrpc": "2.0", "method": method, "params": params}
    if rid is not None:
        msg["id"] = rid
    return msg


def modern(method: str, rid: int = 1, **params) -> tuple[dict, dict]:
    params["_meta"] = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                       "io.modelcontextprotocol/clientInfo": {"name": "pytest-modern", "version": "1"},
                       "io.modelcontextprotocol/clientCapabilities": {}}
    headers = {"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method, "Accept": "application/json, text/event-stream"}
    if "name" in params:
        headers["Mcp-Name"] = params["name"]
    return rpc(method, rid, **params), headers


def sign_in_via_popup(base: str, client_id: str, redirect_uri: str, username: str = "alice",
                      password: str = PASSWORD) -> tuple[str, str, httpx.Client]:
    """Play the browser: /authorize → login → consent → 302. Returns (code, verifier, browser)."""
    verifier, challenge = pkce()
    browser = httpx.Client(base_url=base, follow_redirects=False)
    r = browser.get("/authorize", params={
        "response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri, "state": "st-123",
        "code_challenge": challenge, "code_challenge_method": "S256", "scope": "files:read offline_access",
        "resource": f"{base}/mcp"}, headers={"user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0"})
    assert r.status_code == 200, r.text
    if "Sign in to connect" in r.text:
        csrf = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
        flow_id = re.search(r'name="flow_id" value="([^"]+)"', r.text).group(1)
        r = browser.post("/login", data={"csrf": csrf, "flow_id": flow_id, "username": username, "password": password})
        assert r.status_code == 303, r.text
        r = browser.get(r.headers["location"])
    assert "Allow" in r.text and r.status_code == 200, r.text
    csrf = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
    flow_id = re.search(r'name="flow_id" value="([^"]+)"', r.text).group(1)
    r = browser.post("/authorize/consent", data={"flow_id": flow_id, "csrf": csrf, "decision": "allow"})
    assert r.status_code == 302, r.text
    location = r.headers["location"]
    assert location.startswith(redirect_uri.split("?")[0].rsplit(":", 1)[0]) or location.startswith(redirect_uri)
    q = parse_qs(urlsplit(location).query)
    assert q["state"] == ["st-123"] and q["iss"] == [base]
    return q["code"][0], verifier, browser


def test_lazy_auth_full_flow(base):
    claude = httpx.Client(base_url=base, headers={"user-agent": "claude-ai-test"})

    # 1. connect without any token (legacy handshake)
    r = claude.post("/mcp", json=rpc("initialize", protocolVersion="2025-11-25", capabilities={},
                                     clientInfo={"name": "claude-ai", "version": "0.1.0"}))
    assert r.status_code == 200 and r.json()["result"]["protocolVersion"] == "2025-11-25"
    sid = r.headers["mcp-session-id"]
    h = {"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-11-25"}
    assert claude.post("/mcp", json=rpc("notifications/initialized", None), headers=h).status_code == 202
    tools = claude.post("/mcp", json=rpc("tools/list", 2), headers=h).json()["result"]["tools"]
    assert [t["name"] for t in tools] == ["whoami", "list_files", "read_file"]
    assert all(t["annotations"]["readOnlyHint"] is True and t["annotations"]["destructiveHint"] is False for t in tools)
    who = claude.post("/mcp", json=rpc("tools/call", 3, name="whoami", arguments={}), headers=h).json()
    assert '"authenticated": false' in who["result"]["content"][0]["text"]

    # 2. protected tool without token → 401 challenge (this is what makes Claude show "Connect")
    r = claude.post("/mcp", json=rpc("tools/call", 4, name="list_files", arguments={}), headers=h)
    assert r.status_code == 401
    www = r.headers["www-authenticate"]
    assert 'resource_metadata="' + base + '/.well-known/oauth-protected-resource/mcp"' in www and 'scope="files:read"' in www

    # 3. discovery + registration
    prm = claude.get("/.well-known/oauth-protected-resource/mcp").json()
    assert prm["resource"] == f"{base}/mcp" and prm["authorization_servers"] == [base]
    asm = claude.get("/.well-known/oauth-authorization-server").json()
    assert asm["code_challenge_methods_supported"] == ["S256"] and asm["client_id_metadata_document_supported"] is True
    assert "none" in asm["token_endpoint_auth_methods_supported"]
    reg = claude.post("/register", json={"client_name": "Claude", "redirect_uris": [CALLBACK],
                                         "grant_types": ["authorization_code", "refresh_token"],
                                         "token_endpoint_auth_method": "none", "application_type": "web"})
    assert reg.status_code == 201 and "client_secret" not in reg.json()
    client_id = reg.json()["client_id"]

    # 4. the popup (browser) and the code exchange (Anthropic's backend)
    code, verifier, browser = sign_in_via_popup(base, client_id, CALLBACK)
    bad = claude.post("/token", data={"grant_type": "authorization_code", "code": code, "client_id": client_id,
                                      "redirect_uri": CALLBACK, "code_verifier": "wrong" * 10})
    assert bad.status_code == 400 and bad.json()["error"] == "invalid_grant"
    tok = claude.post("/token", data={"grant_type": "authorization_code", "code": code, "client_id": client_id,
                                      "redirect_uri": CALLBACK, "code_verifier": verifier, "resource": f"{base}/mcp"})
    assert tok.status_code == 200, tok.text
    tokens = tok.json()
    assert tokens["token_type"] == "Bearer" and tokens["refresh_token"].startswith("rt_")

    # 5. upload a file from the dashboard (same browser = same SSO session)
    up = browser.post("/api/files", files={"file": ("notes.md", "# Notes\n- ship the lab\n" * 3, "text/markdown")})
    assert up.status_code == 201, up.text
    assert browser.post("/api/files", files={"file": ("evil.exe", b"MZ\x00", "application/octet-stream")}).status_code == 400
    assert browser.post("/api/files", files={"file": ("bin.txt", b"a\x00b", "text/plain")}).json()["error"] == "binary_content"
    assert browser.post("/api/files", files={"file": ("latin.txt", "caf\xe9".encode("latin-1"), "text/plain")}).json()["error"] == "not_utf8"

    # 6. retry with the token — same legacy session
    auth = {**h, "Authorization": f"Bearer {tokens['access_token']}"}
    listed = claude.post("/mcp", json=rpc("tools/call", 5, name="list_files", arguments={}), headers=auth).json()
    assert "notes.md" in listed["result"]["content"][0]["text"]
    page = claude.post("/mcp", json=rpc("tools/call", 6, name="read_file",
                                        arguments={"file": "notes.md", "offset": 0, "max_chars": 20}), headers=auth).json()
    assert "chars remain" in page["result"]["content"][0]["text"] and page["result"]["isError"] is False
    missing = claude.post("/mcp", json=rpc("tools/call", 7, name="read_file", arguments={"file": "nope.md"}), headers=auth).json()
    assert missing["result"]["isError"] is True

    # 7. a forged token is rejected with 401
    forged = tokens["access_token"][:-4] + ("AAAA" if not tokens["access_token"].endswith("AAAA") else "BBBB")
    r = claude.post("/mcp", json=rpc("tools/list", 8), headers={**h, "Authorization": f"Bearer {forged}"})
    assert r.status_code == 401 and "invalid_token" in r.headers["www-authenticate"]

    # 8. refresh with rotation; replaying the old refresh token revokes the family
    ref = claude.post("/token", data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
                                      "client_id": client_id})
    assert ref.status_code == 200 and ref.json()["refresh_token"] != tokens["refresh_token"]
    again = claude.post("/token", data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
                                        "client_id": client_id})
    assert again.json()["error"] == "invalid_grant"
    family = claude.post("/token", data={"grant_type": "refresh_token", "refresh_token": ref.json()["refresh_token"],
                                         "client_id": client_id})
    assert family.json()["error"] == "invalid_grant"

    # 9. modern (2026-07-28) stateless requests with the same access token
    body, mh = modern("tools/call", 9, name="list_files", arguments={})
    r = claude.post("/mcp", json=body, headers={**mh, "Authorization": f"Bearer {tokens['access_token']}"})
    assert r.status_code == 200 and r.json()["result"]["resultType"] == "complete"
    assert "mcp-session-id" not in r.headers
    body, mh = modern("tools/list", 10)
    res = claude.post("/mcp", json=body, headers=mh).json()["result"]
    assert res["cacheScope"] == "public" and res["ttlMs"] > 0
    body, mh = modern("tools/call", 11, name="whoami", arguments={})
    r = claude.post("/mcp", json=body, headers={**mh, "Mcp-Name": "list_files"})
    assert r.status_code == 400 and r.json()["error"]["code"] == -32020
    body, _ = modern("tools/list", 12)
    body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = "1999-01-01"
    r = claude.post("/mcp", json=body, headers={"MCP-Protocol-Version": "1999-01-01", "Mcp-Method": "tools/list"})
    assert r.status_code == 400 and r.json()["error"]["code"] == -32022
    body, mh = modern("resources/list", 13)
    assert claude.post("/mcp", json=body, headers=mh).status_code == 404

    # 10. replaying an authorization code revokes everything minted from it (fresh flow)
    code2, verifier2, _ = sign_in_via_popup(base, client_id, CALLBACK)
    form2 = {"grant_type": "authorization_code", "code": code2, "client_id": client_id, "redirect_uri": CALLBACK,
             "code_verifier": verifier2}
    tokens2 = claude.post("/token", data=form2).json()
    assert claude.post("/token", data=form2).json()["error"] == "invalid_grant"
    r = claude.post("/mcp", json=rpc("tools/list", 14), headers={**h, "Authorization": f"Bearer {tokens2['access_token']}"})
    assert r.status_code == 401
    assert claude.post("/token", data={"grant_type": "refresh_token", "refresh_token": tokens2["refresh_token"],
                                       "client_id": client_id}).json()["error"] == "invalid_grant"

    # 11. the dashboard sees alice's events, including the anonymous ones attributed after sign-in
    events = browser.get("/api/events").json()["events"]
    steps = {e["step"] for e in events}
    assert {"oauth.authorize", "login.password", "oauth.consent", "oauth.token", "mcp.tools/call"} <= steps, steps
    assert "oauth.register" in steps          # retroactively attributed via client_id
    detail = browser.get(f"/api/events/{next(e['id'] for e in events if e['step'] == 'oauth.token' and e['status'] == 200)}").json()
    assert "PKCE verified" in " ".join(detail["notes"])
    assert "signature redacted" in detail["issued"]["access_token"]["raw_redacted"]
    # what the server checked and stored at each step (the dashboard's Overview lists these)
    token_checks = {c["name"]: c["ok"] for c in detail["checks"]}
    assert token_checks["client"] and token_checks["code"] and token_checks["code unused"] and token_checks["PKCE"], detail["checks"]
    assert any(s["name"] == "refresh token" and "SHA-256 hash" in s["detail"] for s in detail["stored"]), detail["stored"]
    authorize = browser.get(f"/api/events/{next(e['id'] for e in events if e['step'] == 'oauth.authorize')}").json()
    assert {"client_id", "redirect_uri", "code_challenge", "code_challenge_method", "resource"} <= \
        {c["name"] for c in authorize["checks"] if c["ok"]}, authorize["checks"]
    assert any(s["name"] == "flow" for s in authorize["stored"])
    call = browser.get(f"/api/events/{next(e['id'] for e in events if e['step'] == 'mcp.tools/call' and e['auth'] == 'valid')}").json()
    assert {"access token · signature", "access token · aud", "access token · exp", "access token · revocation"} <= \
        {c["name"] for c in call["checks"] if c["ok"]}, call["checks"]
    # the legacy session that identifies these calls: stored at initialize, checked on every later call
    legacy = browser.get(f"/api/events/{next(e['id'] for e in events if e['step'] == 'mcp.tools/call' and e['auth'] == 'valid' and e['era'] == 'legacy')}").json()
    assert any(c["name"] == "Mcp-Session-Id" and c["ok"] for c in legacy["checks"]), legacy["checks"]
    admin = admin_browser(base)   # the handshake was anonymous: only an admin sees it
    init = next(e for e in admin.get("/api/events").json()["events"] if e["step"] == "mcp.initialize" and sid[8:16] in e["summary"])
    init = admin.get(f"/api/events/{init['id']}").json()
    assert any(s["name"] == "MCP session" and sid[8:16] in s["detail"] for s in init["stored"]), init["stored"]
    sessions = browser.get("/api/sessions").json()
    assert sessions["browser_sessions"] and sessions["mcp_sessions"]
    me = browser.get("/api/me").json()
    assert me["authenticated"] and me["user"]["username"] == "alice" and me["token"]["valid"]


    # 12. the `test` collection: one readable record per sign-in, with every value the flow used
    import pymongo
    records = pymongo.MongoClient()["mcp_auth_lab_test"]["test"]
    record = None
    for _ in range(50):   # written in the background
        record = records.find_one({"step3_consent_and_code.authorization_code_generated": code})
        if record and len(record.get("refresh_history", [])) >= 3:
            break
        time.sleep(0.1)
    assert record and record["status"] == "tokens_issued", record
    step1, step4 = record["step1_authorize_request"], record["step4_token_request"]
    assert step1["redirect_uri_callback"] == CALLBACK and step1["code_challenge_method"] == "S256"
    assert step1["full_url"].startswith(f"{base}/authorize?")
    assert record["step2_user_sign_in"]["method"] == "password"
    assert record["step3_consent_and_code"]["callback_url_sent_to_browser"].startswith(f"{CALLBACK}?code={code}")
    assert step4["code_verifier_received"] == verifier and step4["pkce"]["match"] is True
    assert step4["pkce"]["sha256_of_code_verifier_base64url"] == step1["code_challenge_from_app"]
    assert record["step5_tokens_issued"]["access_token_claims"]["aud"] == f"{base}/mcp"
    results = [entry["result"] for entry in record["refresh_history"]]
    assert results[0].startswith("new tokens issued") and "already used" in results[1] and "revoked" in results[2], results
    saved = json.dumps(record, default=str)
    for never_stored in (PASSWORD, tokens["access_token"], tokens["refresh_token"], ref.json()["refresh_token"]):
        assert never_stored not in saved

def test_cimd_and_loopback_redirect(base):
    """Claude Code style: client_id is an https URL (fetched live from claude.ai) + a loopback redirect."""
    client_id = "https://claude.ai/oauth/claude-code-client-metadata"
    redirect = "http://localhost:53682/callback"
    code, verifier, _ = sign_in_via_popup(base, client_id, redirect, username="bobur")
    tok = httpx.post(f"{base}/token", data={"grant_type": "authorization_code", "code": code, "client_id": client_id,
                                            "redirect_uri": redirect, "code_verifier": verifier})
    assert tok.status_code == 200, tok.text
    who = httpx.post(f"{base}/mcp", json=rpc("initialize", protocolVersion="2025-06-18", capabilities={},
                                             clientInfo={"name": "claude-code", "version": "2"}),
                     headers={"Authorization": f"Bearer {tok.json()['access_token']}"})
    assert who.status_code == 200


def admin_browser(base: str) -> httpx.Client:
    """A dashboard session as the seeded admin (admins see every event, anonymous ones included)."""
    browser = httpx.Client(base_url=base, follow_redirects=False)
    browser.cookies.set("lab_csrf", "t-csrf")
    r = browser.post("/login", data={"csrf": "t-csrf", "next": "/", "username": "admin", "password": "test-admin-pass"})
    assert r.status_code == 303, r.text
    return browser


def test_origin_classification():
    from app.events import classify_origin
    assert classify_origin("20.78.130.49", "Python/3.14 aiohttp/3.14.4")["kind"] == "openai"   # OpenAI's published list
    assert classify_origin("203.0.113.9", "openai-mcp/1.0.0")["kind"] == "openai"              # by user-agent
    assert classify_origin("160.79.106.18", "python-httpx/0.28.1")["kind"] == "anthropic"
    assert classify_origin("203.0.113.9", "python-httpx/0.28.1")["kind"] == "script"
    assert classify_origin("2001:db8::1", "curl/8.7.1")["kind"] == "script"                    # v6 vs v4 lists
    # Gemini: its MCP client says "Google", its OAuth client "OpenAuth", both from Google's own address blocks
    assert classify_origin("66.249.82.166", "Google")["kind"] == "google"
    assert classify_origin("108.177.69.136", "OpenAuth")["kind"] == "google"
    assert classify_origin("203.0.113.9", "Google")["kind"] == "google"                        # by user-agent
    assert classify_origin("203.0.113.9", "OpenAuth")["kind"] == "script"                      # needs Google's IPs
    googlebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
    assert classify_origin("66.249.66.1", googlebot)["kind"] == "browser"                       # a crawler isn't Gemini


def test_chatgpt_style_client(base):
    """ChatGPT: a CIMD client_id on chatgpt.com (fetched live), PKCE-only, every call from OpenAI's cloud."""
    client_id = "https://chatgpt.com/oauth/client.json"
    redirect = "https://chatgpt.com/connector_platform_oauth_redirect"
    openai = {"user-agent": "openai-mcp/1.0.0"}
    init = rpc("initialize", protocolVersion="2025-06-18", capabilities={},
               clientInfo={"name": "openai-mcp", "version": "1.0.0"})

    # Given the bare domain, ChatGPT posts its MCP messages to / → a JSON-RPC 404 naming the real endpoint.
    r = httpx.post(base, json=init, headers=openai)
    assert r.status_code == 404 and r.json()["id"] == 1 and r.json()["error"]["message"].endswith(f"{base}/mcp")

    code, verifier, _ = sign_in_via_popup(base, client_id, redirect, username="jisoo")
    tok = httpx.post(f"{base}/token", headers={"user-agent": "openai-connectors-oauth/1.0"}, data={
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "code_verifier": verifier,
        "client_id": client_id, "resource": f"{base}/mcp"})
    assert tok.status_code == 200, tok.text
    r = httpx.post(f"{base}/mcp", json=init, headers={**openai, "Authorization": f"Bearer {tok.json()['access_token']}"})
    assert r.status_code == 200, r.text
    # An empty body is only a parse error for a caller that is already signed in.
    r = httpx.post(f"{base}/mcp", content=b"", headers={"Authorization": f"Bearer {tok.json()['access_token']}"})
    assert r.status_code == 400 and r.json()["error"]["code"] == -32700

    admin = admin_browser(base)
    client = next(c for c in admin.get("/api/clients").json()["clients"] if c["client_id"] == client_id)
    assert client["token_endpoint_auth_method"] == "none" and client["declared_auth_method"] == "private_key_jwt"
    events = admin.get("/api/events").json()["events"]
    wrong = next(e for e in events if e["step"] == "mcp.wrong_url")
    assert wrong["origin"]["kind"] == "openai" and wrong["from"] == "anthropic" and wrong["status"] == 404
    token_event = next(e for e in events if e["step"] == "oauth.token" and e["client_id"] == client_id)
    assert token_event["origin"]["kind"] == "openai" and token_event["from"] == "anthropic"
    mcp_event = next(e for e in events if e["step"] == "mcp.initialize" and e["origin"]["kind"] == "openai")
    assert (mcp_event["from"], mcp_event["to"], mcp_event["status"]) == ("anthropic", "mcp", 200)


def test_gemini_style_client(base):
    """Gemini: registers with DCR as "Google" (with a client secret), OAuth calls say "OpenAuth", MCP calls say "Google"."""
    redirect = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test"
    oauth_ua, mcp_ua = {"user-agent": "OpenAuth"}, {"user-agent": "Google"}
    reg = httpx.post(f"{base}/register", headers=oauth_ua, json={
        "client_name": "Google", "redirect_uris": [redirect], "grant_types": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_method": "client_secret_post"})
    assert reg.status_code == 201, reg.text
    client_id, secret = reg.json()["client_id"], reg.json()["client_secret"]
    code, verifier, _ = sign_in_via_popup(base, client_id, redirect, username="jisoo")
    tok = httpx.post(f"{base}/token", headers=oauth_ua, data={
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "code_verifier": verifier,
        "client_id": client_id, "client_secret": secret})
    assert tok.status_code == 200, tok.text
    init = rpc("initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={"name": "google", "version": "1"})
    r = httpx.post(f"{base}/mcp", json=init, headers={**mcp_ua, "Authorization": f"Bearer {tok.json()['access_token']}"})
    assert r.status_code == 200, r.text

    admin = admin_browser(base)
    events = admin.get("/api/events").json()["events"]
    mcp_event = next(e for e in events if e["step"] == "mcp.initialize" and e["origin"]["kind"] == "google")
    assert (mcp_event["from"], mcp_event["to"], mcp_event["status"]) == ("anthropic", "mcp", 200)   # drawn from the cloud
    token_event = next(e for e in events if e["step"] == "oauth.token" and e["client_id"] == client_id)
    detail = admin.get(f"/api/events/{token_event['id']}").json()
    assert any(c["name"] == "client" and c["ok"] and "client_secret_post" in c["detail"] for c in detail["checks"])


def test_legacy_session_survives_a_restart(base):
    """Mcp-Session-Id carries an HMAC: after a restart the server rebuilds the session instead of answering 404 (which
    made every Gemini backend re-initialize after each deploy). Forged, cut-short and ended sessions still get 404."""
    init = rpc("initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={"name": "google", "version": "1"})
    r = httpx.post(f"{base}/mcp", json=init, headers={"user-agent": "Google"})
    sid = r.headers["mcp-session-id"]
    assert len(sid) == 32 and set(sid) <= set("0123456789abcdef")    # the shape of a UUID's hex: Gemini carries it intact
    h = {"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-06-18", "user-agent": "Google"}
    forged = {**h, "Mcp-Session-Id": sid[:-1] + ("0" if sid[-1] != "0" else "1")}
    assert httpx.post(f"{base}/mcp", json=rpc("tools/list", 2), headers=forged).status_code == 404
    cut = {**h, "Mcp-Session-Id": sid[:24]}
    assert httpx.post(f"{base}/mcp", json=rpc("tools/list", 2), headers=cut).status_code == 404
    admin = admin_browser(base)
    cut_event = next(e for e in admin.get("/api/events").json()["events"] if e["status"] == 404 and e["mcp_method"] == "tools/list")
    checks = admin.get(f"/api/events/{cut_event['id']}").json()["checks"]
    assert any("cut it short" in c["detail"] for c in checks), checks       # the 404 says what the client did

    with restarted_server() as after_restart:
        r = httpx.post(f"{after_restart}/mcp", json=rpc("tools/list", 3), headers=h)
        assert r.status_code == 200 and [t["name"] for t in r.json()["result"]["tools"]], r.text
        assert httpx.delete(f"{after_restart}/mcp", headers=h).status_code == 200
        assert httpx.post(f"{after_restart}/mcp", json=rpc("tools/list", 4), headers=h).status_code == 404   # ended


def test_sign_in_probe_and_redirected_post(base):
    """ChatGPT's empty, token-less probe gets the sign-in challenge; a POST turned into a GET is called out."""
    r = httpx.post(f"{base}/mcp", content=b"", headers={"content-type": "application/octet-stream",
                                                        "user-agent": "Python/3.14 aiohttp/3.14.4"})
    assert r.status_code == 401, r.text
    assert f'resource_metadata="{base}/.well-known/oauth-protected-resource/mcp"' in r.headers["www-authenticate"]
    r = httpx.get(f"{base}/mcp", headers={"mcp-method": "initialize", "content-type": "application/json",
                                          "accept": "application/json, text/event-stream", "user-agent": "Claude-User"})
    assert r.status_code == 405
    events = admin_browser(base).get("/api/events").json()["events"]
    assert any(e["step"] == "mcp.auth_probe" and e["status"] == 401 for e in events)
    assert any(e["step"] == "mcp.redirected_post" and e["mcp_method"] == "initialize" for e in events)


def test_admin_deletes_a_session(base):
    """Deleting a browser session signs the user out AND disconnects the apps that got tokens through it."""
    reg = httpx.post(f"{base}/register", json={"client_name": "Session test", "redirect_uris": [CALLBACK],
                                                "token_endpoint_auth_method": "none",
                                                "grant_types": ["authorization_code", "refresh_token"]}).json()
    client_id = reg["client_id"]
    code, verifier, user_browser = sign_in_via_popup(base, client_id, CALLBACK, username="dilnoza")
    tokens = httpx.post(f"{base}/token", data={"grant_type": "authorization_code", "code": code, "client_id": client_id,
                                               "redirect_uri": CALLBACK, "code_verifier": verifier}).json()
    call, mh = modern("tools/call", 5, name="list_files", arguments={})
    bearer = {**mh, "Authorization": f"Bearer {tokens['access_token']}"}
    assert httpx.post(f"{base}/mcp", json=call, headers=bearer).status_code == 200
    assert user_browser.get("/api/me").json()["authenticated"] is True

    # Only admins may delete sessions.
    bobur = httpx.Client(base_url=base, follow_redirects=False)
    bobur.cookies.set("lab_csrf", "b-csrf")
    assert bobur.post("/login", data={"csrf": "b-csrf", "next": "/", "username": "bobur", "password": PASSWORD}).status_code == 303
    assert bobur.delete("/api/sessions/0000000000000000").status_code == 403

    admin = admin_browser(base)
    rows = admin.get("/api/sessions").json()["browser_sessions"]
    handle = next(r["handle"] for r in rows if r["username"] == "dilnoza")
    assert all("handle" not in r for r in rows if r["username"] == "admin")        # admins are never deletable…
    sid = json.loads(base64.urlsafe_b64decode(admin.cookies["lab_session"].split(".")[1] + "=="))["sid"]
    own = hashlib.sha256(sid.encode()).hexdigest()[:16]
    assert admin.delete(f"/api/sessions/{own}").status_code == 403                  # …even with a valid handle
    r = admin.delete(f"/api/sessions/{handle}")
    assert r.status_code == 200, r.text
    assert r.json()["revoked_refresh_tokens"] == 1 and r.json()["self"] is False

    assert user_browser.get("/api/me").json()["authenticated"] is False          # dashboard: sign in again
    r = httpx.post(f"{base}/mcp", json=call, headers=bearer)                       # the app's access token
    assert r.status_code == 401 and "session_ended" in r.text + r.headers.get("www-authenticate", "")
    r = httpx.post(f"{base}/token", data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
                                          "client_id": client_id})
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"          # …and it can't refresh
    assert admin.delete(f"/api/sessions/{handle}").status_code == 404
    events = admin.get("/api/events").json()["events"]
    assert any(e["step"] == "dashboard.session_deleted" and e["user"]["username"] == "dilnoza" for e in events)


def test_admin_revokes_a_connection(base):
    """Revoking one app connection cuts off just that app, at once; an admin's own connection can't be revoked."""
    reg = httpx.post(f"{base}/register", json={"client_name": "Revoke test", "redirect_uris": [CALLBACK],
                                                "token_endpoint_auth_method": "none",
                                                "grant_types": ["authorization_code", "refresh_token"]}).json()
    client_id = reg["client_id"]

    def connect(username: str, password: str = PASSWORD) -> tuple[dict, httpx.Client]:
        code, verifier, browser = sign_in_via_popup(base, client_id, CALLBACK, username=username, password=password)
        tokens = httpx.post(f"{base}/token", data={"grant_type": "authorization_code", "code": code,
                                                   "client_id": client_id, "redirect_uri": CALLBACK,
                                                   "code_verifier": verifier})
        assert tokens.status_code == 200, tokens.text
        return tokens.json(), browser

    tokens, jisoo_browser = connect("jisoo")
    connect("admin", "test-admin-pass")
    call, mh = modern("tools/call", 7, name="list_files", arguments={})
    bearer = {**mh, "Authorization": f"Bearer {tokens['access_token']}"}
    assert httpx.post(f"{base}/mcp", json=call, headers=bearer).status_code == 200

    admin = admin_browser(base)
    mine = [c for c in admin.get("/api/sessions").json()["connections"] if c["client_id"] == client_id]
    jisoo = next(c for c in mine if c["username"] == "jisoo")
    own = next(c for c in mine if c["username"] == "admin")
    assert jisoo["revocable"] and jisoo["status"] == "active" and not own["revocable"]
    assert admin.delete(f"/api/connections/{own['family']}").status_code == 403

    r = admin.delete(f"/api/connections/{jisoo['family']}")
    assert r.status_code == 200 and r.json()["denied_access_tokens"] == 1, r.text
    r = httpx.post(f"{base}/mcp", json=call, headers=bearer)                          # cut off right away
    assert r.status_code == 401 and "revoked" in r.text + r.headers.get("www-authenticate", "")
    r = httpx.post(f"{base}/token", data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
                                          "client_id": client_id})
    assert r.json()["error"] == "invalid_grant"                                       # and can't refresh
    assert jisoo_browser.get("/api/me").json()["authenticated"] is True               # her browser is untouched
    status = {c["family"]: c["status"] for c in admin.get("/api/sessions").json()["connections"]}
    assert status[jisoo["family"]] == "revoked" and status[own["family"]] == "active"


def test_google_sign_in_only_links_registered_users():
    """Google proves who someone is; the user list decides whether they may sign in (no auto-created accounts)."""
    import dataclasses
    from app.config import Config
    from app.db import Database, create_user, email_key, match_google_user

    assert email_key("Jane.Doe+lab@GoogleMail.com") == email_key("janedoe@gmail.com")
    assert email_key("a.b@example.com") != email_key("ab@example.com")          # dots only matter outside Gmail
    cfg = dataclasses.replace(Config(), mongo_db="mcp_auth_lab_unit")

    async def scenario():
        db = Database(cfg)
        await db.client.drop_database(cfg.mongo_db)
        await db.init(cfg)
        await create_user(db, username="jane.doe", name="Jane", email="jane.doe@gmail.com", password="x" * 8)
        stranger = {"sub": "g-0", "email": "stranger@gmail.com", "email_verified": True}
        assert await match_google_user(db, stranger) == (None, "not_registered")
        user, how = await match_google_user(db, {"sub": "g-1", "email": "JaneDoe@gmail.com", "email_verified": True})
        assert how == "email" and user["username"] == "jane.doe" and user["google_sub"] == "g-1"
        user, how = await match_google_user(db, {"sub": "g-1", "email": "new.address@gmail.com", "email_verified": True})
        assert how == "sub" and user["username"] == "jane.doe"                # later: matched by sub alone
        impostor = {"sub": "g-2", "email": "jane.doe@gmail.com", "email_verified": True}
        assert await match_google_user(db, impostor) == (None, "linked_elsewhere")
        unverified = {"sub": "g-3", "email": "jane.doe@gmail.com", "email_verified": False}
        assert await match_google_user(db, unverified) == (None, "unverified")
        await db.client.drop_database(cfg.mongo_db)
        await db.close()

    asyncio.run(scenario())


def test_admin_manages_users(base):
    """Admins register people first; only registered users can sign in."""
    def login(username: str, password: str) -> tuple[int, httpx.Client]:
        client = httpx.Client(base_url=base, follow_redirects=False)
        client.cookies.set("lab_csrf", "u-csrf")
        r = client.post("/login", data={"csrf": "u-csrf", "next": "/", "username": username, "password": password})
        return r.status_code, client

    admin = admin_browser(base)
    new = {"username": "newbie", "name": "New Bie", "email": "New.Bie@example.com", "password": "newbie-pass-1"}
    r = admin.post("/api/users", json=new)
    assert r.status_code == 201, r.text
    uid = r.json()["user"]["id"]
    assert r.json()["user"]["email"] == "new.bie@example.com" and r.json()["user"]["has_password"]
    assert admin.post("/api/users", json=new).status_code == 409                                  # login taken
    assert admin.post("/api/users", json={**new, "username": "other"}).status_code == 409          # email taken
    assert admin.post("/api/users", json={**new, "username": "short", "email": "s@example.com",
                                          "password": "12345"}).status_code == 400                 # under 6 characters

    status, newbie = login("newbie", "newbie-pass-1")
    assert status == 303
    assert newbie.get("/api/users").status_code == 403                                              # admins only

    assert admin.patch(f"/api/users/{uid}", json={"password": "chg-12"}).status_code == 200          # 6 is enough
    assert login("newbie", "newbie-pass-1")[0] == 401 and login("newbie", "chg-12")[0] == 303

    users = admin.get("/api/users").json()["users"]
    me = next(u for u in users if u["username"] == "admin")
    assert me["self"] and not me["deletable"]
    assert admin.delete(f"/api/users/{me['id']}").status_code == 403                               # never an admin
    assert admin.patch(f"/api/users/{me['id']}", json={"role": "user"}).status_code == 403         # no self-demotion

    r = admin.delete(f"/api/users/{uid}")
    assert r.status_code == 200 and r.json()["sessions_ended"] >= 1, r.text
    assert newbie.get("/api/me").json()["authenticated"] is False                                   # signed out
    assert login("newbie", "changed-pass-2")[0] == 401                                              # and gone


def test_official_sdk_client_both_eras(base):
    """The official MCP Python SDK must interoperate in legacy and modern mode."""
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    async def run(mode: str) -> list[str]:
        async with Client(f"{base}/mcp", mode=mode) as client:
            tools = await client.list_tools()
            result = await client.call_tool("whoami", {})
            assert "authenticated" in result.content[0].text
            return [t.name for t in tools.tools]

    assert asyncio.run(run("legacy")) == ["whoami", "list_files", "read_file"]
    assert asyncio.run(run("auto")) == ["whoami", "list_files", "read_file"]
