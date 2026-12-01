"""Sign in with Google (OpenID Connect) — Google is an *upstream* identity provider.

Google proves who the person is (an ID token signed by Google). This server then creates its own
browser session and, for Claude, mints its OWN access token. Claude never sees a Google token, and
the MCP endpoint only ever accepts tokens issued by this server (MCP forbids token passthrough).
"""

from __future__ import annotations

import secrets
import time
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse
from starlette.concurrency import run_in_threadpool

from . import auth_test
from .config import config
from .db import match_google_user, user_ref
from .deps import rt
from .events import check, iso, lab, shrink, stored
from .oauth import _error_page, _safe_next, _stored_session, start_browser_session
from .store import GoogleState
from .tokens import inspect_token, pkce_s256, redact_secret, redact_token_value

router = APIRouter()

GOOGLE_AUTHORIZE = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN = "https://oauth2.googleapis.com/token"


@router.get("/oauth/google/start")
async def google_start(request: Request, flow: str = "", next: str = "/"):
    runtime = rt()
    ann = lab(request)
    f = runtime.mem.flows.get(flow) if flow else None
    ann.update(title="Continue with Google", flow_id=f.flow_id if f else None,
               client_id=f.client_id if f else None, client_name=f.client_name if f else None)
    if not config.google_enabled:
        return _error_page(request, "Google sign-in is not configured",
                           "Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in the server's .env and restart.")
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(16), secrets.token_urlsafe(48)
    runtime.mem.google_states[state] = GoogleState(state=state, nonce=nonce, code_verifier=verifier,
                                                   flow_id=f.flow_id if f else None, next_url=_safe_next(next),
                                                   created_at=time.time())
    stored(ann, "Google sign-in state", f"state {state[:8]}… in server memory, with the nonce and our own PKCE "
           "code_verifier" + (f" · linked to flow {f.flow_id}" if f else "")
           + " — this server is now Google's client")
    params = {
        "client_id": config.google_client_id,
        "redirect_uri": config.google_redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "nonce": nonce,
        "code_challenge": pkce_s256(verifier),
        "code_challenge_method": "S256",
        "prompt": "select_account",
    }
    url = f"{GOOGLE_AUTHORIZE}?{urlencode(params)}"
    if f:
        auth_test.google_sign_in_started(flow_id=f.flow_id, google_authorize_url=url, state=state, nonce=nonce,
                                         our_code_verifier=verifier, our_code_challenge=params["code_challenge"],
                                         redirect_uri_for_google=config.google_redirect_uri)
    ann.update(summary="302 · off to accounts.google.com", notes=[
        "This server now acts as an OAuth *client* of Google (the roles flip!).",
        "state protects the round-trip, nonce will be echoed inside Google's ID token, PKCE protects the code.",
    ], followups=[{
        "kind": "google", "step": "google.redirect", "from": "client", "to": "google", "observed": False,
        "title": "Browser shows Google's sign-in page",
        "summary": "reconstructed · happens between the browser and Google",
        "request": {"method": "GET", "url": url, "headers": {}, "query": params, "body": None},
        "response": None,
        "notes": ["Google authenticates the person (password, passkey, 2FA…) — this server never sees their Google password.",
                  f"Google will redirect the browser back to {config.google_redirect_uri} with ?code and ?state."],
    }])
    return RedirectResponse(url, 302)


@router.get("/oauth/google/callback")
async def google_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    runtime = rt()
    ann = lab(request)
    ann["title"] = "Back from Google with an authorization code"
    gs = runtime.mem.google_states.pop(state, None)
    if not check(ann, "state", bool(gs), "matches the state we sent to Google (one use) — this browser started the sign-in"
                 if gs else "unknown or already used → rejected (CSRF / replay)"):
        ann["notes"] = ["Unknown or reused state → rejected (CSRF / replay protection)."]
        return _error_page(request, "Sign-in expired", "Please start the Google sign-in again.")
    flow = runtime.mem.flows.get(gs.flow_id or "") if gs.flow_id else None
    ann.update(flow_id=flow.flow_id if flow else None, client_id=flow.client_id if flow else None,
               client_name=flow.client_name if flow else None)
    if not check(ann, "code", bool(code) and not error, "Google's one-time code — traded server-to-server next"
                 if code and not error else f"Google returned error={error or 'no code'}"):
        ann["notes"] = [f"Google returned error={error or 'no code'}"]
        if flow:
            auth_test.sign_in_failed(flow_id=flow.flow_id, username_tried="(Google)",
                                     reason=f"Google returned error={error or 'no code'}")
        return _error_page(request, "Google sign-in was cancelled", error or "No authorization code was returned.")

    # --- server-to-server: swap Google's code for tokens (this call is logged as its own event)
    form = {"code": code, "client_id": config.google_client_id, "client_secret": config.google_client_secret,
            "redirect_uri": config.google_redirect_uri, "grant_type": "authorization_code", "code_verifier": gs.code_verifier}
    started, t0 = time.time(), time.perf_counter()
    status, body = None, None
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(GOOGLE_TOKEN, data=form, headers={"accept": "application/json"})
        status, body = resp.status_code, resp.json()
    except Exception as exc:
        body = {"error": "network_error", "error_description": str(exc)}
    id_token = (body or {}).get("id_token")
    id_info = await run_in_threadpool(inspect_token, id_token, runtime.keys, config,
                                      expected_audience=config.google_client_id) if id_token else None
    claims = (id_info or {}).get("claims") or {}
    if id_info:
        nonce_ok = claims.get("nonce") == gs.nonce
        id_info["checks"].append({"name": "nonce", "ok": nonce_ok,
                                  "detail": "nonce matches the one we sent" if nonce_ok else "nonce mismatch!"})
        verified = bool(claims.get("email_verified"))
        id_info["checks"].append({"name": "email_verified", "ok": verified, "detail": f"email_verified={claims.get('email_verified')}"})
        id_info["valid"] = id_info["valid"] and nonce_ok and verified
    token_event = {
        "kind": "google", "step": "google.token", "from": "oauth", "to": "google", "status": status,
        "title": "Exchange Google's code for an ID token", "ts": iso(started),
        "summary": f"{status or 'error'} · {claims.get('email') or (body or {}).get('error', '')}",
        "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
        "origin": {"kind": "script", "label": "This server (outgoing request)", "ip": None, "user_agent": "httpx", "client_info": None},
        "flow_id": flow.flow_id if flow else None, "client_id": flow.client_id if flow else None,
        "request": {"method": "POST", "url": GOOGLE_TOKEN, "headers": {"content-type": "application/x-www-form-urlencoded"},
                    "body": {**form, "client_secret": redact_secret(config.google_client_secret), "code": redact_secret(code, 10)}},
        "response": {"status": status, "headers": {"content-type": "application/json"},
                     "body": {k: (redact_token_value(v) if k in ("access_token", "id_token", "refresh_token") else v)
                              for k, v in shrink(body or {}).items()}},
        "issued": {"id_token": id_info} if id_info else None,
        "checks": [{"name": "HTTP status", "ok": status == 200, "detail": str(status or "no response")}]
        + [{"name": f"ID token · {c['name']}", "ok": c["ok"], "detail": c["detail"]} for c in (id_info or {}).get("checks", [])],
        "stored": [],
        "notes": [
            "Server-to-server: this request goes from chuncheon.uz to Google, carrying our client_secret + PKCE verifier.",
            "Google's ID token is a JWT signed with Google's key — verified here against https://www.googleapis.com/oauth2/v3/certs.",
            "Google's access token is thrown away: we only needed to know who the person is.",
        ],
    }
    if not id_info or not id_info["valid"]:
        problem = (id_info or {}).get("error") or (body or {}).get("error_description") or "token exchange failed"
        check(ann, "ID token", False, f"{problem} — see the Google token exchange")
        if flow:
            auth_test.sign_in_failed(flow_id=flow.flow_id, username_tried=claims.get("email") or "(Google)",
                                     reason=f"Google ID token rejected: {problem}")
        ann["notes"] = [f"Google sign-in rejected: {problem}"]
        await runtime.hub.publish(token_event)
        return _error_page(request, "Google sign-in failed", str(problem))

    email = (claims.get("email") or "").lower()
    # Only people an admin registered may sign in: Google proves who they are, the user list decides if they may.
    check(ann, "ID token", True, f"signed by Google, for our client_id, nonce ok — {email} (sub {claims.get('sub')})")
    user, how = await match_google_user(runtime.db, claims)
    if not user:
        check(ann, "user", False, f"{email}: {how.replace('_', ' ')}")
        if flow:
            auth_test.sign_in_failed(flow_id=flow.flow_id, username_tried=email, reason=f"Google account {how.replace('_', ' ')}")
        host = config.public_base_url.split("//", 1)[-1]
        reasons = {
            "not_registered": ("This Google account isn't registered",
                               f"{email} isn't a user on {host}. Ask the admin to add it, then sign in again."),
            "linked_elsewhere": ("This email is linked to another Google account",
                                 f"{email} is registered, but a different Google account was linked to it first."),
            "unverified": ("Google hasn't verified this email", f"{email} isn't verified by Google, so it can't be matched."),
        }
        title, detail = reasons.get(how, ("Google sign-in refused", how))
        ann.update(summary=f"403 · {email} · {title.lower()}", notes=[
            f"Google says this is {claims.get('name')} <{email}> (sub {claims.get('sub')}) — but that isn't enough here.",
            "Only users an admin registered can sign in. The first Google sign-in must match a registered, "
            "Google-verified email; from then on the account is matched by Google's sub.",
            f"Refused: {detail}",
        ])
        await runtime.hub.publish(token_event)
        return _error_page(request, title, detail, 403)
    target = f"/authorize/consent?flow={flow.flow_id}" if flow else gs.next_url
    response = RedirectResponse(target, 303)
    check(ann, "user", True, f"{user['username']} — matched by Google's sub" if how == "sub"
          else f"{user['username']} — first Google sign-in, matched by verified email")
    session = start_browser_session(request, response, user, "google", google_id_token=id_token)
    if how != "sub":
        stored(ann, "Google sub", f"{claims.get('sub')} saved on {user['username']} — later sign-ins match by sub")
    _stored_session(ann, session)
    uref = user_ref(user, "google")
    await runtime.hub.publish({**token_event, "user": uref})
    ann.update(user=uref, issued={"id_token": id_info}, summary=f"303 · {user['username']} signed in with Google", notes=[
        f"Google says this is {claims.get('name')} <{email}> (sub {claims.get('sub')}).",
        (f"Matched registered user '{user['username']}' by Google's sub, saved at their first Google sign-in."
         if how == "sub" else
         f"First Google sign-in for '{user['username']}': matched by verified email, and Google's sub is saved — "
         "from now on this account is recognised by sub, even if the Gmail address changes."),
        f"New browser session {session.sid[:8]}… — from here on it looks exactly like a password sign-in, "
        "except the tokens we mint carry amr=['fed'] and idp=accounts.google.com.",
    ])
    if flow:
        flow.status, flow.user_id, flow.username = "authenticated", str(user["_id"]), user["username"]
        ann["attribute"] = {"user": uref, "flow_id": flow.flow_id, "client_id": flow.client_id}
        auth_test.signed_in_with_google(flow_id=flow.flow_id, session=session, google_code=code, state_returned=state,
                                        token_exchange_status=status, id_token_claims=claims,
                                        id_token_checks=(id_info or {}).get("checks", []), matched_by=how, ann=ann)
    return response
