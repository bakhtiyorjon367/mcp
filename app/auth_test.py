"""Under-the-hood record of every sign-in, for learning — MongoDB collection `test`.

One document per OAuth flow; its _id is the flow id ("flw_…"). Each step fills in its own section, in the
order things happen:

  app                          the app asking for access (client_id, how it registered, its redirect_uris)
  step1_authorize_request      what the app sent through the browser to GET /authorize
  step2_user_sign_in           how the person signed in: password, Google, or an existing browser session
  step3_consent_and_code       the Allow click, the one-time code this server generated, the callback URL
  step4_token_request          what the app's server sent to POST /token, and the PKCE check
  step5_tokens_issued          the tokens this server handed back
  refresh_history              later refresh_token trades, newest last
  timeline                     one line per step, in plain words

Stored as they were: URLs, client_id, redirect_uri, state, nonce, code_challenge, code_challenge_method,
the generated authorization code and the code_verifier (both single-use and worthless once redeemed).
Never stored: passwords, client secrets, raw refresh tokens (a preview + SHA-256 hash instead, like
refresh_tokens), token signatures (header and claims are kept, so the token itself can't be replayed).

Writes run in the background and never break a sign-in. Documents expire after db.TEST_RECORD_TTL_DAYS.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

from .db import utcnow
from .deps import rt
from .tokens import redact_jwt

log = logging.getLogger("lab.auth_test")

KEEP_LAST = {"timeline": 100, "failed_sign_in_attempts": 20, "refresh_history": 20}   # lists stay small

_background_writes: set[asyncio.Task] = set()   # strong references until each write finishes


def _when(epoch_seconds: float | int | None) -> datetime | None:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc) if epoch_seconds else None


def _section(name: str, fields: dict[str, Any]) -> dict[str, Any]:
    """{"step1.x": …} so a step adds to its section instead of replacing it."""
    return {f"{name}.{key}": value for key, value in fields.items()}


def _write(record_id: str, set_fields: dict[str, Any], *, status: str | None = None, timeline: str | None = None,
           push: dict[str, Any] | None = None, find: dict[str, Any] | None = None) -> None:
    """Upsert one flow document in the background. `find` updates an existing document instead (no upsert)."""
    now = utcnow()
    update: dict[str, Any] = {"$set": {**set_fields, "updated_at": now, **({"status": status} if status else {})}}
    pushes = dict(push or {})
    if timeline:
        pushes["timeline"] = f"{now:%H:%M:%S} {timeline}"
    if pushes:
        update["$push"] = {key: {"$each": [value], "$slice": -KEEP_LAST.get(key, 20)} for key, value in pushes.items()}
    if find is None:
        update["$setOnInsert"] = {"flow_id": record_id, "created_at": now}

    async def run() -> None:
        try:
            collection = rt().db.auth_test
            if find is None:
                await collection.update_one({"_id": record_id}, update, upsert=True)
            else:
                await collection.update_one(find, update)
        except Exception as exc:   # a learning record must never break a sign-in
            log.warning("test record %s not saved: %s", record_id, exc)

    task = asyncio.get_running_loop().create_task(run())
    _background_writes.add(task)
    task.add_done_callback(_background_writes.discard)


def _checks(ann: dict) -> list[dict]:
    return list(ann.get("checks") or [])


# ---------------------------------------------------------------- step 1: GET /authorize

def authorize_received(*, flow, client: dict, query: dict, full_url: str, scope_granted: str, browser: dict,
                       ann: dict, existing_session=None) -> None:
    """Step 1 — and step 2 too when the browser is already signed in (SSO), in the same write."""
    line = (f"GET /authorize — {client.get('client_name') or client['client_id']} asks for {scope_granted}; "
            f"code_challenge {str(query.get('code_challenge'))[:10]}… ({query.get('code_challenge_method')})")
    sign_in: dict[str, Any] = {}
    if existing_session:
        sign_in = _section("step2_user_sign_in", {
            "method": "existing_browser_session",
            "username": existing_session.username,
            "originally_signed_in_with": existing_session.auth_method,
            "originally_signed_in_at": _when(existing_session.auth_time),
            "browser_session_id_preview": f"{existing_session.sid[:8]}…",
        })
        line += f" · SSO: this browser is already signed in as {existing_session.username}, no password asked"
    _write(flow.flow_id, {
        **sign_in,
        "app": {
            "client_id": client["client_id"],
            "client_name": client.get("client_name"),
            "registration": client.get("registration"),          # cimd = URL client_id, dcr = POST /register
            "registered_redirect_uris": client.get("redirect_uris"),
        },
        **_section("step1_authorize_request", {
            "received_at": utcnow(),
            "full_url": full_url,
            "response_type": query.get("response_type"),
            "client_id": query.get("client_id"),
            "redirect_uri_callback": flow.redirect_uri,
            "state_from_app": query.get("state"),
            "code_challenge_from_app": query.get("code_challenge"),
            "code_challenge_method": query.get("code_challenge_method"),
            "resource_requested": query.get("resource"),
            "resource_used_as_token_audience": flow.resource,
            "scope_requested": query.get("scope"),
            "scope_granted_on_allow": scope_granted,
            "nonce_from_app": query.get("nonce"),
            "prompt": query.get("prompt"),
            "browser": browser.get("label"),
            "browser_ip": browser.get("ip"),
            "server_checks": _checks(ann),
        }),
    }, status="signed_in" if existing_session else "authorize_received", timeline=line)


def authorize_rejected(*, record_id: str, query: dict, full_url: str, reason: str, browser: dict, ann: dict) -> None:
    _write(record_id, _section("step1_authorize_request", {
        "received_at": utcnow(),
        "full_url": full_url,
        "client_id": query.get("client_id"),
        "redirect_uri_callback": query.get("redirect_uri"),
        "state_from_app": query.get("state"),
        "code_challenge_from_app": query.get("code_challenge"),
        "code_challenge_method": query.get("code_challenge_method"),
        "browser": browser.get("label"),
        "browser_ip": browser.get("ip"),
        "rejected_because": reason,
        "server_checks": _checks(ann),
    }), status="rejected_at_authorize", timeline=f"GET /authorize rejected — {reason}")


# ---------------------------------------------------------------- step 2: the person signs in

def signed_in_with_password(*, flow_id: str, session, ann: dict) -> None:
    _write(flow_id, _section("step2_user_sign_in", {
        "method": "password",
        "username": session.username,
        "signed_in_at": utcnow(),
        "password_check": "matched the scrypt hash in MongoDB users (the password itself is never stored)",
        "browser_session_id_preview": f"{session.sid[:8]}…",
        "session_cookie": "lab_session — signed JWT pointing at that session, HttpOnly",
        "server_checks": _checks(ann),
    }), status="signed_in", timeline=f"POST /login — {session.username} signed in with a password")


def sign_in_failed(*, flow_id: str, username_tried: str, reason: str) -> None:
    _write(flow_id, {}, push={"failed_sign_in_attempts": {"at": utcnow(), "username_tried": username_tried,
                                                          "reason": reason}},
           timeline=f"POST /login failed — {reason}")


def google_sign_in_started(*, flow_id: str, google_authorize_url: str, state: str, nonce: str, our_code_verifier: str,
                           our_code_challenge: str, redirect_uri_for_google: str) -> None:
    _write(flow_id, _section("step2_user_sign_in.google_request", {
        "sent_at": utcnow(),
        "google_authorize_url": google_authorize_url,
        "state_sent_to_google": state,
        "nonce_sent_to_google": nonce,
        "our_code_verifier": our_code_verifier,          # here this server is the app, and Google checks our PKCE
        "our_code_challenge": our_code_challenge,
        "redirect_uri_for_google": redirect_uri_for_google,
    }), timeline="→ Google: this server is now Google's client (own state, nonce and PKCE)")


def signed_in_with_google(*, flow_id: str, session, google_code: str, state_returned: str, token_exchange_status,
                          id_token_claims: dict, id_token_checks: list, matched_by: str, ann: dict) -> None:
    _write(flow_id, _section("step2_user_sign_in", {
        "method": "google",
        "username": session.username,
        "signed_in_at": utcnow(),
        "browser_session_id_preview": f"{session.sid[:8]}…",
        "google_response": {
            "google_code_received": google_code,
            "state_returned": state_returned,
            "token_exchange_status": token_exchange_status,
            "id_token_claims": id_token_claims,
            "id_token_checks": id_token_checks,
            "matched_registered_user_by": matched_by,      # sub = seen before, email = first Google sign-in
        },
        "server_checks": _checks(ann),
    }), status="signed_in",
       timeline=f"Google says {id_token_claims.get('email')} → signed in as {session.username} (matched by {matched_by})")


# ---------------------------------------------------------------- step 3: Allow → the code

def code_issued(*, flow, code_record, username: str, callback_url: str, ann: dict) -> None:
    _write(flow.flow_id, _section("step3_consent_and_code", {
        "decision": "allow",
        "approved_by": username,
        "decided_at": utcnow(),
        "authorization_code_generated": code_record.code,
        "code_valid_until": _when(code_record.expires_at),
        "code_bound_to": {
            "client_id": code_record.client_id,
            "redirect_uri": code_record.redirect_uri,
            "code_challenge": code_record.code_challenge,
            "user": username,
            "resource": code_record.resource,
            "scope": code_record.scope,
        },
        "callback_url_sent_to_browser": callback_url,
        "server_checks": _checks(ann),
    }), status="code_issued",
       timeline=f"Allow by {username} → code {code_record.code[:8]}… sent back through the browser to {flow.redirect_uri}")


def access_denied(*, flow_id: str, username: str, callback_url: str) -> None:
    _write(flow_id, _section("step3_consent_and_code", {
        "decision": "deny",
        "decided_by": username,
        "decided_at": utcnow(),
        "callback_url_sent_to_browser": callback_url,
    }), status="denied", timeline=f"Deny by {username} → error=access_denied")


# ---------------------------------------------------------------- steps 4 + 5: POST /token

def token_request(*, flow_id: str, form: dict, caller: dict, code_challenge_from_step1: str,
                  sha256_of_code_verifier: str, result: str, ann: dict, tokens: dict | None = None) -> None:
    verifier = form.get("code_verifier")
    fields = _section("step4_token_request", {
        "received_at": utcnow(),
        "from": caller.get("label"),
        "from_ip": caller.get("ip"),
        "grant_type": form.get("grant_type"),
        "client_id_received": form.get("client_id"),
        "code_received": form.get("code"),
        "code_verifier_received": verifier,
        "redirect_uri_received": form.get("redirect_uri"),
        "resource_received": form.get("resource"),
        "pkce": {
            "code_verifier_received": verifier,
            "sha256_of_code_verifier_base64url": sha256_of_code_verifier or None,
            "code_challenge_from_step1": code_challenge_from_step1,
            "match": bool(verifier) and sha256_of_code_verifier == code_challenge_from_step1,
        },
        "result": result,
        "server_checks": _checks(ann),
    })
    if tokens:
        fields.update(_section("step5_tokens_issued", tokens))
    ok = tokens is not None
    _write(flow_id, fields, status="tokens_issued" if ok else "token_request_failed",
           timeline=("POST /token — PKCE ok, tokens issued" if ok else f"POST /token failed — {result}"))


def describe_tokens(*, body: dict, issued: dict, refresh_token_sha256: str, family_id: str) -> dict:
    """The step-5 section: everything about the tokens except what would let someone replay them."""
    access = issued.get("access_token") or {}
    access_claims = access.get("claims") or {}
    id_token = issued.get("id_token") or {}
    return {
        "issued_at": utcnow(),
        "token_type": body.get("token_type"),
        "expires_in_seconds": body.get("expires_in"),
        "scope": body.get("scope"),
        "access_token_without_signature": redact_jwt(body.get("access_token")),
        "access_token_header": access.get("header"),
        "access_token_claims": access_claims,
        "access_token_expires_at": _when(access_claims.get("exp")),
        "refresh_token_preview": issued.get("refresh_token"),
        "refresh_token_sha256": refresh_token_sha256,          # what refresh_tokens stores
        "refresh_token_family": family_id,
        "id_token_claims": id_token.get("claims"),
    }


# ---------------------------------------------------------------- later: refresh_token trades

def refresh_traded(*, family_id: str, entry: dict) -> None:
    _write(family_id, {}, find={"step5_tokens_issued.refresh_token_family": family_id},
           push={"refresh_history": {"at": utcnow(), **entry}},
           timeline=f"POST /token refresh — {entry.get('result')}")
