"""Signing keys, token issuing, and THE single token decoder.

Every token this server mints is an RS256 JWT signed with one RSA key:
  * access tokens for the MCP endpoint   (typ "at+jwt", aud = https://…/mcp)        — RFC 9068 profile
  * dashboard session tokens (cookie)     (typ "at+jwt", aud = https://…/dashboard)
  * OpenID Connect ID tokens              (typ "JWT",    aud = the OAuth client_id)

`inspect_token()` is the one decoder used everywhere (MCP endpoint, dashboard API, /userinfo and
the token inspector). It can also verify Google ID tokens, because Google publishes its keys as a
JWKS just like we do — "one decoder" works as long as it knows each issuer's public keys.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from pathlib import Path
from urllib.parse import urlsplit

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .config import Config

GOOGLE_ISSUERS = {"https://accounts.google.com", "accounts.google.com"}
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
_google_jwks = jwt.PyJWKClient(GOOGLE_JWKS_URL, cache_keys=True, lifespan=3600, timeout=5)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def new_id(prefix: str, nbytes: int = 12) -> str:
    return f"{prefix}_{secrets.token_urlsafe(nbytes)}"


def canonical_resource(uri: str | None) -> str:
    """RFC 8707 canonical form: lowercase scheme + host, no trailing slash, no fragment."""
    if not uri:
        return ""
    parts = urlsplit(uri.strip())
    path = parts.path.rstrip("/")
    netloc = parts.netloc.lower()
    if (parts.scheme.lower() == "https" and netloc.endswith(":443")) or (
        parts.scheme.lower() == "http" and netloc.endswith(":80")
    ):
        netloc = netloc.rsplit(":", 1)[0]
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme.lower()}://{netloc}{path}{query}"


def pkce_s256(verifier: str) -> str:
    return b64url(hashlib.sha256(verifier.encode()).digest())


# ---------------------------------------------------------------- key ring

class KeyRing:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        path: Path = cfg.jwt_private_key_file
        if path.exists():
            self.private_key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            path.write_bytes(
                self.private_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
            path.chmod(0o600)
        self.public_key = self.private_key.public_key()
        self._derived: dict[str, bytes] = {}
        der = self.public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.kid = b64url(hashlib.sha256(der).digest())[:16]

    def derived_secret(self, purpose: str) -> bytes:
        """A secret for one purpose, derived from the signing key — stable across restarts, like the key file."""
        if purpose not in self._derived:
            der = self.private_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption())
            self._derived[purpose] = hmac.new(der, purpose.encode(), hashlib.sha256).digest()
        return self._derived[purpose]

    def jwks(self) -> dict:
        numbers = self.public_key.public_numbers()

        def int_b64(value: int) -> str:
            return b64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))

        return {
            "keys": [
                {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid,
                 "n": int_b64(numbers.n), "e": int_b64(numbers.e)}
            ]
        }

    def sign(self, claims: dict, typ: str) -> str:
        return jwt.encode(claims, self.private_key, algorithm="RS256", headers={"kid": self.kid, "typ": typ})


# ---------------------------------------------------------------- issuing

def _base_claims(cfg: Config, user: dict, audience: str, ttl: int) -> dict:
    now = int(time.time())
    return {
        "iss": cfg.issuer,
        "sub": str(user["_id"]),
        "aud": audience,
        "iat": now,
        "nbf": now,
        "exp": now + ttl,
        "jti": secrets.token_urlsafe(12),
    }


def _identity_claims(user: dict, auth_method: str, auth_time: int) -> dict:
    return {
        "username": user["username"],
        "name": user.get("name") or user["username"],
        "email": user.get("email"),
        "role": user.get("role", "user"),
        "auth_time": auth_time,
        # RFC 8176 authentication method reference: "pwd" = password, "fed" = federated (Google)
        "amr": ["pwd"] if auth_method == "password" else ["fed"],
        "idp": "local" if auth_method == "password" else "accounts.google.com",
    }


def issue_access_token(keys: KeyRing, cfg: Config, *, user: dict, client_id: str, scope: str, resource: str,
                       auth_method: str, auth_time: int, sid: str | None, ttl: int) -> tuple[str, dict]:
    claims = _base_claims(cfg, user, resource, ttl)
    claims.update({"client_id": client_id, "scope": scope, "sid": sid})
    claims.update(_identity_claims(user, auth_method, auth_time))
    return keys.sign(claims, "at+jwt"), claims


def issue_session_token(keys: KeyRing, cfg: Config, *, user: dict, sid: str, auth_method: str,
                        auth_time: int, ttl: int) -> tuple[str, dict]:
    claims = _base_claims(cfg, user, cfg.dashboard_audience, ttl)
    claims.update({"client_id": "dashboard", "scope": "dashboard", "sid": sid})
    claims.update(_identity_claims(user, auth_method, auth_time))
    return keys.sign(claims, "at+jwt"), claims


def issue_id_token(keys: KeyRing, cfg: Config, *, user: dict, client_id: str, nonce: str | None,
                   auth_method: str, auth_time: int, ttl: int) -> tuple[str, dict]:
    claims = _base_claims(cfg, user, client_id, ttl)
    claims.update({"azp": client_id, "preferred_username": user["username"]})
    if nonce:
        claims["nonce"] = nonce
    claims.update(_identity_claims(user, auth_method, auth_time))
    return keys.sign(claims, "JWT"), claims


# ---------------------------------------------------------------- redaction

def redact_jwt(raw: str | None) -> str:
    if not raw:
        return ""
    parts = raw.split(".")
    if len(parts) != 3:
        return redact_secret(raw)
    return f"{parts[0]}.{parts[1]}.‹signature redacted, {len(parts[2])} chars›"


def redact_secret(raw: str | None, keep: int = 6) -> str:
    if not raw:
        return ""
    if len(raw) <= keep:
        return "‹redacted›"
    return f"{raw[:keep]}…‹redacted, {len(raw)} chars›"


def redact_token_value(raw: str | None) -> str:
    return redact_jwt(raw) if raw and raw.count(".") == 2 else redact_secret(raw)


# ---------------------------------------------------------------- THE decoder

def inspect_token(raw: str, keys: KeyRing, cfg: Config, *, expected_audience: str | None = None,
                  expected_typ: str | None = None, required_scope: str | None = None) -> dict:
    """Decode + verify a JWT and explain every check. Never raises.

    Google tokens are verified with Google's JWKS (a network fetch, cached) — call this from a
    thread (run_in_threadpool) when the token might be Google's.
    """
    result = {
        "raw_redacted": redact_jwt(raw),
        "header": None,
        "claims": None,
        "issuer_kind": "unknown",
        "valid": False,
        "error": None,
        "checks": [],
    }
    checks: list[dict] = result["checks"]

    def check(name: str, ok: bool, detail: str, error: str) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok and result["error"] is None:
            result["error"] = error

    try:
        header = jwt.get_unverified_header(raw)
        claims = jwt.decode(raw, options={"verify_signature": False})
    except Exception as exc:  # not a JWT at all
        check("format", False, f"Not a decodable JWT: {exc}", "malformed")
        return result
    result["header"], result["claims"] = header, claims

    iss = claims.get("iss")
    if iss == cfg.issuer:
        result["issuer_kind"] = "self"
    elif iss in GOOGLE_ISSUERS:
        result["issuer_kind"] = "google"

    # 1. signature
    if header.get("alg") != "RS256":
        check("signature", False, f"alg {header.get('alg')!r} is not accepted (only RS256)", "bad_signature")
    elif result["issuer_kind"] == "self":
        try:
            jwt.decode(raw, keys.public_key, algorithms=["RS256"],
                       options={"verify_aud": False, "verify_exp": False, "verify_nbf": False, "verify_iat": False})
            check("signature", True, f"RS256 signature valid for this server's key (kid {keys.kid})", "")
        except Exception as exc:
            check("signature", False, f"Signature does not match this server's key: {exc}", "bad_signature")
    elif result["issuer_kind"] == "google":
        try:
            signing_key = _google_jwks.get_signing_key_from_jwt(raw)
            jwt.decode(raw, signing_key.key, algorithms=["RS256"],
                       options={"verify_aud": False, "verify_exp": False, "verify_nbf": False, "verify_iat": False})
            check("signature", True, f"RS256 signature valid for Google key kid {header.get('kid')} ({GOOGLE_JWKS_URL})", "")
        except Exception as exc:
            check("signature", False, f"Could not verify against Google's JWKS: {exc}", "bad_signature")
    else:
        check("signature", False, f"Unknown issuer {iss!r} — no public key to check the signature with", "unknown_issuer")

    # 2. issuer
    check("iss", result["issuer_kind"] != "unknown",
          f"issuer {iss!r} ({'this server' if result['issuer_kind'] == 'self' else result['issuer_kind']})",
          "unknown_issuer")

    # 3. audience
    if expected_audience is not None:
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        ok = canonical_resource(expected_audience) in {canonical_resource(a) for a in auds if isinstance(a, str)}
        check("aud", ok, f"audience {aud!r} {'matches' if ok else 'is not'} {expected_audience!r}", "wrong_audience")

    # 4. time
    now = int(time.time())
    exp, nbf = claims.get("exp"), claims.get("nbf")
    if isinstance(exp, (int, float)):
        check("exp", now < exp, f"expires in {int(exp - now)} s" if now < exp else f"expired {int(now - exp)} s ago",
              "expired")
    else:
        check("exp", False, "no exp claim", "expired")
    if isinstance(nbf, (int, float)):
        check("nbf", now + 30 >= nbf, "not-before is satisfied" if now + 30 >= nbf else "token not valid yet", "not_yet_valid")

    # 5. token type (RFC 9068 access tokens carry typ "at+jwt")
    if expected_typ is not None:
        typ = str(header.get("typ", ""))
        check("typ", typ.lower() == expected_typ, f"header typ {typ!r} (expected {expected_typ!r})", "wrong_type")

    # 6. scope
    if required_scope is not None:
        granted = str(claims.get("scope", "")).split()
        ok = required_scope in granted
        check("scope", ok, f"granted {granted} {'includes' if ok else 'lacks'} {required_scope!r}", "insufficient_scope")

    result["valid"] = all(c["ok"] for c in checks)
    return result
