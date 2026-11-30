"""All configuration comes from environment variables (optionally a `.env` file in the project root)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")


def _str(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    return int(raw) if raw else default


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def _list(name: str, default: str = "") -> list[str]:
    raw = os.environ.get(name, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass(frozen=True)
class Config:
    # Public URL people (and Claude) use. No trailing slash. Everything else derives from it.
    public_base_url: str = field(default_factory=lambda: _str("PUBLIC_BASE_URL", "http://localhost:8000").rstrip("/"))

    mongo_url: str = field(default_factory=lambda: _str("MONGO_URL", "mongodb://localhost:27017"))
    mongo_db: str = field(default_factory=lambda: _str("MONGO_DB", "mcp_auth_lab"))

    # RSA key used to sign every token this server issues (generated on first start).
    jwt_private_key_file: Path = field(
        default_factory=lambda: Path(_str("JWT_PRIVATE_KEY_FILE", str(ROOT / "data" / "jwt_private.pem")))
    )

    # Lifetimes (seconds)
    session_ttl: int = field(default_factory=lambda: _int("SESSION_TTL", 12 * 3600))
    access_token_ttl: int = field(default_factory=lambda: _int("ACCESS_TOKEN_TTL", 900))
    refresh_token_ttl: int = field(default_factory=lambda: _int("REFRESH_TOKEN_TTL", 30 * 24 * 3600))
    auth_code_ttl: int = field(default_factory=lambda: _int("AUTH_CODE_TTL", 300))
    flow_ttl: int = field(default_factory=lambda: _int("FLOW_TTL", 900))

    # Runtime-switchable defaults (admins can change them from the dashboard)
    mcp_auth_mode: str = field(default_factory=lambda: _str("MCP_AUTH_MODE", "lazy"))  # lazy | always
    client_registration: str = field(default_factory=lambda: _str("CLIENT_REGISTRATION", "cimd_and_dcr"))

    # Google OpenID Connect (optional). Redirect URI to register: {PUBLIC_BASE_URL}/oauth/google/callback
    google_client_id: str = field(default_factory=lambda: _str("GOOGLE_CLIENT_ID"))
    google_client_secret: str = field(default_factory=lambda: _str("GOOGLE_CLIENT_SECRET"))
    google_allowed_emails: list[str] = field(default_factory=lambda: [e.lower() for e in _list("GOOGLE_ALLOWED_EMAILS")])
    google_allowed_domains: list[str] = field(default_factory=lambda: [d.lower() for d in _list("GOOGLE_ALLOWED_DOMAINS")])
    admin_emails: list[str] = field(default_factory=lambda: [e.lower() for e in _list("ADMIN_EMAILS")])

    # Sample users (seeded once; existing passwords are never overwritten)
    seed_admin_password: str = field(default_factory=lambda: _str("SEED_ADMIN_PASSWORD", "admin-change-me"))
    seed_user_password: str = field(default_factory=lambda: _str("SEED_USER_PASSWORD", "demo-pass-2026"))

    # Uploads
    max_upload_bytes: int = field(default_factory=lambda: _int("MAX_UPLOAD_BYTES", 20 * 1024 * 1024))
    user_quota_bytes: int = field(default_factory=lambda: _int("USER_QUOTA_BYTES", 100 * 1024 * 1024))
    max_files_per_user: int = field(default_factory=lambda: _int("MAX_FILES_PER_USER", 50))

    # Network
    trust_proxy_headers: bool = field(default_factory=lambda: _bool("TRUST_PROXY_HEADERS", False))
    # Extra browser origins allowed to call /mcp directly (the MCP spec requires Origin validation).
    mcp_allowed_origins: list[str] = field(
        default_factory=lambda: _list("MCP_ALLOWED_ORIGINS", "http://localhost:6274,http://127.0.0.1:6274")
    )
    # Hosts we are willing to fetch Client ID Metadata Documents from (empty = any public host).
    cimd_allowed_hosts: list[str] = field(default_factory=lambda: [h.lower() for h in _list("CIMD_ALLOWED_HOSTS")])

    frontend_dist: Path = field(default_factory=lambda: Path(_str("FRONTEND_DIST", str(ROOT / "frontend" / "dist"))))

    @property
    def issuer(self) -> str:
        return self.public_base_url

    @property
    def mcp_resource(self) -> str:
        return f"{self.public_base_url}/mcp"

    @property
    def dashboard_audience(self) -> str:
        return f"{self.public_base_url}/dashboard"

    @property
    def cookie_secure(self) -> bool:
        return self.public_base_url.startswith("https://")

    @property
    def google_enabled(self) -> bool:
        return bool(self.google_client_id and self.google_client_secret)

    @property
    def google_redirect_uri(self) -> str:
        return f"{self.public_base_url}/oauth/google/callback"


config = Config()

# Anthropic's published outbound ranges (https://platform.claude.com/docs/en/api/ip-addresses).
ANTHROPIC_EGRESS_RANGES = ["160.79.104.0/21", "153.61.208.0/20"]
# OpenAI's published list of the addresses ChatGPT apps (connectors) call from (snapshot: app/chatgpt_connectors.json).
OPENAI_CONNECTOR_RANGES_URL = "https://openai.com/chatgpt-connectors.json"

MODERN_PROTOCOL_VERSIONS = ["2026-07-28"]
LEGACY_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"]
ALL_PROTOCOL_VERSIONS = MODERN_PROTOCOL_VERSIONS + LEGACY_PROTOCOL_VERSIONS

ALLOWED_EXTENSIONS = [".txt", ".md"]
SCOPE_FILES_READ = "files:read"
SCOPE_DESCRIPTIONS = {
    "files:read": "List and read the .txt / .md files you uploaded",
    "openid": "Confirm who you are (OpenID Connect)",
    "profile": "See your name and username",
    "email": "See your email address",
    "offline_access": "Stay connected (refresh tokens) without asking you again",
}
