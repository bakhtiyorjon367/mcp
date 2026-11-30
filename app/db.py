"""MongoDB: users, OAuth clients, refresh tokens, settings and files (GridFS).

Captured traffic is NOT stored here — it is streamed live (see events.py).

Short-lived state (browser sessions, OAuth flows, auth codes, legacy MCP sessions) is NOT here —
it lives in memory (see store.py) and disappears on restart, on purpose.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
from datetime import datetime, timezone

from gridfs import AsyncGridFSBucket
from pymongo import ASCENDING, DESCENDING, AsyncMongoClient
from pymongo.errors import DuplicateKeyError

from .config import Config


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------- passwords (stdlib scrypt)

def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, stored: str | None) -> bool:
    try:
        _, n, r, p, salt_b64, digest_b64 = (stored or "").split("$")
        digest = hashlib.scrypt(
            password.encode(), salt=base64.b64decode(salt_b64), n=int(n), r=int(r), p=int(p), dklen=32
        )
        return hmac.compare_digest(digest, base64.b64decode(digest_b64))
    except Exception:
        return False


# ---------------------------------------------------------------- database handle

class Database:
    def __init__(self, cfg: Config):
        self.client: AsyncMongoClient = AsyncMongoClient(cfg.mongo_url, tz_aware=True, serverSelectionTimeoutMS=5000)
        self.db = self.client[cfg.mongo_db]
        self.users = self.db["users"]
        self.oauth_clients = self.db["oauth_clients"]
        self.refresh_tokens = self.db["refresh_tokens"]
        self.settings = self.db["settings"]
        self.files = AsyncGridFSBucket(self.db, bucket_name="files")
        self.files_meta = self.db["files.files"]

    async def init(self, cfg: Config) -> None:
        await self.client.admin.command("ping")
        await self.users.create_index("username", unique=True)
        await self.users.create_index("google_sub", unique=True, sparse=True)
        await self.oauth_clients.create_index("client_id", unique=True)
        await self.refresh_tokens.create_index("token_hash", unique=True)
        await self.refresh_tokens.create_index("family_id")
        await self.refresh_tokens.create_index("expires_at", expireAfterSeconds=0)
        await self.files_meta.create_index([("metadata.owner_id", ASCENDING), ("uploadDate", DESCENDING)])

    async def close(self) -> None:
        await self.client.close()


# ---------------------------------------------------------------- users

SAMPLE_USERS = [
    {"username": "admin", "name": "Lab Admin", "email": "admin@chuncheon.uz", "role": "admin"},
    {"username": "alice", "name": "Alice Kim", "email": "alice@chuncheon.uz", "role": "user"},
    {"username": "bobur", "name": "Bobur Karimov", "email": "bobur@chuncheon.uz", "role": "user"},
    {"username": "jisoo", "name": "Jisoo Park", "email": "jisoo@chuncheon.uz", "role": "user"},
    {"username": "dilnoza", "name": "Dilnoza Rahimova", "email": "dilnoza@chuncheon.uz", "role": "user"},
]


async def seed_users(db: Database, cfg: Config) -> list[str]:
    """Create the 5 sample users if they don't exist yet. Returns the usernames created."""
    created = []
    for sample in SAMPLE_USERS:
        if await db.users.find_one({"username": sample["username"]}):
            continue
        password = cfg.seed_admin_password if sample["role"] == "admin" else cfg.seed_user_password
        doc = {
            **sample,
            "password_hash": hash_password(password),
            "providers": ["password"],
            "avatar_url": None,
            "created_at": utcnow(),
            "sample": True,
        }
        try:
            await db.users.insert_one(doc)
            created.append(sample["username"])
        except DuplicateKeyError:
            pass
    return created


def user_public(user: dict) -> dict:
    return {
        "id": str(user["_id"]),
        "username": user["username"],
        "name": user.get("name") or user["username"],
        "email": user.get("email"),
        "role": user.get("role", "user"),
        "avatar_url": user.get("avatar_url"),
        "providers": user.get("providers", []),
        "created_at": user["created_at"].isoformat() if user.get("created_at") else None,
    }


def user_ref(user: dict | None, auth_method: str | None = None) -> dict | None:
    if not user:
        return None
    return {
        "id": str(user["_id"]),
        "username": user["username"],
        "name": user.get("name") or user["username"],
        "role": user.get("role", "user"),
        "auth_method": auth_method,
    }


async def find_or_create_google_user(db: Database, cfg: Config, claims: dict) -> dict:
    """Google users are created on first sign-in, keyed by Google's stable `sub`."""
    sub = claims["sub"]
    email = (claims.get("email") or "").lower() or None
    existing = await db.users.find_one({"google_sub": sub})
    updates = {
        "name": claims.get("name") or (email.split("@")[0] if email else "Google user"),
        "avatar_url": claims.get("picture"),
        "email": email,
        "last_google_login": utcnow(),
    }
    if email and email in cfg.admin_emails:
        updates["role"] = "admin"
    if existing:
        await db.users.update_one({"_id": existing["_id"]}, {"$set": updates})
        return await db.users.find_one({"_id": existing["_id"]})

    base = re.sub(r"[^a-z0-9]+", "", (email or "google").split("@")[0].lower())[:20] or "google"
    username, n = base, 1
    while await db.users.find_one({"username": username}):
        n += 1
        username = f"{base}{n}"
    doc = {
        "username": username,
        "role": "admin" if (email and email in cfg.admin_emails) else "user",
        "google_sub": sub,
        "providers": ["google"],
        "password_hash": None,
        "created_at": utcnow(),
        **updates,
    }
    result = await db.users.insert_one(doc)
    doc["_id"] = result.inserted_id
    return doc
