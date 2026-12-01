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


TEST_RECORD_TTL_DAYS = 30   # how long the `test` collection keeps each sign-in record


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
        self.auth_test = self.db["test"]          # under-the-hood record of every sign-in (app/auth_test.py)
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
        await self.auth_test.create_index("created_at", expireAfterSeconds=TEST_RECORD_TTL_DAYS * 86400)
        await self.auth_test.create_index("step5_tokens_issued.refresh_token_family", sparse=True)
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
        "google_linked": bool(user.get("google_sub")),
        "has_password": bool(user.get("password_hash")),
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


# ---------------------------------------------------------------- the user registry

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ROLES = ("user", "admin")
MIN_PASSWORD = 6
GMAIL_DOMAINS = ("gmail.com", "googlemail.com")


class UserError(ValueError):
    def __init__(self, status: int, code: str, detail: str):
        super().__init__(detail)
        self.status, self.code, self.detail = status, code, detail


def email_key(email: str | None) -> str:
    """Comparable form of an email: lower-case, and for Gmail without dots or +tags (Gmail ignores both)."""
    email = (email or "").strip().lower()
    local, _, domain = email.partition("@")
    if domain in GMAIL_DOMAINS:
        return local.split("+", 1)[0].replace(".", "") + "@gmail.com"
    return email


async def _email_owner(db: Database, email: str) -> dict | None:
    key = email_key(email)
    async for user in db.users.find({"email": {"$type": "string"}}):
        if email_key(user["email"]) == key:
            return user
    return None


def _check_name(name: str) -> str:
    name = (name or "").strip()
    if not 1 <= len(name) <= 80:
        raise UserError(400, "invalid_name", "Name must be 1–80 characters.")
    return name


def _check_email(email: str) -> str:
    email = (email or "").strip()
    if not EMAIL_RE.match(email) or len(email) > 120:
        raise UserError(400, "invalid_email", "That doesn't look like an email address.")
    return email.lower()


def _check_password(password: str) -> str:
    if len(password or "") < MIN_PASSWORD:
        raise UserError(400, "weak_password", f"Password must be at least {MIN_PASSWORD} characters.")
    return password


async def create_user(db: Database, *, username: str, name: str, email: str, password: str,
                      role: str = "user") -> dict:
    """Register someone. Only registered users can sign in — with their password, or with Google once linked."""
    username = (username or "").strip().lower()
    if not USERNAME_RE.match(username):
        raise UserError(400, "invalid_username", "Login: 2–32 characters, a–z, 0–9, dot, dash or underscore.")
    doc = {
        "username": username, "name": _check_name(name), "email": _check_email(email),
        "password_hash": hash_password(_check_password(password)), "role": role if role in ROLES else "user",
        "providers": ["password"], "avatar_url": None, "created_at": utcnow(),
    }
    if await db.users.find_one({"username": username}):
        raise UserError(409, "username_taken", f"The login '{username}' is already taken.")
    if await _email_owner(db, doc["email"]):
        raise UserError(409, "email_taken", f"{doc['email']} already belongs to another user.")
    try:
        doc["_id"] = (await db.users.insert_one(doc)).inserted_id
    except DuplicateKeyError:
        raise UserError(409, "username_taken", f"The login '{username}' is already taken.")
    return doc


async def update_user(db: Database, user: dict, *, name: str | None = None, email: str | None = None,
                      password: str | None = None, role: str | None = None) -> dict:
    """Change a user. A new email unlinks Google: the next Google sign-in must match the new address."""
    sets: dict = {}
    unsets: dict = {}
    if name is not None:
        sets["name"] = _check_name(name)
    if email is not None and email_key(email) != email_key(user.get("email")):
        sets["email"] = _check_email(email)
        owner = await _email_owner(db, sets["email"])
        if owner and owner["_id"] != user["_id"]:
            raise UserError(409, "email_taken", f"{sets['email']} already belongs to another user.")
        unsets = {"google_sub": "", "google_linked_at": ""}
    if password:
        sets["password_hash"] = hash_password(_check_password(password))
    if role is not None:
        if role not in ROLES:
            raise UserError(400, "invalid_role", "Role must be user or admin.")
        sets["role"] = role
    update: dict = {}
    if sets:
        update["$set"] = sets
    if unsets:
        update["$unset"] = unsets
    if update:
        await db.users.update_one({"_id": user["_id"]}, update)
    providers = {"password"} if (sets.get("password_hash") or user.get("password_hash")) else set()
    if user.get("google_sub") and not unsets:
        providers.add("google")
    await db.users.update_one({"_id": user["_id"]}, {"$set": {"providers": sorted(providers)}})
    return await db.users.find_one({"_id": user["_id"]})


async def match_google_user(db: Database, claims: dict) -> tuple[dict | None, str]:
    """Google sign-in for registered users only. → (user, how): how is "sub" or "email", else why it failed.

    First Google sign-in: the verified email must belong to a registered user → Google's `sub` is saved.
    From then on the user is found by `sub` (it never changes, even if the Gmail address does).
    """
    sub = str(claims.get("sub") or "")
    user = await db.users.find_one({"google_sub": sub}) if sub else None
    if user:
        await db.users.update_one({"_id": user["_id"]}, {"$set": {
            "last_google_login": utcnow(), "avatar_url": claims.get("picture") or user.get("avatar_url")}})
        return user, "sub"
    if not claims.get("email_verified"):
        return None, "unverified"
    user = await _email_owner(db, claims.get("email") or "")
    if not user:
        return None, "not_registered"
    if user.get("google_sub"):
        return None, "linked_elsewhere"
    try:
        await db.users.update_one({"_id": user["_id"]}, {
            "$set": {"google_sub": sub, "google_linked_at": utcnow(), "last_google_login": utcnow(),
                     "avatar_url": claims.get("picture") or user.get("avatar_url")},
            "$addToSet": {"providers": "google"}})
    except DuplicateKeyError:
        return None, "linked_elsewhere"
    return await db.users.find_one({"_id": user["_id"]}), "email"
