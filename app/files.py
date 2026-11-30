"""User files (.txt / .md, ≤ 20 MB) stored in MongoDB GridFS — GridFS because a single MongoDB
document is capped at 16 MB. Shared by the dashboard upload API and the MCP tools."""

from __future__ import annotations

import hashlib
import re
from collections import OrderedDict

from bson import ObjectId

from .config import ALLOWED_EXTENSIONS, Config
from .db import Database


class FileError(Exception):
    def __init__(self, status: int, code: str, detail: str):
        super().__init__(detail)
        self.status, self.code, self.detail = status, code, detail


def clean_name(filename: str | None) -> str:
    name = (filename or "").replace("\\", "/").split("/")[-1]
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip().strip(".")
    return name[:200] or "untitled.txt"


def file_info(doc: dict) -> dict:
    meta = doc.get("metadata") or {}
    return {
        "id": str(doc["_id"]),
        "name": doc.get("filename"),
        "size": doc.get("length", 0),
        "chars": meta.get("chars", 0),
        "lines": meta.get("lines", 0),
        "sha256": meta.get("sha256", ""),
        "content_type": meta.get("content_type", "text/plain"),
        "uploaded_at": doc["uploadDate"].isoformat() if doc.get("uploadDate") else None,
    }


async def list_files(db: Database, owner_id: str) -> list[dict]:
    cursor = db.files_meta.find({"metadata.owner_id": owner_id}).sort("uploadDate", -1)
    return [file_info(doc) async for doc in cursor]


async def quota(db: Database, cfg: Config, owner_id: str) -> dict:
    files = await list_files(db, owner_id)
    return {"used_bytes": sum(f["size"] for f in files), "limit_bytes": cfg.user_quota_bytes,
            "count": len(files), "max_count": cfg.max_files_per_user}


def validate_and_decode(name: str, data: bytes, cfg: Config) -> str:
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
    if ext not in ALLOWED_EXTENSIONS:
        raise FileError(400, "invalid_extension", f"Only {', '.join(ALLOWED_EXTENSIONS)} files are accepted (got {ext or 'no extension'}).")
    if len(data) > cfg.max_upload_bytes:
        raise FileError(413, "too_large", f"File is {len(data) / 1048576:.1f} MB; the limit is {cfg.max_upload_bytes // 1048576} MB.")
    if not data:
        raise FileError(400, "empty_file", "The file is empty.")
    if b"\x00" in data:
        raise FileError(400, "binary_content", "This looks like a binary file, not plain text.")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise FileError(400, "not_utf8", f"The file is not valid UTF-8 text (byte {exc.start}).")


async def save_file(db: Database, cfg: Config, owner_id: str, filename: str | None, data: bytes) -> dict:
    name = clean_name(filename)
    text = validate_and_decode(name, data, cfg)
    q = await quota(db, cfg, owner_id)
    if q["count"] >= cfg.max_files_per_user:
        raise FileError(409, "quota_exceeded", f"You already have {q['count']} files (max {cfg.max_files_per_user}).")
    if q["used_bytes"] + len(data) > cfg.user_quota_bytes:
        raise FileError(409, "quota_exceeded", f"This upload would exceed your {cfg.user_quota_bytes // 1048576} MB quota.")

    stem, dot, ext = name.rpartition(".")
    candidate, n = name, 1
    while await db.files_meta.find_one({"metadata.owner_id": owner_id, "filename": candidate}):
        n += 1
        candidate = f"{stem} ({n}){dot}{ext}"

    metadata = {
        "owner_id": owner_id,
        "content_type": "text/markdown" if name.lower().endswith(".md") else "text/plain",
        "chars": len(text),
        "lines": text.count("\n") + (1 if text and not text.endswith("\n") else 0),
        "sha256": hashlib.sha256(data).hexdigest(),
        "original_name": filename,
    }
    file_id = await db.files.upload_from_stream(candidate, data, metadata=metadata)
    doc = await db.files_meta.find_one({"_id": file_id})
    return file_info(doc)


async def find_file(db: Database, owner_id: str, ref: str) -> dict | None:
    """Find by id, or by exact name (newest first) — what an LLM is likely to pass."""
    ref = (ref or "").strip()
    if ObjectId.is_valid(ref):
        doc = await db.files_meta.find_one({"_id": ObjectId(ref), "metadata.owner_id": owner_id})
        if doc:
            return doc
    return await db.files_meta.find_one({"metadata.owner_id": owner_id, "filename": ref}, sort=[("uploadDate", -1)])


_text_cache: OrderedDict[str, str] = OrderedDict()
_CACHE_CHARS = 60_000_000


async def read_text(db: Database, doc: dict) -> str:
    key = f"{doc['_id']}:{doc.get('uploadDate')}"
    if key in _text_cache:
        _text_cache.move_to_end(key)
        return _text_cache[key]
    stream = await db.files.open_download_stream(doc["_id"])
    text = (await stream.read()).decode("utf-8-sig", "replace")
    _text_cache[key] = text
    while sum(len(v) for v in _text_cache.values()) > _CACHE_CHARS and len(_text_cache) > 1:
        _text_cache.popitem(last=False)
    return text


async def delete_file(db: Database, owner_id: str, file_id: str) -> bool:
    if not ObjectId.is_valid(file_id):
        return False
    doc = await db.files_meta.find_one({"_id": ObjectId(file_id), "metadata.owner_id": owner_id})
    if not doc:
        return False
    await db.files.delete(doc["_id"])
    return True
