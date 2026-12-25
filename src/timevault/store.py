"""Local vault store: SQLite-backed, stdlib only.

Secrets are stored XOR-encrypted with a per-entry key derived from a
random token. The token (shown once to the creator) is never stored.
This is convenience/obfuscation-grade at rest, NOT a substitute for a
real KMS — see README "Honest limits".
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest())
        counter += 1
    return bytes(out[:length])


def encrypt(plaintext: str, token: str) -> tuple[bytes, bytes]:
    data = plaintext.encode("utf-8")
    nonce = secrets.token_bytes(16)
    key = hashlib.sha256(token.encode("utf-8")).digest()
    stream = _keystream(key, nonce, len(data))
    cipher = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()
    return nonce + tag + cipher, nonce


def decrypt(blob: bytes, token: str) -> str:
    nonce, tag, cipher = blob[:16], blob[16:48], blob[48:]
    key = hashlib.sha256(token.encode("utf-8")).digest()
    expect = hmac.new(key, nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(expect, tag):
        raise ValueError("decryption failed: wrong token or corrupted entry")
    stream = _keystream(key, nonce, len(cipher))
    return bytes(a ^ b for a, b in zip(cipher, stream)).decode("utf-8")


@dataclass
class Entry:
    id: str
    created_at: float
    expires_at: float | None
    max_views: int | None
    views: int
    label: str


SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
    id         TEXT PRIMARY KEY,
    blob       BLOB NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL,
    max_views  INTEGER,
    views      INTEGER NOT NULL DEFAULT 0,
    label      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_expires ON entries(expires_at);
"""


class VaultError(Exception):
    pass


class Vault:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.db_path)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)
        self._db.commit()

    def close(self) -> None:
        self._db.close()

    # -- create ------------------------------------------------------------
    def create(self, secret: str, *, ttl_seconds: float | None = None,
               max_views: int | None = None, label: str = "",
               now: float | None = None) -> tuple[str, str, float | None]:
        """Store a secret. Returns (entry_id, token, expires_at).

        The token is the ONLY decryption key and is returned once —
        it is never written to disk.
        """
        now = time.time() if now is None else now
        token = secrets.token_urlsafe(24)
        blob, _nonce = encrypt(secret, token)
        entry_id = secrets.token_urlsafe(9)
        expires = (now + ttl_seconds) if ttl_seconds else None
        with self._db:
            self._db.execute(
                "INSERT INTO entries(id, blob, created_at, expires_at, max_views, label) "
                "VALUES (?,?,?,?,?,?)",
                (entry_id, blob, now, expires, max_views, label or ""),
            )
        return entry_id, token, expires

    # -- read --------------------------------------------------------------
    def read(self, entry_id: str, token: str,
             now: float | None = None) -> str:
        now = time.time() if now is None else now
        row = self._db.execute(
            "SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
        if row is None:
            raise VaultError("not found (never existed, burned, or expired)")
        self._check_alive(row, now)
        plaintext = decrypt(bytes(row["blob"]), token)  # raises on wrong token
        views = int(row["views"]) + 1
        with self._db:
            if row["max_views"] is not None and views >= int(row["max_views"]):
                self._db.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
            else:
                self._db.execute(
                    "UPDATE entries SET views = ? WHERE id = ?", (views, entry_id))
        return plaintext

    def _check_alive(self, row: sqlite3.Row, now: float) -> None:
        if row["expires_at"] is not None and now >= float(row["expires_at"]):
            with self._db:
                self._db.execute("DELETE FROM entries WHERE id = ?", (row["id"],))
            raise VaultError("expired and destroyed")
        if row["max_views"] is not None and int(row["views"]) >= int(row["max_views"]):
            with self._db:
                self._db.execute("DELETE FROM entries WHERE id = ?", (row["id"],))
            raise VaultError("view limit reached and destroyed")

    # -- lifecycle ---------------------------------------------------------
    def burn(self, entry_id: str) -> bool:
        with self._db:
            cur = self._db.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
        return cur.rowcount > 0

    def purge_expired(self, now: float | None = None) -> int:
        now = time.time() if now is None else now
        with self._db:
            cur = self._db.execute(
                "DELETE FROM entries WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (now,))
        return cur.rowcount

    def list_entries(self, now: float | None = None) -> list[Entry]:
        now = time.time() if now is None else now
        self.purge_expired(now)
        rows = self._db.execute(
            "SELECT id, created_at, expires_at, max_views, views, label "
            "FROM entries ORDER BY created_at").fetchall()
        return [
            Entry(
                id=r["id"],
                created_at=float(r["created_at"]),
                expires_at=(float(r["expires_at"]) if r["expires_at"] is not None else None),
                max_views=(int(r["max_views"]) if r["max_views"] is not None else None),
                views=int(r["views"]),
                label=r["label"] or "",
            )
            for r in rows
        ]
