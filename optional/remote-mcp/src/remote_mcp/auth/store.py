"""SQLite-backed persistent storage for OAuth 2.1 clients, pending requests, tokens, and lockouts.

Security properties:
- Authorization codes, access tokens, and refresh tokens are stored as SHA-256 digests only.
- Refresh token rotation revokes the previous refresh token atomically.
- Login failure tracking enforces lockout windows against online brute force.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def sha256_hex(secret_value: str) -> str:
    return hashlib.sha256(secret_value.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PendingAuthRequest:
    request_id: str
    csrf_token: str
    client_id: str
    client_name: str
    redirect_uri: str
    redirect_uri_provided_explicitly: bool
    state: str | None
    scopes: list[str]
    code_challenge: str
    resource: str | None
    expires_at: float


@dataclass(frozen=True)
class StoredAuthCode:
    code_hash: str
    client_id: str
    redirect_uri: str
    redirect_uri_provided_explicitly: bool
    scopes: list[str]
    code_challenge: str
    resource: str | None
    subject: str
    expires_at: float


@dataclass(frozen=True)
class StoredToken:
    token_hash: str
    family_id: str
    client_id: str
    scopes: list[str]
    resource: str | None
    subject: str
    expires_at: int | None


class OAuthStore:
    """Thread-safe SQLite store for OAuth 2.1 state."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS pending_auth (
                    request_id TEXT PRIMARY KEY,
                    csrf_token TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    client_name TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    redirect_uri_explicit INTEGER NOT NULL,
                    state TEXT,
                    scopes_json TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    resource TEXT,
                    expires_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS auth_codes (
                    code_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    redirect_uri_explicit INTEGER NOT NULL,
                    scopes_json TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    resource TEXT,
                    subject TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS access_tokens (
                    token_hash TEXT PRIMARY KEY,
                    family_id TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    scopes_json TEXT NOT NULL,
                    resource TEXT,
                    subject TEXT NOT NULL,
                    expires_at INTEGER
                );

                CREATE TABLE IF NOT EXISTS refresh_tokens (
                    token_hash TEXT PRIMARY KEY,
                    family_id TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    scopes_json TEXT NOT NULL,
                    resource TEXT,
                    subject TEXT NOT NULL,
                    expires_at INTEGER
                );

                CREATE TABLE IF NOT EXISTS login_attempts (
                    bucket_key TEXT PRIMARY KEY,
                    failures INTEGER NOT NULL,
                    locked_until REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                """
            )

    def purge_expired(self, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM pending_auth WHERE expires_at <= ?", (ts,))
            conn.execute("DELETE FROM auth_codes WHERE expires_at <= ?", (ts,))
            conn.execute("DELETE FROM access_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?", (int(ts),))
            conn.execute("DELETE FROM refresh_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?", (int(ts),))

    # --- Clients ---
    def count_clients(self) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM oauth_clients").fetchone()
            return int(row["cnt"]) if row else 0

    def save_client(self, client_id: str, client_data: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO oauth_clients (client_id, client_json, created_at)
                VALUES (?, ?, ?)
                """,
                (client_id, json.dumps(client_data), time.time()),
            )

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT client_json FROM oauth_clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
            if not row:
                return None
            return json.loads(row["client_json"])

    # --- Pending authorization requests ---
    def save_pending_auth(self, req: PendingAuthRequest) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO pending_auth (
                    request_id, csrf_token, client_id, client_name,
                    redirect_uri, redirect_uri_explicit, state,
                    scopes_json, code_challenge, resource, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    req.request_id,
                    req.csrf_token,
                    req.client_id,
                    req.client_name,
                    req.redirect_uri,
                    1 if req.redirect_uri_provided_explicitly else 0,
                    req.state,
                    json.dumps(req.scopes),
                    req.code_challenge,
                    req.resource,
                    req.expires_at,
                ),
            )

    def get_pending_auth(self, request_id: str) -> PendingAuthRequest | None:
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM pending_auth WHERE request_id = ?",
                (request_id,),
            ).fetchone()
            if not row:
                return None
            if float(row["expires_at"]) <= now:
                conn.execute("DELETE FROM pending_auth WHERE request_id = ?", (request_id,))
                return None
            return PendingAuthRequest(
                request_id=row["request_id"],
                csrf_token=row["csrf_token"],
                client_id=row["client_id"],
                client_name=row["client_name"],
                redirect_uri=row["redirect_uri"],
                redirect_uri_provided_explicitly=bool(row["redirect_uri_explicit"]),
                state=row["state"],
                scopes=json.loads(row["scopes_json"]),
                code_challenge=row["code_challenge"],
                resource=row["resource"],
                expires_at=float(row["expires_at"]),
            )

    def consume_pending_auth(self, request_id: str) -> PendingAuthRequest | None:
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM pending_auth WHERE request_id = ?",
                (request_id,),
            ).fetchone()
            if not row:
                return None
            conn.execute("DELETE FROM pending_auth WHERE request_id = ?", (request_id,))
            if float(row["expires_at"]) <= now:
                return None
            return PendingAuthRequest(
                request_id=row["request_id"],
                csrf_token=row["csrf_token"],
                client_id=row["client_id"],
                client_name=row["client_name"],
                redirect_uri=row["redirect_uri"],
                redirect_uri_provided_explicitly=bool(row["redirect_uri_explicit"]),
                state=row["state"],
                scopes=json.loads(row["scopes_json"]),
                code_challenge=row["code_challenge"],
                resource=row["resource"],
                expires_at=float(row["expires_at"]),
            )

    # --- Authorization codes ---
    def save_auth_code(self, raw_code: str, item: StoredAuthCode) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO auth_codes (
                    code_hash, client_id, redirect_uri, redirect_uri_explicit,
                    scopes_json, code_challenge, resource, subject, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sha256_hex(raw_code),
                    item.client_id,
                    item.redirect_uri,
                    1 if item.redirect_uri_provided_explicitly else 0,
                    json.dumps(item.scopes),
                    item.code_challenge,
                    item.resource,
                    item.subject,
                    item.expires_at,
                ),
            )

    def get_auth_code(self, client_id: str, raw_code: str) -> StoredAuthCode | None:
        now = time.time()
        digest = sha256_hex(raw_code)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM auth_codes WHERE code_hash = ? AND client_id = ?",
                (digest, client_id),
            ).fetchone()
            if not row:
                return None
            if float(row["expires_at"]) <= now:
                conn.execute("DELETE FROM auth_codes WHERE code_hash = ?", (digest,))
                return None
            return StoredAuthCode(
                code_hash=row["code_hash"],
                client_id=row["client_id"],
                redirect_uri=row["redirect_uri"],
                redirect_uri_provided_explicitly=bool(row["redirect_uri_explicit"]),
                scopes=json.loads(row["scopes_json"]),
                code_challenge=row["code_challenge"],
                resource=row["resource"],
                subject=row["subject"],
                expires_at=float(row["expires_at"]),
            )

    def delete_auth_code(self, raw_code: str) -> bool:
        digest = sha256_hex(raw_code)
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM auth_codes WHERE code_hash = ?", (digest,))
            return cur.rowcount > 0

    # --- Access & Refresh tokens ---
    def save_token_pair(
        self,
        *,
        family_id: str,
        client_id: str,
        scopes: list[str],
        resource: str | None,
        subject: str,
        raw_access_token: str,
        access_expires_at: int,
        raw_refresh_token: str,
        refresh_expires_at: int,
    ) -> None:
        scopes_json = json.dumps(scopes)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO access_tokens (token_hash, family_id, client_id, scopes_json, resource, subject, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (sha256_hex(raw_access_token), family_id, client_id, scopes_json, resource, subject, access_expires_at),
            )
            conn.execute(
                """
                INSERT INTO refresh_tokens (token_hash, family_id, client_id, scopes_json, resource, subject, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (sha256_hex(raw_refresh_token), family_id, client_id, scopes_json, resource, subject, refresh_expires_at),
            )

    def get_access_token(self, raw_token: str) -> StoredToken | None:
        now = int(time.time())
        digest = sha256_hex(raw_token)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM access_tokens WHERE token_hash = ?",
                (digest,),
            ).fetchone()
            if not row:
                return None
            exp = row["expires_at"]
            if exp is not None and int(exp) <= now:
                conn.execute("DELETE FROM access_tokens WHERE token_hash = ?", (digest,))
                return None
            return StoredToken(
                token_hash=row["token_hash"],
                family_id=row["family_id"],
                client_id=row["client_id"],
                scopes=json.loads(row["scopes_json"]),
                resource=row["resource"],
                subject=row["subject"],
                expires_at=int(exp) if exp is not None else None,
            )

    def get_refresh_token(self, client_id: str, raw_token: str) -> StoredToken | None:
        now = int(time.time())
        digest = sha256_hex(raw_token)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM refresh_tokens WHERE token_hash = ? AND client_id = ?",
                (digest, client_id),
            ).fetchone()
            if not row:
                return None
            exp = row["expires_at"]
            if exp is not None and int(exp) <= now:
                conn.execute("DELETE FROM refresh_tokens WHERE token_hash = ?", (digest,))
                return None
            return StoredToken(
                token_hash=row["token_hash"],
                family_id=row["family_id"],
                client_id=row["client_id"],
                scopes=json.loads(row["scopes_json"]),
                resource=row["resource"],
                subject=row["subject"],
                expires_at=int(exp) if exp is not None else None,
            )

    def rotate_refresh_token(
        self,
        *,
        old_raw_refresh_token: str,
        client_id: str,
        scopes: list[str],
        resource: str | None,
        subject: str,
        new_raw_access_token: str,
        access_expires_at: int,
        new_raw_refresh_token: str,
        refresh_expires_at: int,
    ) -> bool:
        old_digest = sha256_hex(old_raw_refresh_token)
        scopes_json = json.dumps(scopes)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT family_id FROM refresh_tokens WHERE token_hash = ? AND client_id = ?",
                (old_digest, client_id),
            ).fetchone()
            if not row:
                return False
            family_id = row["family_id"]
            conn.execute("DELETE FROM refresh_tokens WHERE token_hash = ?", (old_digest,))
            conn.execute("DELETE FROM access_tokens WHERE family_id = ?", (family_id,))
            conn.execute(
                """
                INSERT INTO access_tokens (token_hash, family_id, client_id, scopes_json, resource, subject, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (sha256_hex(new_raw_access_token), family_id, client_id, scopes_json, resource, subject, access_expires_at),
            )
            conn.execute(
                """
                INSERT INTO refresh_tokens (token_hash, family_id, client_id, scopes_json, resource, subject, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (sha256_hex(new_raw_refresh_token), family_id, client_id, scopes_json, resource, subject, refresh_expires_at),
            )
            return True

    def revoke_by_token(self, raw_token: str) -> bool:
        digest = sha256_hex(raw_token)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT family_id FROM access_tokens WHERE token_hash = ?",
                (digest,),
            ).fetchone()
            if not row:
                row = conn.execute(
                    "SELECT family_id FROM refresh_tokens WHERE token_hash = ?",
                    (digest,),
                ).fetchone()
            if not row:
                return False
            family_id = row["family_id"]
            conn.execute("DELETE FROM access_tokens WHERE family_id = ?", (family_id,))
            conn.execute("DELETE FROM refresh_tokens WHERE family_id = ?", (family_id,))
            return True

    # --- Login brute-force protection ---
    def get_lockout_remaining(self, bucket_key: str) -> int:
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT locked_until FROM login_attempts WHERE bucket_key = ?",
                (bucket_key,),
            ).fetchone()
            if not row:
                return 0
            remaining = float(row["locked_until"]) - now
            return max(0, int(remaining))

    def record_login_failure(self, bucket_key: str, *, max_failures: int, lockout_seconds: int) -> tuple[int, int]:
        """Increment failures and apply lockout once threshold reached.

        Returns (failures_count, lockout_remaining_seconds).
        """
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT failures, locked_until FROM login_attempts WHERE bucket_key = ?",
                (bucket_key,),
            ).fetchone()
            if not row or (float(row["locked_until"]) > 0 and float(row["locked_until"]) <= now):
                failures = 1
            else:
                failures = int(row["failures"]) + 1

            locked_until = 0.0
            if failures >= max_failures:
                locked_until = now + lockout_seconds

            conn.execute(
                """
                INSERT OR REPLACE INTO login_attempts (bucket_key, failures, locked_until, updated_at)
                VALUES (?, ?, ?, ?)
                """,
                (bucket_key, failures, locked_until, now),
            )
            remaining = max(0, int(locked_until - now)) if locked_until > now else 0
            return failures, remaining

    def clear_login_failures(self, bucket_key: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM login_attempts WHERE bucket_key = ?", (bucket_key,))
