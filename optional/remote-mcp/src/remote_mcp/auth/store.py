"""SQLite-backed persistent storage for OAuth 2.1 clients, pending requests, tokens, and lockouts.

Security properties:
- Authorization codes, access tokens, and refresh tokens are stored as SHA-256 digests only.
- Refresh token rotation revokes the previous refresh token atomically AND records it so
  replaying an already-rotated refresh token revokes the entire token family (M3).
- `oauth_clients.ever_authorized` protects previously bound clients from cleanup even after
  `revoke-all` or 30-day token expiry (prevents lockout under locked DCR, R2-H3).
- `pending_auth.failures` invalidates a single authorization request after max failures (R2-H2).
- TOTP time steps are recorded to prevent replay within the validity window (H6).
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
    failures: int = 0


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

    def _ensure_column(self, conn: sqlite3.Connection, table: str, column: str, col_def: str) -> None:
        cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_json TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    ever_authorized INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS dcr_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL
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
                    expires_at REAL NOT NULL,
                    failures INTEGER NOT NULL DEFAULT 0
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

                CREATE TABLE IF NOT EXISTS rotated_refresh_tokens (
                    token_hash TEXT PRIMARY KEY,
                    family_id TEXT NOT NULL,
                    rotated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS login_attempts (
                    bucket_key TEXT PRIMARY KEY,
                    failures INTEGER NOT NULL,
                    locked_until REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS totp_used_steps (
                    step INTEGER PRIMARY KEY,
                    used_at REAL NOT NULL
                );
                """
            )
            # Forward-compatible migrations for existing SQLite databases (R2-H2 & R2-H3)
            self._ensure_column(conn, "oauth_clients", "ever_authorized", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "pending_auth", "failures", "INTEGER NOT NULL DEFAULT 0")
            # Backfill ever_authorized for clients that already have tokens or auth codes
            conn.execute(
                """
                UPDATE oauth_clients
                SET ever_authorized = 1
                WHERE ever_authorized = 0
                  AND (
                    client_id IN (SELECT DISTINCT client_id FROM access_tokens)
                    OR client_id IN (SELECT DISTINCT client_id FROM refresh_tokens)
                    OR client_id IN (SELECT DISTINCT client_id FROM auth_codes)
                  )
                """
            )

    def purge_expired(self, now: float | None = None, *, unused_client_ttl: int = 1800) -> None:
        ts = time.time() if now is None else now
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM pending_auth WHERE expires_at <= ?", (ts,))
            conn.execute("DELETE FROM auth_codes WHERE expires_at <= ?", (ts,))
            conn.execute("DELETE FROM access_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?", (int(ts),))
            conn.execute("DELETE FROM refresh_tokens WHERE expires_at IS NOT NULL AND expires_at <= ?", (int(ts),))
            conn.execute("DELETE FROM dcr_events WHERE ts <= ?", (ts - 3600.0,))
            conn.execute("DELETE FROM totp_used_steps WHERE used_at <= ?", (ts - 300.0,))
            conn.execute("DELETE FROM rotated_refresh_tokens WHERE rotated_at <= ?", (ts - 86400.0 * 30,))
            conn.execute(
                "DELETE FROM login_attempts WHERE updated_at <= ? AND locked_until <= ?",
                (ts - 86400.0, ts),
            )
            # Only delete dynamically registered clients that were NEVER authorized (R2-H3)
            cutoff = ts - float(unused_client_ttl)
            conn.execute(
                """
                DELETE FROM oauth_clients
                WHERE ever_authorized = 0
                  AND created_at <= ?
                  AND client_id NOT IN (SELECT DISTINCT client_id FROM access_tokens)
                  AND client_id NOT IN (SELECT DISTINCT client_id FROM refresh_tokens)
                  AND client_id NOT IN (SELECT DISTINCT client_id FROM auth_codes)
                  AND client_id NOT IN (SELECT DISTINCT client_id FROM pending_auth)
                """,
                (cutoff,),
            )

    # --- Clients & DCR rate limit ---
    def check_and_record_dcr_rate(self, max_per_hour: int, now: float | None = None) -> bool:
        ts = time.time() if now is None else now
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM dcr_events WHERE ts <= ?", (ts - 3600.0,))
            row = conn.execute("SELECT COUNT(*) AS cnt FROM dcr_events").fetchone()
            cnt = int(row["cnt"]) if row else 0
            if cnt >= max_per_hour:
                return False
            conn.execute("INSERT INTO dcr_events (ts) VALUES (?)", (ts,))
            return True

    def count_clients(self) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM oauth_clients").fetchone()
            return int(row["cnt"]) if row else 0

    def save_client(self, client_id: str, client_data: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO oauth_clients (client_id, client_json, created_at, ever_authorized)
                VALUES (?, ?, ?, 0)
                ON CONFLICT(client_id) DO UPDATE SET
                    client_json = excluded.client_json
                """,
                (client_id, json.dumps(client_data), time.time()),
            )

    def mark_client_authorized(self, client_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE oauth_clients SET ever_authorized = 1 WHERE client_id = ?",
                (client_id,),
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
    def count_pending_auth(self) -> int:
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM pending_auth WHERE expires_at > ?", (now,)).fetchone()
            return int(row["cnt"]) if row else 0

    def save_pending_auth(self, req: PendingAuthRequest) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO pending_auth (
                    request_id, csrf_token, client_id, client_name,
                    redirect_uri, redirect_uri_explicit, state,
                    scopes_json, code_challenge, resource, expires_at, failures
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    req.failures,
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
                failures=int(row["failures"]),
            )

    def increment_pending_failure(self, request_id: str, *, max_failures: int) -> tuple[int, bool]:
        """Increment failure count for a single req_id and delete it once max_failures is reached (R2-H2)."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT failures FROM pending_auth WHERE request_id = ?",
                (request_id,),
            ).fetchone()
            if not row:
                return (max_failures, True)
            new_count = int(row["failures"]) + 1
            if new_count >= max_failures:
                conn.execute("DELETE FROM pending_auth WHERE request_id = ?", (request_id,))
                return (new_count, True)
            conn.execute(
                "UPDATE pending_auth SET failures = ? WHERE request_id = ?",
                (new_count, request_id),
            )
            return (new_count, False)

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
                failures=int(row["failures"]),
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
            conn.execute("UPDATE oauth_clients SET ever_authorized = 1 WHERE client_id = ?", (item.client_id,))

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
            conn.execute("UPDATE oauth_clients SET ever_authorized = 1 WHERE client_id = ?", (client_id,))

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

    def detect_and_revoke_replayed_refresh(self, raw_token: str) -> str | None:
        """If raw_token was already rotated earlier, revoke the entire token family and return family_id."""
        digest = sha256_hex(raw_token)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT family_id FROM rotated_refresh_tokens WHERE token_hash = ?",
                (digest,),
            ).fetchone()
            if not row:
                return None
            family_id = row["family_id"]
            conn.execute("DELETE FROM access_tokens WHERE family_id = ?", (family_id,))
            conn.execute("DELETE FROM refresh_tokens WHERE family_id = ?", (family_id,))
            return family_id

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
            conn.execute(
                "INSERT OR REPLACE INTO rotated_refresh_tokens (token_hash, family_id, rotated_at) VALUES (?, ?, ?)",
                (old_digest, family_id, time.time()),
            )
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

    def revoke_all_tokens(self) -> dict[str, int]:
        """Emergency revocation of all active access tokens, refresh tokens, auth codes, and pending requests."""
        with self._lock, self._connect() as conn:
            c_acc = conn.execute("DELETE FROM access_tokens").rowcount
            c_ref = conn.execute("DELETE FROM refresh_tokens").rowcount
            c_code = conn.execute("DELETE FROM auth_codes").rowcount
            c_pend = conn.execute("DELETE FROM pending_auth").rowcount
            return {
                "access_tokens": c_acc,
                "refresh_tokens": c_ref,
                "auth_codes": c_code,
                "pending_auth": c_pend,
            }

    # --- TOTP replay guard ---
    def try_consume_totp_step(self, step: int) -> bool:
        """Atomically mark a TOTP step as used; returns False if already consumed (replay blocked)."""
        now = time.time()
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM totp_used_steps WHERE used_at <= ?", (now - 300.0,))
            try:
                conn.execute("INSERT INTO totp_used_steps (step, used_at) VALUES (?, ?)", (step, now))
                return True
            except sqlite3.IntegrityError:
                return False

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
        """Increment failures and apply lockout once threshold reached."""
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
