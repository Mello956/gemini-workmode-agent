"""Structured JSONL audit logger with thread safety, multi-file rotation, and secret/URL redaction."""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

REDACTED_KEYS = frozenset(
    {"password", "token", "access_token", "refresh_token", "secret", "authorization", "totp_code", "client_secret"}
)

URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def sanitize_url_for_log(text: str) -> str:
    """Strip query strings and fragments from any http(s) URL before writing to audit log."""

    def _repl(match: re.Match[str]) -> str:
        raw = match.group(0)
        parsed = urlparse(raw)
        if parsed.query or parsed.fragment:
            cleaned = urlunparse(parsed._replace(query="REDACTED" if parsed.query else "", fragment=""))
            return cleaned
        return raw

    return URL_RE.sub(_repl, text)


def _sanitize_detail(detail: dict[str, Any] | None) -> dict[str, Any]:
    if not detail:
        return {}
    clean: dict[str, Any] = {}
    for k, v in detail.items():
        if k.lower() in REDACTED_KEYS:
            clean[k] = "[REDACTED]"
        elif isinstance(v, str):
            val = sanitize_url_for_log(v)
            clean[k] = val[:500] + "...[truncated]" if len(val) > 500 else val
        else:
            clean[k] = v
    return clean


class AuditLogger:
    """Append-only JSONL audit log with multi-file rotation (keeps up to max_backups files)."""

    def __init__(self, log_path: Path, max_bytes: int = 10 * 1024 * 1024, max_backups: int = 5) -> None:
        self._path = log_path
        self._max_bytes = max_bytes
        self._max_backups = max(1, max_backups)
        self._lock = threading.Lock()
        self._path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def path(self) -> Path:
        return self._path

    def _rotate_if_needed(self) -> None:
        if not (self._path.exists() and self._path.stat().st_size >= self._max_bytes):
            return
        # Shift .4 -> .5, ..., .1 -> .2, current -> .1
        for idx in range(self._max_backups, 0, -1):
            src = self._path if idx == 1 else self._path.with_suffix(f"{self._path.suffix}.{idx - 1}")
            dst = self._path.with_suffix(f"{self._path.suffix}.{idx}")
            if src.exists():
                if dst.exists():
                    dst.unlink(missing_ok=True)
                src.replace(dst)

    def record(
        self,
        *,
        event_type: str,
        action: str,
        status: str,
        target: str = "",
        client_id: str = "",
        detail: dict[str, Any] | None = None,
    ) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event_type": event_type,
            "action": action,
            "status": status,
            "target": sanitize_url_for_log(target),
            "client_id": client_id,
            "detail": _sanitize_detail(detail),
        }
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._rotate_if_needed()
            with self._path.open("a", encoding="utf-8", newline="\n") as f:
                f.write(line)
