"""Structured JSONL audit logger with thread safety, size rotation, and secret redaction."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REDACTED_KEYS = frozenset({"password", "token", "access_token", "refresh_token", "secret", "authorization", "totp_code"})


def _sanitize_detail(detail: dict[str, Any] | None) -> dict[str, Any]:
    if not detail:
        return {}
    clean: dict[str, Any] = {}
    for k, v in detail.items():
        if k.lower() in REDACTED_KEYS:
            clean[k] = "[REDACTED]"
        elif isinstance(v, str) and len(v) > 500:
            clean[k] = v[:500] + "...[truncated]"
        else:
            clean[k] = v
    return clean


class AuditLogger:
    """Append-only JSONL audit log for all auth events, tool invocations, and blocks."""

    def __init__(self, log_path: Path, max_bytes: int = 10 * 1024 * 1024) -> None:
        self._path = log_path
        self._max_bytes = max_bytes
        self._lock = threading.Lock()
        self._path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def path(self) -> Path:
        return self._path

    def _rotate_if_needed(self) -> None:
        if self._path.exists() and self._path.stat().st_size >= self._max_bytes:
            rotated = self._path.with_suffix(self._path.suffix + ".1")
            if rotated.exists():
                rotated.unlink(missing_ok=True)
            self._path.replace(rotated)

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
            "target": target,
            "client_id": client_id,
            "detail": _sanitize_detail(detail),
        }
        line = json.dumps(entry, ensure_ascii=False) + "\n"
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._rotate_if_needed()
            with self._path.open("a", encoding="utf-8", newline="\n") as f:
                f.write(line)
