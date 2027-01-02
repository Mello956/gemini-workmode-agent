"""Tier 2 controlled write tools: write_file and edit_file with backups, line-ending preservation, and shared rate limiter."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from collections import deque

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from remote_mcp.config import AppConfig
from remote_mcp.security.audit import AuditLogger
from remote_mcp.security.backup import BackupWriteError, safe_write_utf8_file
from remote_mcp.security.path_guard import PathGuard, PathGuardError

WRITE_TOOL_ANNOTATIONS = ToolAnnotations(read_only_hint=False, destructive_hint=True)


class WriteRateLimiter:
    """Thread-safe sliding-window rate limiter shared across Tier 2 write & doc conversion tools."""

    def __init__(self, max_per_minute: int) -> None:
        self._limit = max(1, max_per_minute)
        self._events: deque[float] = deque()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            while self._events and self._events[0] <= cutoff:
                self._events.popleft()
            if len(self._events) >= self._limit:
                return False
            self._events.append(now)
            return True


def register_write_tools(
    mcp: MCPServer,
    config: AppConfig,
    guard: PathGuard,
    audit: AuditLogger,
    limiter: WriteRateLimiter | None = None,
) -> None:
    """Register Tier 2 file creation and exact-match editing tools."""
    write_limiter = limiter or WriteRateLimiter(config.security.write_rate_limit_per_minute)

    @mcp.tool(annotations=WRITE_TOOL_ANNOTATIONS)
    def write_file(root_id: str, rel_path: str, content: str) -> str:
        """Create or overwrite a UTF-8 (no BOM) text file inside an 'rw' root.

        Refuses writing trusted manuals (GEMINI.md/AGENTS.md/skills/), .git/, IDE hooks,
        zero-click NTLM/auto-exec files, and (when allow_code_write=false) code/script files.
        Automatically creates a verified backup under .backups/ on overwrite.
        """
        if not write_limiter.allow():
            audit.record(
                event_type="security_block",
                action="write_file",
                status="denied",
                target=f"{root_id}:{rel_path}",
                detail={"reason": "write_rate_limit_exceeded"},
            )
            return json.dumps(
                {"error": "RATE_LIMITED", "message": "Write rate limit exceeded; please retry shortly."},
                ensure_ascii=False,
            )

        try:
            resolved = guard.resolve(root_id, rel_path, require_write=True, must_exist=False, allow_dir=False)
            if not resolved.rel_posix:
                raise PathGuardError("Cannot write to the root directory itself.", "IS_DIRECTORY")
            result = safe_write_utf8_file(
                root_abs=resolved.root_abs,
                target_abs=resolved.abs_path,
                rel_posix=resolved.rel_posix,
                content=content,
                max_write_bytes=config.security.max_write_bytes,
                max_backups=config.security.max_backups_per_root,
            )
        except PathGuardError as exc:
            audit.record(
                event_type="security_block",
                action="write_file",
                status="denied",
                target=f"{root_id}:{rel_path}",
                detail={"code": exc.code, "reason": exc.reason},
            )
            return json.dumps({"error": exc.code, "message": exc.reason}, ensure_ascii=False)
        except BackupWriteError as exc:
            audit.record(
                event_type="tool_call",
                action="write_file",
                status="error",
                target=f"{root_id}:{rel_path}",
                detail={"reason": str(exc)},
            )
            return json.dumps({"error": "BACKUP_WRITE_ERROR", "message": str(exc)}, ensure_ascii=False)

        backup_rel = (
            os.path.relpath(str(result.backup_path), str(resolved.root_abs)).replace("\\", "/")
            if result.backup_path
            else None
        )
        new_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
        audit.record(
            event_type="tool_call",
            action="write_file",
            status="ok",
            target=f"{root_id}:{result.rel_posix}",
            detail={"bytes": result.bytes_written, "backed_up": result.backed_up, "backup_rel": backup_rel},
        )
        return json.dumps(
            {
                "ok": True,
                "root_id": root_id,
                "path": result.rel_posix,
                "bytes_written": result.bytes_written,
                "sha256": new_sha256,
                "backed_up": result.backed_up,
                "backup_path": backup_rel,
            },
            ensure_ascii=False,
        )

    @mcp.tool(annotations=WRITE_TOOL_ANNOTATIONS)
    def edit_file(
        root_id: str,
        rel_path: str,
        target: str,
        replacement: str,
        replace_all: bool = False,
        expected_sha256: str = "",
    ) -> str:
        """Replace exact text inside an existing UTF-8 file in an 'rw' root (preserves CRLF/LF and backs up)."""
        if not target:
            return json.dumps({"error": "INVALID_TARGET", "message": "target string must not be empty."}, ensure_ascii=False)

        if not write_limiter.allow():
            audit.record(
                event_type="security_block",
                action="edit_file",
                status="denied",
                target=f"{root_id}:{rel_path}",
                detail={"reason": "write_rate_limit_exceeded"},
            )
            return json.dumps(
                {"error": "RATE_LIMITED", "message": "Write rate limit exceeded; please retry shortly."},
                ensure_ascii=False,
            )

        try:
            resolved = guard.resolve(root_id, rel_path, require_write=True, must_exist=True, allow_dir=False)
            raw_bytes = resolved.abs_path.read_bytes()
            current_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            if expected_sha256.strip() and current_sha256.lower() != expected_sha256.strip().lower():
                return json.dumps(
                    {
                        "error": "CONFLICT_MODIFIED",
                        "message": "File was modified concurrently (sha256 mismatch); re-read before editing.",
                        "current_sha256": current_sha256,
                    },
                    ensure_ascii=False,
                )
            original = raw_bytes.decode("utf-8")
        except PathGuardError as exc:
            audit.record(
                event_type="security_block",
                action="edit_file",
                status="denied",
                target=f"{root_id}:{rel_path}",
                detail={"code": exc.code, "reason": exc.reason},
            )
            return json.dumps({"error": exc.code, "message": exc.reason}, ensure_ascii=False)
        except UnicodeDecodeError:
            return json.dumps(
                {
                    "error": "NON_UTF8_FILE",
                    "message": "Target file is not valid UTF-8 (e.g., GBK or binary); edit_file only modifies UTF-8 text files.",
                },
                ensure_ascii=False,
            )
        except OSError as exc:
            return json.dumps({"error": "READ_ERROR", "message": str(exc)}, ensure_ascii=False)

        uses_crlf = "\r\n" in original
        eff_target = target
        eff_replacement = replacement
        if uses_crlf:
            if "\r\n" not in target and "\n" in target:
                cand_target = target.replace("\n", "\r\n")
                if cand_target in original:
                    eff_target = cand_target
            if eff_target in original and "\r\n" not in replacement and "\n" in replacement:
                eff_replacement = replacement.replace("\n", "\r\n")

        occurrences = original.count(eff_target)
        if occurrences == 0:
            return json.dumps(
                {"error": "TARGET_NOT_FOUND", "message": "Exact target text was not found in file."},
                ensure_ascii=False,
            )
        if occurrences > 1 and not replace_all:
            return json.dumps(
                {
                    "error": "AMBIGUOUS_TARGET",
                    "message": f"Target matched {occurrences} times. Provide more surrounding context or set replace_all=true.",
                },
                ensure_ascii=False,
            )

        updated = original.replace(eff_target, eff_replacement) if replace_all else original.replace(eff_target, eff_replacement, 1)
        replaced_count = occurrences if replace_all else 1

        try:
            result = safe_write_utf8_file(
                root_abs=resolved.root_abs,
                target_abs=resolved.abs_path,
                rel_posix=resolved.rel_posix,
                content=updated,
                max_write_bytes=config.security.max_write_bytes,
                max_backups=config.security.max_backups_per_root,
            )
        except BackupWriteError as exc:
            audit.record(
                event_type="tool_call",
                action="edit_file",
                status="error",
                target=f"{root_id}:{resolved.rel_posix}",
                detail={"reason": str(exc)},
            )
            return json.dumps({"error": "BACKUP_WRITE_ERROR", "message": str(exc)}, ensure_ascii=False)

        backup_rel = (
            os.path.relpath(str(result.backup_path), str(resolved.root_abs)).replace("\\", "/")
            if result.backup_path
            else None
        )
        new_sha256 = hashlib.sha256(updated.encode("utf-8")).hexdigest()
        audit.record(
            event_type="tool_call",
            action="edit_file",
            status="ok",
            target=f"{root_id}:{result.rel_posix}",
            detail={"replacements": replaced_count, "backed_up": result.backed_up, "backup_rel": backup_rel},
        )
        return json.dumps(
            {
                "ok": True,
                "root_id": root_id,
                "path": result.rel_posix,
                "replacements": replaced_count,
                "bytes_written": result.bytes_written,
                "sha256": new_sha256,
                "backed_up": result.backed_up,
                "backup_path": backup_rel,
            },
            ensure_ascii=False,
        )
