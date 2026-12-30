"""Tier 2 controlled write tools: write_file and edit_file with mandatory verified backups."""

from __future__ import annotations

import json
import os

from mcp.server.mcpserver import MCPServer

from remote_mcp.config import AppConfig
from remote_mcp.security.audit import AuditLogger
from remote_mcp.security.backup import BackupWriteError, safe_write_utf8_file
from remote_mcp.security.path_guard import PathGuard, PathGuardError


def register_write_tools(
    mcp: MCPServer,
    config: AppConfig,
    guard: PathGuard,
    audit: AuditLogger,
) -> None:
    """Register Tier 2 file creation and exact-match editing tools."""

    @mcp.tool()
    def write_file(root_id: str, rel_path: str, content: str) -> str:
        """Create or overwrite a UTF-8 (no BOM) text file inside an 'rw' root.

        If the file already exists, an automatic verified backup is created under
        <root>/.backups/<timestamp>/ before any modification occurs.
        """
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
                "backed_up": result.backed_up,
                "backup_path": backup_rel,
            },
            ensure_ascii=False,
        )

    @mcp.tool()
    def edit_file(
        root_id: str,
        rel_path: str,
        target: str,
        replacement: str,
        replace_all: bool = False,
    ) -> str:
        """Replace exact text inside an existing UTF-8 file in an 'rw' root (with mandatory backup)."""
        if not target:
            return json.dumps({"error": "INVALID_TARGET", "message": "target string must not be empty."}, ensure_ascii=False)

        try:
            resolved = guard.resolve(root_id, rel_path, require_write=True, must_exist=True, allow_dir=False)
            original = resolved.abs_path.read_text(encoding="utf-8")
        except PathGuardError as exc:
            audit.record(
                event_type="security_block",
                action="edit_file",
                status="denied",
                target=f"{root_id}:{rel_path}",
                detail={"code": exc.code, "reason": exc.reason},
            )
            return json.dumps({"error": exc.code, "message": exc.reason}, ensure_ascii=False)
        except OSError as exc:
            return json.dumps({"error": "READ_ERROR", "message": str(exc)}, ensure_ascii=False)

        occurrences = original.count(target)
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

        updated = original.replace(target, replacement) if replace_all else original.replace(target, replacement, 1)
        replaced_count = occurrences if replace_all else 1

        try:
            result = safe_write_utf8_file(
                root_abs=resolved.root_abs,
                target_abs=resolved.abs_path,
                rel_posix=resolved.rel_posix,
                content=updated,
                max_write_bytes=config.security.max_write_bytes,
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
                "backed_up": result.backed_up,
                "backup_path": backup_rel,
            },
            ensure_ascii=False,
        )
