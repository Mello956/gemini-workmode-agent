"""Tier 3 controlled preset command runner (disabled by default; zero shell interpolation).

Hardening (H1):
- Resolves preset argv[0] to an absolute executable path via shutil.which (prevents PATH hijacking).
- Never ships arbitrary code-execution presets (such as pytest) by default.
- Enforces shell=False, strict working-directory containment, argument sanitization,
  sensitive environment stripping, timeout, and output truncation.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from remote_mcp.config import AppConfig
from remote_mcp.security.audit import AuditLogger
from remote_mcp.security.path_guard import PathGuard, PathGuardError
from remote_mcp.security.secret_scanner import redact_line_secrets

READ_ONLY_CMD_ANNOTATIONS = ToolAnnotations(read_only_hint=True, destructive_hint=False)
EXEC_CMD_ANNOTATIONS = ToolAnnotations(read_only_hint=False, destructive_hint=True)


def _redact_multiline_text(text: str) -> str:
    if not text:
        return text
    lines = text.splitlines(keepends=True)
    redacted_parts: list[str] = []
    for idx, line in enumerate(lines, start=1):
        clean, _ = redact_line_secrets(idx, line)
        redacted_parts.append(clean)
    return "".join(redacted_parts)

SENSITIVE_ENV_FRAGMENTS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "COOKIE",
    "AUTH",
)

DISALLOWED_ARG_CHARS = (";", "|", "&", "`", "$", ">", "<", "\x00", "\n", "\r")


def _build_sanitized_env() -> dict[str, str]:
    clean: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if any(frag in ku for frag in SENSITIVE_ENV_FRAGMENTS):
            continue
        clean[k] = v
    return clean


MIN_SAFE_GIT_VERSION = (2, 38)
_GIT_VER_RE = re.compile(r"git version\s+(\d+)\.(\d+)", re.IGNORECASE)


def _resolve_executable(cmd0: str) -> str | None:
    p = Path(cmd0)
    if p.is_absolute():
        return str(p) if p.is_file() else None
    return shutil.which(cmd0)


def _query_git_version_raw(git_exe: str, env: dict[str, str]) -> str:
    proc = subprocess.run(
        [git_exe, "--version"],
        shell=False,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5,
    )
    if proc.returncode != 0:
        raise OSError(proc.stderr.strip() or f"git --version exited with {proc.returncode}")
    return proc.stdout.strip()


def _check_git_min_version(git_exe: str, env: dict[str, str]) -> tuple[bool, str]:
    try:
        raw = _query_git_version_raw(git_exe, env)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"Failed to verify Git version (Git >= 2.38 required): {exc}"
    m = _GIT_VER_RE.search(raw)
    if not m:
        return False, f"Could not parse Git version from '{raw}' (Git >= 2.38 required)."
    ver = (int(m.group(1)), int(m.group(2)))
    if ver < MIN_SAFE_GIT_VERSION:
        return (
            False,
            f"Git >= 2.38 is required for safe.bareRepository=explicit protection (found {ver[0]}.{ver[1]}).",
        )
    return True, raw


def _inject_git_hardening_flags(argv: list[str]) -> None:
    """Inject bare-repo & fsmonitor protections into git argv and enforce --no-ext-diff on git diff (T1)."""
    # Locate git subcommand in argv[1:] (skipping any global flags) so `git diff` always gets --no-ext-diff
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok in ("-c", "-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"):
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        if tok.lower() == "diff" and "--no-ext-diff" not in argv[idx + 1 :]:
            argv.insert(idx + 1, "--no-ext-diff")
        break

    argv[1:1] = [
        "-c",
        "safe.bareRepository=explicit",
        "-c",
        "core.fsmonitor=false",
    ]


def register_safe_command_tools(
    mcp: MCPServer,
    config: AppConfig,
    guard: PathGuard,
    audit: AuditLogger,
) -> None:
    """Register Tier 3 preset-only command execution tools (opt-in)."""

    @mcp.tool(annotations=READ_ONLY_CMD_ANNOTATIONS)
    def list_safe_commands() -> str:
        """List all admin-approved command presets configured on the host machine."""
        presets = [
            {
                "preset_name": name,
                "argv_preview": preset.argv,
                "allowed_roots": preset.allowed_roots,
                "allow_rel_path_arg": preset.allow_rel_path_arg,
                "description": preset.description,
            }
            for name, preset in config.safe_commands.presets.items()
        ]
        audit.record(event_type="tool_call", action="list_safe_commands", status="ok", detail={"count": len(presets)})
        return json.dumps({"presets": presets}, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=EXEC_CMD_ANNOTATIONS)
    def run_safe_command(
        preset_name: str,
        root_id: str,
        cwd_rel_path: str = "",
        target_rel_path: str = "",
    ) -> str:
        """Execute a strictly whitelisted preset command inside an allowed root (no shell)."""
        preset = config.safe_commands.presets.get(preset_name)
        if preset is None:
            audit.record(
                event_type="security_block",
                action="run_safe_command",
                status="denied",
                target=preset_name,
                detail={"reason": "unknown_preset"},
            )
            return json.dumps(
                {
                    "error": "UNKNOWN_PRESET",
                    "message": f"Preset '{preset_name}' is not in the approved allowlist.",
                },
                ensure_ascii=False,
            )

        if root_id not in preset.allowed_roots:
            audit.record(
                event_type="security_block",
                action="run_safe_command",
                status="denied",
                target=f"{preset_name}@{root_id}",
                detail={"reason": "root_not_allowed_for_preset"},
            )
            return json.dumps(
                {
                    "error": "ROOT_NOT_ALLOWED",
                    "message": f"Preset '{preset_name}' is not permitted on root '{root_id}'.",
                },
                ensure_ascii=False,
            )

        resolved_exe = _resolve_executable(preset.argv[0])
        if not resolved_exe:
            return json.dumps(
                {
                    "error": "EXECUTABLE_NOT_FOUND",
                    "message": f"Executable '{preset.argv[0]}' for preset '{preset_name}' was not found on host.",
                },
                ensure_ascii=False,
            )

        try:
            cwd_resolved = guard.resolve(
                root_id,
                cwd_rel_path,
                require_write=False,
                must_exist=True,
                allow_dir=True,
            )
            if not cwd_resolved.abs_path.is_dir():
                raise PathGuardError(f"Working directory '{cwd_rel_path}' is not a directory.", "NOT_A_DIRECTORY")
        except PathGuardError as exc:
            audit.record(
                event_type="security_block",
                action="run_safe_command",
                status="denied",
                target=f"{preset_name}@{root_id}:{cwd_rel_path}",
                detail={"code": exc.code, "reason": exc.reason},
            )
            return json.dumps({"error": exc.code, "message": exc.reason}, ensure_ascii=False)

        sanitized_env = _build_sanitized_env()
        argv = [resolved_exe, *preset.argv[1:]]
        if Path(resolved_exe).stem.lower() == "git":
            git_ok, git_msg = _check_git_min_version(resolved_exe, sanitized_env)
            if not git_ok:
                audit.record(
                    event_type="security_block",
                    action="run_safe_command",
                    status="denied",
                    target=f"{preset_name}@{root_id}",
                    detail={"reason": "git_version_too_old", "message": git_msg},
                )
                return json.dumps({"error": "GIT_VERSION_TOO_OLD", "message": git_msg}, ensure_ascii=False)
            _inject_git_hardening_flags(argv)

        if target_rel_path.strip():
            if not preset.allow_rel_path_arg:
                return json.dumps(
                    {
                        "error": "ARG_NOT_ALLOWED",
                        "message": f"Preset '{preset_name}' does not accept target_rel_path arguments.",
                    },
                    ensure_ascii=False,
                )
            raw_arg = target_rel_path.strip()
            if raw_arg.startswith("-") or any(ch in raw_arg for ch in DISALLOWED_ARG_CHARS):
                audit.record(
                    event_type="security_block",
                    action="run_safe_command",
                    status="denied",
                    target=f"{preset_name}:{raw_arg}",
                    detail={"reason": "disallowed_arg_characters"},
                )
                return json.dumps(
                    {"error": "INVALID_ARG", "message": "target_rel_path contains disallowed flag or shell characters."},
                    ensure_ascii=False,
                )
            try:
                arg_resolved = guard.resolve(
                    root_id,
                    raw_arg,
                    require_write=False,
                    must_exist=True,
                    allow_dir=True,
                )
            except PathGuardError as exc:
                audit.record(
                    event_type="security_block",
                    action="run_safe_command",
                    status="denied",
                    target=f"{preset_name}@{root_id}:{raw_arg}",
                    detail={"code": exc.code, "reason": exc.reason},
                )
                return json.dumps({"error": exc.code, "message": exc.reason}, ensure_ascii=False)
            argv.append(str(arg_resolved.abs_path))

        timeout = config.safe_commands.timeout_seconds
        max_bytes = config.safe_commands.max_output_bytes

        try:
            proc = subprocess.run(
                argv,
                cwd=str(cwd_resolved.abs_path),
                shell=False,
                env=sanitized_env,
                capture_output=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            audit.record(
                event_type="tool_call",
                action="run_safe_command",
                status="error",
                target=f"{preset_name}@{root_id}:{cwd_resolved.rel_posix or '.'}",
                detail={"reason": "timeout", "timeout_seconds": timeout},
            )
            return json.dumps(
                {"error": "TIMEOUT", "message": f"Preset '{preset_name}' timed out after {timeout}s."},
                ensure_ascii=False,
            )
        except OSError as exc:
            audit.record(
                event_type="tool_call",
                action="run_safe_command",
                status="error",
                target=f"{preset_name}@{root_id}:{cwd_resolved.rel_posix or '.'}",
                detail={"error": str(exc)},
            )
            return json.dumps({"error": "EXEC_ERROR", "message": str(exc)}, ensure_ascii=False)

        stdout_bytes = proc.stdout[:max_bytes]
        stderr_bytes = proc.stderr[:max_bytes]
        truncated = len(proc.stdout) > max_bytes or len(proc.stderr) > max_bytes

        audit.record(
            event_type="tool_call",
            action="run_safe_command",
            status="ok" if proc.returncode == 0 else "nonzero",
            target=f"{preset_name}@{root_id}:{cwd_resolved.rel_posix or '.'}",
            detail={"exit_code": proc.returncode, "truncated": truncated},
        )
        return json.dumps(
            {
                "ok": proc.returncode == 0,
                "preset": preset_name,
                "exit_code": proc.returncode,
                "truncated": truncated,
                "stdout": _redact_multiline_text(stdout_bytes.decode("utf-8", errors="replace")),
                "stderr": _redact_multiline_text(stderr_bytes.decode("utf-8", errors="replace")),
            },
            ensure_ascii=False,
        )
