"""Hard filesystem boundary enforcement: PathGuard.

Enforces:
- Whitelisted root directories with per-root read-only ('ro') or read-write ('rw') modes
- Lexical & realpath containment checks (blocks '..' traversal, symlinks, Windows junctions)
- Rejection of UNC paths, drive prefixes, NTFS Alternate Data Streams (':'), null bytes,
  and Windows reserved device names (CON, NUL, PRN, AUX, COM1..9, LPT1..9)
- Unbypassable denylist for secrets (.env*, *.pem, *.key, *secret*, *credential*, .git/config,
  SSH keys, browser profiles, etc.) and write protection on .backups/
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

from remote_mcp.config import RootConfig, SecurityConfig

WINDOWS_RESERVED_NAMES = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)

DEFAULT_DENIED_FILE_GLOBS = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.kdbx",
    "*secret*",
    "*credential*",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "id_dsa",
    "id_dsa.*",
    "id_ecdsa",
    "id_ecdsa.*",
    "known_hosts",
    "authorized_keys",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "_netrc",
    ".git-credentials",
    "cookies.sqlite",
    "login data",
    "local state",
)

DEFAULT_DENIED_DIR_NAMES = frozenset(
    {
        ".ssh",
        ".gemini",
        ".aws",
        ".gnupg",
        ".kube",
        "user data",
        "appdata",
    }
)

DEFAULT_DENIED_REL_PATHS = frozenset(
    {
        ".git/config",
        ".git/credentials",
    }
)


class PathGuardError(PermissionError):
    """Raised whenever a requested path violates the filesystem sandbox."""

    def __init__(self, reason: str, code: str = "ACCESS_DENIED") -> None:
        super().__init__(reason)
        self.reason = reason
        self.code = code


@dataclass(frozen=True)
class ResolvedPath:
    root: RootConfig
    root_abs: Path
    rel_posix: str
    abs_path: Path


class PathGuard:
    """Validates and resolves all remote filesystem access against hard boundaries."""

    def __init__(self, roots: list[RootConfig], security: SecurityConfig) -> None:
        self._roots: dict[str, tuple[RootConfig, Path]] = {}
        for r in roots:
            real_root = Path(os.path.realpath(str(r.resolved_path())))
            self._roots[r.id] = (r, real_root)

        self._denied_globs = tuple(
            g.lower() for g in (*DEFAULT_DENIED_FILE_GLOBS, *security.extra_denied_globs)
        )
        self._denied_dirs = frozenset(
            {
                *DEFAULT_DENIED_DIR_NAMES,
                *(d.lower().strip() for d in security.extra_denied_dir_names if d.strip()),
            }
        )

    @property
    def root_ids(self) -> list[str]:
        return list(self._roots.keys())

    def list_roots(self) -> list[dict[str, str]]:
        return [
            {
                "id": cfg.id,
                "mode": cfg.mode,
                "description": cfg.description,
                "exists": "true" if abs_root.exists() else "false",
            }
            for cfg, abs_root in self._roots.values()
        ]

    def get_root(self, root_id: str) -> tuple[RootConfig, Path]:
        if root_id not in self._roots:
            raise PathGuardError(f"Unknown root_id '{root_id}'. Allowed roots: {', '.join(self._roots.keys())}", "UNKNOWN_ROOT")
        return self._roots[root_id]

    def _sanitize_rel_parts(self, rel_path: str) -> list[str]:
        if "\x00" in rel_path:
            raise PathGuardError("Null byte is not permitted in path.", "INVALID_PATH")

        raw = rel_path.strip()
        if raw in ("", ".", "./", ".\\"):
            return []

        if raw.startswith(("/", "\\")):
            raise PathGuardError("Absolute or UNC paths are forbidden; provide a relative path within root_id.", "ABSOLUTE_PATH")

        win_p = PureWindowsPath(raw)
        if win_p.drive or win_p.is_absolute():
            raise PathGuardError("Drive-qualified or absolute paths are forbidden.", "ABSOLUTE_PATH")

        normalized = raw.replace("\\", "/")
        parts: list[str] = []
        for seg in normalized.split("/"):
            if seg in ("", "."):
                continue
            if seg == "..":
                raise PathGuardError("Path traversal ('..') is strictly forbidden.", "PATH_TRAVERSAL")
            if ":" in seg:
                raise PathGuardError("Colon / NTFS Alternate Data Streams are forbidden in path segments.", "ADS_FORBIDDEN")
            # Windows reserved device names (check base stem before first dot)
            base_name = seg.split(".", 1)[0].strip().lower()
            if base_name in WINDOWS_RESERVED_NAMES:
                raise PathGuardError(f"Windows reserved device name '{seg}' is forbidden.", "RESERVED_NAME")
            parts.append(seg)
        return parts

    def is_rel_denied(self, rel_parts: list[str], *, for_write: bool = False) -> str | None:
        """Return denial reason string if rel_parts hits a sensitive file/dir rule, else None."""
        if not rel_parts:
            return None

        lowered = [p.lower() for p in rel_parts]
        rel_joined = "/".join(lowered)

        # Protect .backups from any remote mutation (and prevent reading internal backup snapshots if desired)
        if lowered[0] == ".backups" and for_write:
            return "Modifying or overwriting '.backups/' is strictly forbidden."

        if rel_joined in DEFAULT_DENIED_REL_PATHS:
            return f"Access to protected path '{rel_joined}' is forbidden."

        for seg in lowered:
            if seg in self._denied_dirs:
                return f"Access to protected directory '{seg}' is forbidden."

        # Check every component (including leaf filename) against denied secret globs
        for seg in lowered:
            for pattern in self._denied_globs:
                if fnmatch.fnmatch(seg, pattern):
                    return f"Access to sensitive file/pattern '{seg}' (matched '{pattern}') is forbidden."

        return None

    def _assert_contained(self, real_root: Path, candidate: Path) -> Path:
        """Verify candidate and any existing symlink/junction target stay strictly inside real_root."""
        root_str = os.path.realpath(str(real_root))
        # Walk up to check if candidate itself or any existing ancestor is a symlink escaping root
        probe = candidate
        while True:
            if probe.exists() or probe.is_symlink():
                real_probe = os.path.realpath(str(probe))
                try:
                    common = os.path.commonpath([root_str, real_probe])
                except ValueError as exc:
                    raise PathGuardError("Path escapes allowed root across drive boundaries.", "SYMLINK_ESCAPE") from exc
                if os.path.normcase(common) != os.path.normcase(root_str):
                    raise PathGuardError("Path escapes allowed root directory (symlink/junction blocked).", "SYMLINK_ESCAPE")
                break
            parent = probe.parent
            if parent == probe:
                break
            probe = parent

        real_candidate = os.path.realpath(str(candidate))
        try:
            common = os.path.commonpath([root_str, real_candidate])
        except ValueError as exc:
            raise PathGuardError("Resolved path escapes allowed root.", "PATH_ESCAPE") from exc
        if os.path.normcase(common) != os.path.normcase(root_str):
            raise PathGuardError("Resolved path escapes allowed root directory.", "PATH_ESCAPE")
        return Path(real_candidate)

    def resolve(
        self,
        root_id: str,
        rel_path: str = "",
        *,
        require_write: bool = False,
        must_exist: bool = False,
        allow_dir: bool = False,
    ) -> ResolvedPath:
        root_cfg, real_root = self.get_root(root_id)

        if not real_root.exists() or not real_root.is_dir():
            raise PathGuardError(f"Configured root '{root_id}' does not exist on disk.", "ROOT_MISSING")

        if require_write and root_cfg.mode != "rw":
            raise PathGuardError(f"Root '{root_id}' is mounted read-only ('ro'); write operation denied.", "READ_ONLY_ROOT")

        parts = self._sanitize_rel_parts(rel_path)

        deny_reason = self.is_rel_denied(parts, for_write=require_write)
        if deny_reason:
            raise PathGuardError(deny_reason, "SENSITIVE_PATH")

        candidate = real_root.joinpath(*parts) if parts else real_root
        resolved_abs = self._assert_contained(real_root, candidate)

        # Re-check the resolved relative path after symlink dereferencing (blocks symlink -> .env!)
        rel_after = os.path.relpath(str(resolved_abs), str(real_root))
        if rel_after not in (".", ""):
            after_parts = [p for p in rel_after.replace("\\", "/").split("/") if p and p != "."]
            if ".." in after_parts:
                raise PathGuardError("Resolved path escapes allowed root.", "PATH_ESCAPE")
            deny_after = self.is_rel_denied(after_parts, for_write=require_write)
            if deny_after:
                raise PathGuardError(deny_after, "SENSITIVE_PATH")
            rel_posix = "/".join(after_parts)
        else:
            rel_posix = ""

        if must_exist and not resolved_abs.exists():
            raise PathGuardError(f"Target path does not exist: '{rel_path or '.'}'", "NOT_FOUND")

        if resolved_abs.exists() and resolved_abs.is_dir() and not allow_dir:
            raise PathGuardError(f"Target path is a directory, not a file: '{rel_path or '.'}'", "IS_DIRECTORY")

        return ResolvedPath(
            root=root_cfg,
            root_abs=real_root,
            rel_posix=rel_posix,
            abs_path=resolved_abs,
        )
