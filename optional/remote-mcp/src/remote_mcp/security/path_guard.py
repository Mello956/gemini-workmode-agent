"""Hard filesystem boundary enforcement: PathGuard.

Enforces:
- Whitelisted root directories with per-root read-only ('ro') or read-write ('rw') modes
  and per-root `allow_code_write` policy (R2-H4).
- Lexical & realpath containment checks (blocks '..' traversal, symlinks, Windows junctions).
- Rejection of UNC paths, drive prefixes, NTFS Alternate Data Streams (':'), null bytes,
  and Windows reserved device names (CON, NUL, PRN, AUX, COM1..9, LPT1..9).
- Smart secret denylist (R2-M1): exact secret patterns blocked everywhere; broad keywords
  (*secret*, *credential*, *password*, *passwd*, *token*) allow regular source-code files
  (e.g. tokenizer.py, reset_password.tsx, csrf_token.go) while blocking config/data/plaintext files.
- Global write protection on trusted manuals, IDE/agent dirs, nested .git, zero-click NTLM /
  shell-trigger files (*.scf, *.library-ms, *.url, desktop.ini, *.inf, etc.), and Python
  auto-exec hooks (sitecustomize.py, usercustomize.py, *.pth, conftest.py) (R2-H4 & R2-L1).
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any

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

# Always denied for BOTH read and write regardless of file extension
ALWAYS_DENIED_FILE_GLOBS = (
    ".env",
    ".env.*",
    "*.env",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.kdbx",
    "*.gpg",
    "*.ovpn",
    "*.rdp",
    "*.sqlite",
    "*.sqlite3",
    "*.db",
    "*.tfvars",
    "terraform.tfstate",
    "terraform.tfstate.*",
    "service-account*.json",
    "kubeconfig",
    "kubeconfig.*",
    "web.config",
    ".htpasswd",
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

# Broad secret keywords (R2-M1): blocked on config/data/plaintext/extensionless files,
# but NOT on ordinary programming language source files (e.g. tokenizer.py, reset_password.tsx).
BROAD_SECRET_GLOBS = (
    "*secret*",
    "*credential*",
    "*password*",
    "*passwd*",
    "*token*",
)

SOURCE_CODE_EXTENSIONS = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".mts",
        ".cts",
        ".jsx",
        ".tsx",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".kts",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cc",
        ".cs",
        ".vue",
        ".svelte",
        ".rb",
        ".php",
        ".swift",
        ".scala",
        ".lua",
        ".css",
        ".scss",
        ".less",
    }
)

# Denied for BOTH read and write at any depth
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

# Subpaths under any nested directory that are denied for BOTH read and write
NESTED_DENIED_DIR_SUBPATHS: dict[str, frozenset[str]] = {
    ".git": frozenset({"config", "credentials", "hooks"}),
    ".docker": frozenset({"config.json"}),
}

# Protected from remote WRITE/OVERWRITE at any depth regardless of allow_code_write (R2-H4 & R2-L1)
GLOBAL_WRITE_PROTECTED_DIR_NAMES = frozenset(
    {
        ".backups",
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        ".vscode",
        ".agents",
        ".claude",
        ".cursor",
        ".github",
        ".idea",
        ".windsurf",
        ".cline",
        ".roo",
        ".continue",
        "skills",
    }
)

GLOBAL_WRITE_PROTECTED_FILE_GLOBS = (
    "gemini.md",
    "agents.md",
    "claude.md",
    "launch_prompt.txt",
    "conftest.py",
    "sitecustomize.py",
    "usercustomize.py",
    ".gitmodules",
    ".gitattributes",
    ".pre-commit-config.yaml",
    "desktop.ini",
    "clean-tmp.ps1",
    "*.ps1",
    "*.psm1",
    "*.psd1",
    "*.bat",
    "*.cmd",
    "*.vbs",
    "*.vbe",
    "*.wsf",
    "*.wsh",
    "*.lnk",
    "*.reg",
    "*.hta",
    "*.msi",
    "*.exe",
    "*.dll",
    "*.scr",
    "*.com",
    "*.pif",
    "*.scf",
    "*.library-ms",
    "*.searchconnector-ms",
    "*.url",
    "*.website",
    "*.inf",
    "*.cpl",
    "*.msc",
    "*.chm",
    "*.jar",
    "*.pth",
    "*.pyw",
    "*.pyc",
    "*.pyd",
    "*.docm",
    "*.xlsm",
    "*.pptm",
    ".bashrc",
    ".gitconfig",
)

# Highest-priority engineering metadata/config files blocked on allow_code_write=False roots
# even if their extension is in the write whitelist or extra_allowed_write_exts.
NON_CODE_WRITE_DENIED_FILE_GLOBS = (
    "package.json",
    "tsconfig.json",
    "pyproject.toml",
    "requirements*.txt",
    "uv.lock",
    "makefile",
    "dockerfile",
    ".envrc",
    "config.json",
    "mcp.json",
    ".bashrc",
    ".gitconfig",
)

# Default explicit write extension whitelist when root.allow_code_write == False.
# Excludes macro-enabled Office (*.docm/*.xlsm/*.pptm), *.svg, *.html, scripts, and code files.
DEFAULT_ALLOWED_WRITE_EXTENSIONS = frozenset(
    {
        # Plain text / structured data
        ".md",
        ".txt",
        ".rst",
        ".csv",
        ".tsv",
        ".log",
        # Macro-free Office & PDF documents
        ".docx",
        ".xlsx",
        ".pptx",
        ".pdf",
        # Static images & Mermaid diagram source
        ".png",
        ".jpg",
        ".jpeg",
        ".webp",
        ".mmd",
    }
)


def is_link_or_junction(path: Path) -> bool:
    """Return True if path is a symlink or a Windows NTFS junction/reparse point."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is not None:
        try:
            if isjunction(str(path)):
                return True
        except OSError:
            return True
    return False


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

        self._always_denied_globs = tuple(
            g.lower() for g in (*ALWAYS_DENIED_FILE_GLOBS, *security.extra_denied_globs)
        )
        self._denied_dirs = frozenset(
            {
                *DEFAULT_DENIED_DIR_NAMES,
                *(d.lower().strip() for d in security.extra_denied_dir_names if d.strip()),
            }
        )
        extra_exts: set[str] = set()
        for raw_ext in security.extra_allowed_write_exts:
            cleaned_ext = raw_ext.strip().lower()
            if not cleaned_ext:
                continue
            if not cleaned_ext.startswith("."):
                cleaned_ext = "." + cleaned_ext
            extra_exts.add(cleaned_ext)
        self._allowed_write_exts = frozenset({*DEFAULT_ALLOWED_WRITE_EXTENSIONS, *extra_exts})

    @property
    def root_ids(self) -> list[str]:
        return list(self._roots.keys())

    def list_roots(self) -> list[dict[str, Any]]:
        return [
            {
                "id": cfg.id,
                "mode": cfg.mode,
                "allow_code_write": cfg.allow_code_write,
                "description": cfg.description,
                "exists": abs_root.exists(),
            }
            for cfg, abs_root in self._roots.values()
        ]

    def get_root(self, root_id: str) -> tuple[RootConfig, Path]:
        if root_id not in self._roots:
            raise PathGuardError(
                f"Unknown root_id '{root_id}'. Allowed roots: {', '.join(self._roots.keys())}",
                "UNKNOWN_ROOT",
            )
        return self._roots[root_id]

    def _sanitize_rel_parts(self, rel_path: str) -> list[str]:
        if "\x00" in rel_path:
            raise PathGuardError("Null byte is not permitted in path.", "INVALID_PATH")

        if rel_path in ("", ".", "./", ".\\"):
            return []

        raw = rel_path.strip()
        if raw in ("", ".", "./", ".\\"):
            return []

        if rel_path.endswith((" ", ".")):
            raise PathGuardError(
                f"Trailing dots or spaces in path '{rel_path}' are forbidden.",
                "INVALID_PATH",
            )

        if raw.startswith(("/", "\\")):
            raise PathGuardError(
                "Absolute or UNC paths are forbidden; provide a relative path within root_id.",
                "ABSOLUTE_PATH",
            )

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
                raise PathGuardError(
                    "Colon / NTFS Alternate Data Streams are forbidden in path segments.",
                    "ADS_FORBIDDEN",
                )
            clean_seg = seg.rstrip(" .")
            if not clean_seg:
                raise PathGuardError(f"Invalid path segment '{seg}'.", "INVALID_PATH")
            if seg != clean_seg:
                raise PathGuardError(
                    f"Trailing dots or spaces in path segment '{seg}' are forbidden.",
                    "INVALID_PATH",
                )
            base_name = clean_seg.split(".", 1)[0].strip().lower()
            if base_name in WINDOWS_RESERVED_NAMES:
                raise PathGuardError(f"Windows reserved device name '{seg}' is forbidden.", "RESERVED_NAME")
            parts.append(seg)
        return parts

    def is_rel_denied(
        self,
        rel_parts: list[str],
        *,
        for_write: bool = False,
        allow_code_write: bool = False,
        is_dir: bool = False,
    ) -> str | None:
        """Return denial reason string if rel_parts hits a sensitive or write-protected rule."""
        if not rel_parts:
            return None

        lowered = [p.rstrip(" .").lower() for p in rel_parts]

        # 1. Nested sensitive directory subpaths (e.g. any/path/.git/config, .git/hooks/*, .docker/config.json)
        for idx, seg in enumerate(lowered):
            blocked_children = NESTED_DENIED_DIR_SUBPATHS.get(seg)
            if blocked_children and idx + 1 < len(lowered):
                next_seg = lowered[idx + 1]
                if next_seg in blocked_children:
                    return f"Access to protected path '{seg}/{next_seg}' is forbidden."

        # 2. Protected directories (denied for read and write)
        for seg in lowered:
            if seg in self._denied_dirs:
                return f"Access to protected directory '{seg}' is forbidden."

        # 3. Exact sensitive file/pattern globs (denied for read and write everywhere)
        for seg in lowered:
            for pattern in self._always_denied_globs:
                if fnmatch.fnmatch(seg, pattern):
                    return f"Access to sensitive file/pattern '{seg}' (matched '{pattern}') is forbidden."

        # 4. Broad secret keywords (R2-M1): allow ordinary source-code leaf filenames and package directories
        #    (e.g. pkg/token/, src/password/) while still blocking individual config/data files inside them.
        leaf = lowered[-1]
        if not is_dir:
            leaf_ext = Path(leaf).suffix.lower()
            for idx, seg in enumerate(lowered):
                is_leaf = idx == len(lowered) - 1
                if is_leaf and leaf_ext in SOURCE_CODE_EXTENSIONS:
                    continue
                for pattern in BROAD_SECRET_GLOBS:
                    if fnmatch.fnmatch(seg, pattern):
                        if (not is_leaf) and leaf_ext in SOURCE_CODE_EXTENSIONS:
                            continue
                        return f"Access to sensitive file/pattern '{seg}' (matched '{pattern}') is forbidden."

        # 5. Write-only protections (R2-H4 & R2-L1)
        if for_write:
            for seg in lowered:
                if seg in GLOBAL_WRITE_PROTECTED_DIR_NAMES:
                    return f"Remote modification under protected directory '{seg}/' is forbidden."
            for pattern in GLOBAL_WRITE_PROTECTED_FILE_GLOBS:
                if fnmatch.fnmatch(leaf, pattern):
                    return (
                        f"Remote modification of protected manual/auto-exec file '{leaf}' "
                        f"(matched '{pattern}') is forbidden."
                    )
            if not allow_code_write and not is_dir:
                for pattern in NON_CODE_WRITE_DENIED_FILE_GLOBS:
                    if fnmatch.fnmatch(leaf, pattern):
                        return (
                            f"Remote writing of protected project/config file '{leaf}' is disabled on this root "
                            "(set allow_code_write=true on dedicated code roots to enable)."
                        )
                leaf_ext = Path(leaf).suffix.lower()
                if not leaf_ext or leaf_ext not in self._allowed_write_exts:
                    return (
                        f"Remote writing of '{leaf}' (extension '{leaf_ext or '<none>'}') is not in the allowed "
                        "non-code write whitelist (set allow_code_write=true on dedicated code roots or add to "
                        "security.extra_allowed_write_exts)."
                    )

        return None

    def is_abs_contained(self, real_root: Path, candidate: Path) -> bool:
        """Fast helper for directory walkers to verify candidate resolves strictly inside real_root."""
        if is_link_or_junction(candidate):
            return False
        try:
            root_str = os.path.realpath(str(real_root))
            cand_str = os.path.realpath(str(candidate))
            common = os.path.commonpath([root_str, cand_str])
            return os.path.normcase(common) == os.path.normcase(root_str)
        except (OSError, ValueError):
            return False

    def _assert_contained(self, real_root: Path, candidate: Path) -> Path:
        """Verify candidate and every existing ancestor stay strictly inside real_root."""
        root_str = os.path.realpath(str(real_root))
        probe = candidate
        while True:
            if probe.exists() or is_link_or_junction(probe):
                real_probe = os.path.realpath(str(probe))
                try:
                    common = os.path.commonpath([root_str, real_probe])
                except ValueError as exc:
                    raise PathGuardError("Path escapes allowed root across drive boundaries.", "SYMLINK_ESCAPE") from exc
                if os.path.normcase(common) != os.path.normcase(root_str):
                    raise PathGuardError("Path escapes allowed root directory (symlink/junction blocked).", "SYMLINK_ESCAPE")
                if os.path.normcase(real_probe) == os.path.normcase(root_str):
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
        candidate = real_root.joinpath(*parts) if parts else real_root
        resolved_abs = self._assert_contained(real_root, candidate)
        target_is_dir = allow_dir and resolved_abs.exists() and resolved_abs.is_dir()

        deny_reason = self.is_rel_denied(
            parts,
            for_write=require_write,
            allow_code_write=root_cfg.allow_code_write,
            is_dir=target_is_dir,
        )
        if deny_reason:
            code = (
                "WRITE_PROTECTED"
                if (require_write and self.is_rel_denied(parts, for_write=False, is_dir=target_is_dir) is None)
                else "SENSITIVE_PATH"
            )
            raise PathGuardError(deny_reason, code)

        rel_after = os.path.relpath(str(resolved_abs), str(real_root))
        if rel_after not in (".", ""):
            after_parts = [p for p in rel_after.replace("\\", "/").split("/") if p and p != "."]
            if ".." in after_parts:
                raise PathGuardError("Resolved path escapes allowed root.", "PATH_ESCAPE")
            deny_after = self.is_rel_denied(
                after_parts,
                for_write=require_write,
                allow_code_write=root_cfg.allow_code_write,
                is_dir=target_is_dir,
            )
            if deny_after:
                code = (
                    "WRITE_PROTECTED"
                    if (require_write and self.is_rel_denied(after_parts, for_write=False, is_dir=target_is_dir) is None)
                    else "SENSITIVE_PATH"
                )
                raise PathGuardError(deny_after, code)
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
