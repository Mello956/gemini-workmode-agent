"""Configuration models, loading, password hashing (scrypt), and optional TOTP (RFC 6238)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import tempfile
import time
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator, model_validator

DEFAULT_DATA_DIR = "%LOCALAPPDATA%\\gemini-workmode-remote"
DEFAULT_CONFIG_PATH = "%LOCALAPPDATA%\\gemini-workmode-remote\\config.json"

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256
DEFAULT_SCRYPT_N = 131072  # 2^17 (OWASP recommended minimum)
SCRYPT_MAXMEM = 256 * 1024 * 1024  # 256 MiB required for N=2^17, r=8

POSIX_FORBIDDEN_SUBTREES = (
    "/etc",
    "/usr",
    "/var",
    "/root",
    "/bin",
    "/sbin",
)


def expand_win_path(raw: str) -> Path:
    """Expand environment variables and ~ then resolve to an absolute Path."""
    expanded = os.path.expandvars(os.path.expanduser(raw.strip()))
    return Path(expanded).resolve()


def _is_same_or_under(candidate: Path, base: Path) -> bool:
    try:
        c = os.path.normcase(os.path.realpath(str(candidate)))
        b = os.path.normcase(os.path.realpath(str(base)))
        return os.path.commonpath([c, b]) == b
    except (OSError, ValueError):
        return False


def _paths_overlap(p1: Path, p2: Path) -> bool:
    return _is_same_or_under(p1, p2) or _is_same_or_under(p2, p1)


def _get_forbidden_system_subtrees() -> list[Path]:
    """Collect OS system directories whose entire subtrees must never be exposed as roots (R2-M4)."""
    dirs: list[Path] = []
    for env_key in ("SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "APPDATA"):
        val = os.environ.get(env_key, "").strip()
        if val:
            dirs.append(Path(val).resolve())
    for literal in ("C:\\Windows", "C:\\Program Files", "C:\\Program Files (x86)", "C:\\ProgramData"):
        dirs.append(Path(literal).resolve())
    if os.name != "nt":
        for p in POSIX_FORBIDDEN_SUBTREES:
            dirs.append(Path(p).resolve())
    return dirs


def hash_password(password: str, *, n: int = DEFAULT_SCRYPT_N, r: int = 8, p: int = 1) -> str:
    """Hash a master password with scrypt (OWASP-aligned N=2^17, zero external deps)."""
    if not password or len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Master password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Master password must not exceed {MAX_PASSWORD_LENGTH} characters.")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=SCRYPT_MAXMEM,
        dklen=32,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    dk_b64 = base64.urlsafe_b64encode(dk).decode("ascii")
    return f"scrypt${n}${r}${p}${salt_b64}${dk_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification against a scrypt hash string (R2-H2 length & memory guarded)."""
    if not password or len(password) > MAX_PASSWORD_LENGTH or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = base64.urlsafe_b64decode(parts[4].encode("ascii"))
        expected = base64.urlsafe_b64decode(parts[5].encode("ascii"))
    except Exception:
        return False
    try:
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=SCRYPT_MAXMEM,
            dklen=len(expected),
        )
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(actual, expected)


def generate_totp_secret() -> str:
    """Generate a 160-bit base32 secret compatible with Authenticator apps."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _totp_at(secret_b32: str, counter: int, digits: int = 6) -> str:
    normalized = secret_b32.strip().replace(" ", "").upper()
    pad_len = (-len(normalized)) % 8
    key = base64.b32decode(normalized + ("=" * pad_len), casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def verify_totp_step(
    secret_b32: str,
    code: str,
    *,
    period: int = 30,
    window: int = 1,
    now: float | None = None,
) -> int | None:
    """Verify a 6-digit RFC 6238 TOTP code and return the matched time step (for replay protection)."""
    cleaned = code.strip().replace(" ", "")
    if not secret_b32 or len(cleaned) != 6 or not cleaned.isdigit():
        return None
    ts = int(time.time() if now is None else now)
    step = ts // period
    for delta in range(-window, window + 1):
        candidate_step = step + delta
        try:
            candidate = _totp_at(secret_b32, candidate_step)
        except Exception:
            return None
        if hmac.compare_digest(candidate, cleaned):
            return candidate_step
    return None


def verify_totp(secret_b32: str, code: str, *, period: int = 30, window: int = 1, now: float | None = None) -> bool:
    """Verify a 6-digit RFC 6238 TOTP code with +/- window step tolerance."""
    return verify_totp_step(secret_b32, code, period=period, window=window, now=now) is not None


class ServerConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = Field(default=8787, ge=1, le=65535)
    public_base_url: str = "http://127.0.0.1:8787"
    mcp_path: str = "/mcp"
    allowed_hosts: list[str] = Field(default_factory=lambda: ["127.0.0.1", "localhost"])

    @field_validator("public_base_url")
    @classmethod
    def _validate_public_base_url(cls, v: str) -> str:
        cleaned = v.strip().rstrip("/")
        parsed = urlparse(cleaned)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("public_base_url must be a valid http(s) URL")
        if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("public_base_url must use https for non-loopback hosts")
        if parsed.query or parsed.fragment:
            raise ValueError("public_base_url must not contain query or fragment")
        return cleaned

    @field_validator("mcp_path")
    @classmethod
    def _validate_mcp_path(cls, v: str) -> str:
        p = v.strip()
        if not p.startswith("/"):
            p = "/" + p
        return p.rstrip("/") or "/mcp"

    @property
    def resource_server_url(self) -> str:
        return f"{self.public_base_url}{self.mcp_path}"


class StorageConfig(BaseModel):
    data_dir: str = DEFAULT_DATA_DIR
    audit_log_path: str = f"{DEFAULT_DATA_DIR}\\audit.jsonl"
    auth_db_path: str = f"{DEFAULT_DATA_DIR}\\oauth.db"

    def resolved_data_dir(self) -> Path:
        return expand_win_path(self.data_dir)

    def resolved_audit_log_path(self) -> Path:
        return expand_win_path(self.audit_log_path)

    def resolved_auth_db_path(self) -> Path:
        return expand_win_path(self.auth_db_path)


class StaticClientConfig(BaseModel):
    client_id: str
    client_secret: str | None = None
    client_name: str = "Static OAuth Client"
    redirect_uris: list[str] = Field(default_factory=list)
    scopes: list[str] = Field(default_factory=lambda: ["mcp:tools"])


class AuthConfig(BaseModel):
    password_hash: str = ""
    totp_enabled: bool = False
    totp_secret: str = ""
    access_token_ttl_seconds: int = Field(default=3600, ge=60, le=86400)
    refresh_token_ttl_seconds: int = Field(default=2592000, ge=3600, le=31536000)
    auth_code_ttl_seconds: int = Field(default=300, ge=30, le=900)
    max_login_failures: int = Field(default=5, ge=1, le=20)
    lockout_seconds: int = Field(default=900, ge=30, le=86400)
    allow_dynamic_registration: bool = True
    max_registered_clients: int = Field(default=20, ge=1, le=200)
    dcr_unused_client_ttl_seconds: int = Field(default=1800, ge=60, le=86400)
    dcr_rate_limit_per_hour: int = Field(default=15, ge=1, le=200)
    max_pending_auth: int = Field(default=100, ge=5, le=1000)
    allowed_redirect_uri_prefixes: list[str] = Field(
        default_factory=lambda: [
            "https://oauth-redirect.googleusercontent.com/r/",
            "https://vertexaisearch.cloud.google.com/oauth-redirect",
        ]
    )
    static_clients: list[StaticClientConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_totp(self) -> "AuthConfig":
        if self.totp_enabled and not self.totp_secret.strip():
            raise ValueError("totp_secret must be set when totp_enabled is true")
        return self


class RootConfig(BaseModel):
    id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    path: str
    mode: Literal["ro", "rw"] = "ro"
    allow_code_write: bool = False
    description: str = ""

    @field_validator("path")
    @classmethod
    def _validate_safe_root(cls, v: str) -> str:
        resolved = expand_win_path(v)
        # 1. Reject filesystem/drive roots (e.g. C:\, D:\, /)
        if resolved == resolved.parent:
            raise ValueError(f"Refusing to expose drive/filesystem root as workspace: '{resolved}'")

        # 2. Reject protected system directories AND all their subdirectories (R2-M4)
        for sys_dir in _get_forbidden_system_subtrees():
            if _is_same_or_under(resolved, sys_dir):
                raise ValueError(f"Refusing to expose protected system directory or subdirectory: '{resolved}'")

        # 3. Reject LOCALAPPDATA and its non-Temp subdirectories (preserves %TEMP% for tests)
        local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
        if local_appdata:
            la_path = Path(local_appdata).resolve()
            temp_path = Path(tempfile.gettempdir()).resolve()
            if _is_same_or_under(resolved, la_path):
                is_strict_temp_child = _is_same_or_under(resolved, temp_path) and (
                    os.path.normcase(str(resolved)) != os.path.normcase(str(temp_path))
                )
                if not is_strict_temp_child:
                    raise ValueError(f"Refusing to expose LOCALAPPDATA directory: '{resolved}'")

        # 4. Reject C:\Users root and OS user home directory itself
        norm = os.path.normcase(str(resolved)).rstrip("\\/")
        if norm == "c:\\users":
            raise ValueError(f"Refusing to expose users parent directory: '{resolved}'")
        try:
            home_norm = os.path.normcase(str(Path.home().resolve())).rstrip("\\/")
            if norm == home_norm:
                raise ValueError(
                    f"Refusing to expose user home directory directly ('{resolved}'). Use a dedicated subfolder."
                )
        except RuntimeError:
            pass

        return v

    def resolved_path(self) -> Path:
        return expand_win_path(self.path)


class SecurityConfig(BaseModel):
    max_read_bytes: int = Field(default=65536, ge=1024, le=1048576)
    max_search_results: int = Field(default=100, ge=1, le=500)
    max_write_bytes: int = Field(default=1048576, ge=1024, le=10485760)
    max_backups_per_root: int = Field(default=50, ge=5, le=1000)
    write_rate_limit_per_minute: int = Field(default=60, ge=1, le=600)
    extra_denied_globs: list[str] = Field(default_factory=list)
    extra_denied_dir_names: list[str] = Field(default_factory=list)
    extra_allowed_write_exts: list[str] = Field(default_factory=list)
    secret_scan_allowlist: list[str] = Field(default_factory=list)


class FeatureFlags(BaseModel):
    enable_tier1_read: bool = True
    enable_tier2_write: bool = True
    enable_tier2_doc: bool = True
    enable_tier2_browser: bool = False
    enable_tier3_safe_cmd: bool = False


class DocToolsConfig(BaseModel):
    default_output_root: str = "workspace"
    default_output_rel_dir: str = "workspace\\outbox"
    timeout_seconds: int = Field(default=60, ge=5, le=300)


class BrowserToolsConfig(BaseModel):
    workspace_root_id: str = "workspace"
    tmp_rel_dir: str = "workspace\\tmp-browser"
    timeout_seconds: int = Field(default=45, ge=5, le=180)
    max_text_chars: int = Field(default=30000, ge=1000, le=200000)
    max_url_length: int = Field(default=1024, ge=64, le=4096)
    allowed_domains: list[str] = Field(default_factory=list)


class CommandPreset(BaseModel):
    argv: list[str] = Field(min_length=1)
    allowed_roots: list[str] = Field(default_factory=list)
    allow_rel_path_arg: bool = False
    description: str = ""

    @field_validator("argv")
    @classmethod
    def _validate_argv(cls, v: list[str]) -> list[str]:
        bad_tokens = (";", "|", "&&", "||", "`", "$(", ">", "<")
        for token in v:
            if not token or "\x00" in token:
                raise ValueError("Preset argv entries must be non-empty strings without null bytes")
            for bad in bad_tokens:
                if bad in token:
                    raise ValueError(f"Preset argv token contains disallowed shell metacharacter '{bad}'")
        return v


def _default_safe_presets() -> dict[str, "CommandPreset"]:
    return {
        "git_status": CommandPreset(
            argv=["git", "status", "--short", "--branch"],
            allowed_roots=["workspace"],
            allow_rel_path_arg=False,
            description="Show concise git status (read-only)",
        ),
        "git_diff_stat": CommandPreset(
            argv=["git", "diff", "--no-ext-diff", "--stat"],
            allowed_roots=["workspace"],
            allow_rel_path_arg=False,
            description="Show git diff summary (read-only)",
        ),
    }


class SafeCommandsConfig(BaseModel):
    timeout_seconds: int = Field(default=60, ge=5, le=300)
    max_output_bytes: int = Field(default=32768, ge=1024, le=262144)
    presets: dict[str, CommandPreset] = Field(default_factory=_default_safe_presets)


class AppConfig(BaseModel):
    server: ServerConfig = Field(default_factory=ServerConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    roots: list[RootConfig] = Field(default_factory=list)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    features: FeatureFlags = Field(default_factory=FeatureFlags)
    doc_tools: DocToolsConfig = Field(default_factory=DocToolsConfig)
    browser_tools: BrowserToolsConfig = Field(default_factory=BrowserToolsConfig)
    safe_commands: SafeCommandsConfig = Field(default_factory=SafeCommandsConfig)

    @model_validator(mode="after")
    def _validate_cross_field_rules(self) -> "AppConfig":
        # 1. Unique root IDs + no overlap with private storage data_dir (R2-M4)
        seen: set[str] = set()
        data_dir = self.storage.resolved_data_dir()
        for r in self.roots:
            if r.id in seen:
                raise ValueError(f"Duplicate root id in config: {r.id}")
            seen.add(r.id)
            root_path = r.resolved_path()
            if _paths_overlap(root_path, data_dir):
                raise ValueError(
                    f"Root '{r.id}' ({root_path}) must not overlap private storage data_dir ({data_dir})."
                )

        # 2. Browser tool requires explicit non-empty allowed_domains when enabled (R2-H1)
        if self.features.enable_tier2_browser:
            valid_domains = [
                d.strip().lower().lstrip(".")
                for d in self.browser_tools.allowed_domains
                if d and d.strip().lstrip(".") and "." in d.strip().lstrip(".")
            ]
            if not valid_domains:
                raise ValueError(
                    "features.enable_tier2_browser=true requires at least one valid domain in browser_tools.allowed_domains."
                )

        return self


def load_config(path: str | Path | None = None) -> AppConfig:
    """Load and validate AppConfig from JSON file (UTF-8).

    Supports lean config.json files: if `storage` paths are omitted, defaults them
    adjacent to the loaded config.json directory so runtime files stay self-contained.
    """
    raw_path = path or os.environ.get("REMOTE_MCP_CONFIG") or DEFAULT_CONFIG_PATH
    cfg_path = expand_win_path(str(raw_path))
    if not cfg_path.is_file():
        raise FileNotFoundError(f"Remote MCP config not found: {cfg_path}")
    data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
    if isinstance(data, dict):
        cfg_dir = cfg_path.parent
        storage_raw = data.get("storage")
        if storage_raw is None:
            data["storage"] = {
                "data_dir": str(cfg_dir),
                "audit_log_path": str(cfg_dir / "audit.jsonl"),
                "auth_db_path": str(cfg_dir / "oauth.db"),
            }
        elif isinstance(storage_raw, dict):
            base_dir = expand_win_path(str(storage_raw.get("data_dir") or cfg_dir))
            storage_raw.setdefault("data_dir", str(base_dir))
            storage_raw.setdefault("audit_log_path", str(base_dir / "audit.jsonl"))
            storage_raw.setdefault("auth_db_path", str(base_dir / "oauth.db"))
    return AppConfig.model_validate(data)
