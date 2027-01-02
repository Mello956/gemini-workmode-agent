"""Configuration models, loading, password hashing (scrypt), and optional TOTP (RFC 6238)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import stat
import struct
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator, model_validator

DEFAULT_DATA_DIR = "%LOCALAPPDATA%\\gemini-workmode-remote"
DEFAULT_CONFIG_PATH = "%LOCALAPPDATA%\\gemini-workmode-remote\\config.json"

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256
DEFAULT_SCRYPT_N = 131072  # 2^17 (OWASP recommended minimum)
MIN_SCRYPT_N = 1 << 14  # 16384
MAX_SCRYPT_N = 1 << 20  # 1048576
MIN_SCRYPT_R = 1
MAX_SCRYPT_R = 32
MIN_SCRYPT_P = 1
MAX_SCRYPT_P = 16
SCRYPT_MAXMEM = 256 * 1024 * 1024  # 256 MiB hard cap (supports N=2^17, r=8)

TOTP_ENV_VAR = "REMOTE_MCP_TOTP_SECRET"
KEYRING_SERVICE_NAME = "gemini-workmode-remote-mcp"
KEYRING_TOTP_ACCOUNT_DEFAULT = "totp_secret"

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


def validate_scrypt_params(n: int, r: int, p: int) -> None:
    """Enforce explicit bounds on scrypt parameters (n, r, p, and estimated memory)."""
    if n < MIN_SCRYPT_N or n > MAX_SCRYPT_N or (n & (n - 1)) != 0:
        raise ValueError(
            f"scrypt parameter n={n} must be a power of 2 in [{MIN_SCRYPT_N}, {MAX_SCRYPT_N}]."
        )
    if r < MIN_SCRYPT_R or r > MAX_SCRYPT_R:
        raise ValueError(f"scrypt parameter r={r} must be in [{MIN_SCRYPT_R}, {MAX_SCRYPT_R}].")
    if p < MIN_SCRYPT_P or p > MAX_SCRYPT_P:
        raise ValueError(f"scrypt parameter p={p} must be in [{MIN_SCRYPT_P}, {MAX_SCRYPT_P}].")
    estimated_mem = 128 * n * r * p
    if estimated_mem > SCRYPT_MAXMEM:
        raise ValueError(
            f"scrypt estimated memory ({estimated_mem} bytes) exceeds limit ({SCRYPT_MAXMEM} bytes)."
        )


def hash_password(password: str, *, n: int = DEFAULT_SCRYPT_N, r: int = 8, p: int = 1) -> str:
    """Hash a master password with scrypt (OWASP-aligned N=2^17, bounded parameters)."""
    validate_scrypt_params(n, r, p)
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
    """Constant-time verification against a scrypt hash string (R2-H2 length & parameter bounded)."""
    if not password or len(password) > MAX_PASSWORD_LENGTH or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        validate_scrypt_params(n, r, p)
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
    trusted_proxy_mode: Literal["none", "cloudflare", "xff"] = "none"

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
    totp_secret_source: Literal["auto", "env", "keyring", "file", "config"] = "auto"
    totp_secret_keyring_account: str = KEYRING_TOTP_ACCOUNT_DEFAULT
    totp_secret_file: str = ""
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

    @field_validator("password_hash")
    @classmethod
    def _validate_password_hash(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            return ""
        parts = cleaned.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            raise ValueError("auth.password_hash must use format 'scrypt$<n>$<r>$<p>$<salt>$<hash>'.")
        try:
            n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        except ValueError as exc:
            raise ValueError("auth.password_hash scrypt parameters n, r, p must be integers.") from exc
        validate_scrypt_params(n, r, p)
        return cleaned

    @model_validator(mode="after")
    def _validate_totp(self) -> "AuthConfig":
        if self.totp_enabled and not self.totp_secret.strip():
            raise ValueError(
                "totp_secret must be available (via REMOTE_MCP_TOTP_SECRET env, system keyring, secret file, or config) when totp_enabled is true"
            )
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

        # 4. Reject users parent directories (Windows C:\Users, POSIX /home & /Users) and OS user home directory itself
        norm = os.path.normcase(str(resolved)).rstrip("\\/")
        norm_posix = norm.replace("\\", "/").lower()
        if norm == "c:\\users" or norm_posix in ("/home", "/users"):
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
    use_ego_browser: bool = False  # Opt-in only: reuses local browser session/cookies for dynamic JS rendering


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


INTERPRETER_STEMS = frozenset(
    {"python", "python3", "py", "pwsh", "powershell", "cmd", "bash", "sh", "node", "deno", "bun", "uv"}
)


class SafeCommandsConfig(BaseModel):
    timeout_seconds: int = Field(default=60, ge=5, le=300)
    max_output_bytes: int = Field(default=32768, ge=1024, le=262144)
    dangerously_allow_writable_script_exec: bool = False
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

        # 3. Block Tier 1B (writable code root + interpreter preset accepting rel_path arg) unless explicitly opted in
        if self.features.enable_tier3_safe_cmd and not self.safe_commands.dangerously_allow_writable_script_exec:
            roots_by_id = {r.id: r for r in self.roots}
            for preset_name, preset in self.safe_commands.presets.items():
                if not preset.allow_rel_path_arg:
                    continue
                exe_stem = Path(preset.argv[0]).stem.lower()
                if exe_stem not in INTERPRETER_STEMS:
                    continue
                for rid in preset.allowed_roots:
                    root_cfg = roots_by_id.get(rid)
                    if root_cfg is not None and root_cfg.mode == "rw" and root_cfg.allow_code_write:
                        raise ValueError(
                            f"Refusing unsafe Tier 1B config: preset '{preset_name}' ({preset.argv[0]}) "
                            f"accepts relative path arguments on writable code root '{rid}' "
                            "(mode='rw', allow_code_write=true). Use Tier 1A by placing scripts in a separate "
                            "read-only root (mode='ro'), or explicitly set "
                            "safe_commands.dangerously_allow_writable_script_exec=true if you accept remote RCE risk."
                        )

        return self


def _keyring_get_secret(account: str) -> str:
    try:
        import keyring

        val = keyring.get_password(KEYRING_SERVICE_NAME, account)
        return val.strip() if isinstance(val, str) else ""
    except Exception:
        return ""


def _keyring_set_secret(account: str, secret_value: str) -> None:
    import keyring

    keyring.set_password(KEYRING_SERVICE_NAME, account, secret_value)
    readback = keyring.get_password(KEYRING_SERVICE_NAME, account)
    if readback != secret_value:
        raise RuntimeError("Keyring write verification failed: stored secret could not be read back.")


def resolve_totp_secret(
    auth_data: dict[str, Any],
    *,
    config_dir: Path | None = None,
) -> tuple[str, str]:
    """Resolve TOTP secret by priority: env -> keyring -> 0600 file -> legacy plaintext config.json."""
    # 1. Environment variable (highest priority)
    env_val = os.environ.get(TOTP_ENV_VAR, "").strip()
    if env_val:
        return env_val, "env"

    # 2. System credential manager via keyring
    account = str(auth_data.get("totp_secret_keyring_account") or KEYRING_TOTP_ACCOUNT_DEFAULT).strip()
    if account:
        kr_val = _keyring_get_secret(account)
        if kr_val:
            return kr_val, "keyring"

    # 3. Standalone secret file (0600 recommended on POSIX)
    raw_file = str(auth_data.get("totp_secret_file") or "").strip()
    candidate_file: Path | None = None
    if raw_file:
        candidate_file = expand_win_path(raw_file)
    elif config_dir is not None:
        default_file = config_dir / "totp.secret"
        if default_file.is_file():
            candidate_file = default_file

    if candidate_file is not None and candidate_file.is_file():
        if os.name != "nt":
            try:
                mode = stat.S_IMODE(candidate_file.stat().st_mode)
                if mode & 0o077:
                    print(
                        f"[WARN] TOTP secret file '{candidate_file}' has overly broad permissions ({oct(mode)}); "
                        "run chmod 600.",
                        file=sys.stderr,
                    )
            except OSError:
                pass
        file_val = candidate_file.read_text(encoding="utf-8-sig").strip()
        if file_val:
            return file_val, "file"

    # 4. Legacy plaintext in config.json
    cfg_val = str(auth_data.get("totp_secret") or "").strip()
    if cfg_val:
        return cfg_val, "config"

    return "", "none"


def migrate_config_secrets(
    cfg_path: Path,
    *,
    allow_file_fallback: bool = True,
) -> dict[str, Any]:
    """Migrate plaintext auth.totp_secret out of config.json into keyring (or 0600 file fallback)."""
    resolved_cfg = expand_win_path(str(cfg_path))
    if not resolved_cfg.is_file():
        raise FileNotFoundError(f"Remote MCP config not found: {resolved_cfg}")

    data = json.loads(resolved_cfg.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError("config.json root must be a JSON object.")

    auth = data.setdefault("auth", {})
    plaintext_secret = str(auth.get("totp_secret") or "").strip()
    if not plaintext_secret:
        return {
            "ok": True,
            "migrated": False,
            "config": str(resolved_cfg),
            "message": "No plaintext auth.totp_secret found in config.json; nothing to migrate.",
        }

    account = str(auth.get("totp_secret_keyring_account") or KEYRING_TOTP_ACCOUNT_DEFAULT).strip()
    target_source = "keyring"
    secret_file_path = ""

    try:
        _keyring_set_secret(account, plaintext_secret)
    except Exception as exc:
        if not allow_file_fallback:
            raise RuntimeError(f"Keyring storage failed and file fallback is disabled: {exc}") from exc
        secret_file = resolved_cfg.parent / "totp.secret"
        secret_file.write_text(plaintext_secret + "\n", encoding="utf-8")
        if os.name != "nt":
            os.chmod(secret_file, 0o600)
        target_source = "file"
        secret_file_path = str(secret_file)

    auth.pop("totp_secret", None)
    auth["totp_secret_source"] = target_source
    if target_source == "keyring":
        auth["totp_secret_keyring_account"] = account
    else:
        auth["totp_secret_file"] = secret_file_path

    resolved_cfg.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # Verify round-trip via load_config
    reloaded = load_config(resolved_cfg)
    if reloaded.auth.totp_secret != plaintext_secret:
        raise RuntimeError("Post-migration verification failed: reloaded TOTP secret does not match.")

    return {
        "ok": True,
        "migrated": True,
        "config": str(resolved_cfg),
        "target_source": target_source,
        "keyring_service": KEYRING_SERVICE_NAME if target_source == "keyring" else "",
        "keyring_account": account if target_source == "keyring" else "",
        "secret_file": secret_file_path,
        "message": "Plaintext totp_secret migrated and scrubbed from config.json. Existing Authenticator apps continue working without re-scanning.",
    }


def load_config(path: str | Path | None = None) -> AppConfig:
    """Load and validate AppConfig from JSON file (UTF-8).

    Supports lean config.json files: if `storage` paths are omitted, defaults them
    adjacent to the loaded config.json directory so runtime files stay self-contained.
    Resolves auth.totp_secret via env -> keyring -> 0600 secret file -> legacy plaintext config.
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

        auth_raw = data.get("auth")
        if isinstance(auth_raw, dict):
            has_plaintext = bool(str(auth_raw.get("totp_secret") or "").strip())
            resolved_secret, source_used = resolve_totp_secret(auth_raw, config_dir=cfg_dir)
            if resolved_secret:
                auth_raw["totp_secret"] = resolved_secret
                if auth_raw.get("totp_secret_source", "auto") == "auto":
                    auth_raw["totp_secret_source"] = source_used
            if has_plaintext and source_used == "config":
                print(
                    f"[WARN] Plaintext auth.totp_secret detected in '{cfg_path}'. "
                    "Run 'remote-mcp migrate-secrets' (or 'remote-mcp --migrate-secrets') to move it into the system credential manager.",
                    file=sys.stderr,
                )
    return AppConfig.model_validate(data)
