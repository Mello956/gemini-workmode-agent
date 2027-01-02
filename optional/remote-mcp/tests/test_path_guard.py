"""Unit tests for PathGuard hard filesystem boundary enforcement (Round 1 + Round 2)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from remote_mcp.config import (
    AppConfig,
    FeatureFlags,
    RootConfig,
    SecurityConfig,
    StorageConfig,
)
from remote_mcp.security.path_guard import PathGuard, PathGuardError


def _make_guard(tmp_path: Path) -> tuple[PathGuard, Path, Path, Path]:
    ws = tmp_path / "workspace"
    code_ws = tmp_path / "code_repo"
    ro = tmp_path / "readonly_repo"
    ws.mkdir()
    code_ws.mkdir()
    ro.mkdir()
    guard = PathGuard(
        roots=[
            RootConfig(id="workspace", path=str(ws), mode="rw", allow_code_write=False, description="Default workspace"),
            RootConfig(id="code", path=str(code_ws), mode="rw", allow_code_write=True, description="Code repo"),
            RootConfig(id="repo", path=str(ro), mode="ro", description="RO repo"),
        ],
        security=SecurityConfig(),
    )
    return guard, ws, code_ws, ro


def test_valid_resolve_and_ro_enforcement(tmp_path: Path) -> None:
    guard, ws, _, ro = _make_guard(tmp_path)
    (ws / "notes.md").write_text("hello", encoding="utf-8")
    (ro / "README.md").write_text("read only", encoding="utf-8")

    r_rw = guard.resolve("workspace", "notes.md", require_write=True, must_exist=True)
    assert r_rw.rel_posix == "notes.md"
    assert r_rw.abs_path == (ws / "notes.md").resolve()

    r_ro = guard.resolve("repo", "README.md", require_write=False, must_exist=True)
    assert r_ro.rel_posix == "README.md"

    with pytest.raises(PathGuardError) as exc_info:
        guard.resolve("repo", "README.md", require_write=True)
    assert exc_info.value.code == "READ_ONLY_ROOT"


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside.txt",
        "sub/../../outside.txt",
        "/etc/passwd",
        "\\Windows\\win.ini",
        "\\\\server\\share\\file.txt",
        "C:\\Windows\\System32\\cmd.exe",
        "file.txt\x00.md",
        "note.txt:hidden_ads",
        "CON",
        "sub/NUL.txt",
        "COM1",
        "LPT9.log",
    ],
)
def test_path_traversal_and_windows_tricks_blocked(tmp_path: Path, bad_path: str) -> None:
    guard, _, _, _ = _make_guard(tmp_path)
    with pytest.raises(PathGuardError):
        guard.resolve("workspace", bad_path, require_write=False)


@pytest.mark.parametrize(
    "secret_path",
    [
        ".env",
        ".env.production",
        "prod.env",
        "nested/.env.local",
        "certs/server.pem",
        "private.key",
        "my_secret_config.json",
        "db_credentials.yaml",
        "password.txt",
        "token.json",
        "raw_secret",
        "service-account-prod.json",
        "terraform.tfstate",
        "oauth.db",
        "web.config",
        "client.ovpn",
        ".git/config",
        "proj/.git/config",
        "deep/repo/.git/hooks/pre-commit",
        "deep/repo/.git/credentials",
        "sub/.docker/config.json",
        ".ssh/id_rsa",
        "sub/id_ed25519",
        "AppData/Local/state.json",
    ],
)
def test_sensitive_files_and_nested_git_hard_blocked(tmp_path: Path, secret_path: str) -> None:
    guard, ws, _, _ = _make_guard(tmp_path)
    target = ws.joinpath(*secret_path.split("/"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("TOP_SECRET=12345", encoding="utf-8")

    with pytest.raises(PathGuardError) as exc_info:
        guard.resolve("workspace", secret_path, require_write=False, must_exist=True)
    assert exc_info.value.code == "SENSITIVE_PATH"


@pytest.mark.parametrize(
    "source_path",
    [
        "src/tokenizer.py",
        "auth/reset_password.tsx",
        "pkg/csrf_token.go",
        "lib/secret_manager.js",
        "core/credential_helper.rs",
    ],
)
def test_source_code_files_with_secret_keywords_not_false_blocked(tmp_path: Path, source_path: str) -> None:
    """R2-M1: Regular source code files must not be blocked by broad secret keywords."""
    guard, ws, _, _ = _make_guard(tmp_path)
    target = ws.joinpath(*source_path.split("/"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("// ordinary source code\n", encoding="utf-8")

    resolved = guard.resolve("workspace", source_path, require_write=False, must_exist=True)
    assert resolved.rel_posix == source_path


@pytest.mark.parametrize(
    "global_protected_write_path",
    [
        "GEMINI.md",
        "AGENTS.md",
        "CLAUDE.md",
        "LAUNCH_PROMPT.txt",
        "skills/code-dev.md",
        ".agents/skills/evil.md",
        ".claude/settings.json",
        ".cursor/rules.md",
        ".vscode/tasks.json",
        ".idea/workspace.xml",
        ".windsurf/rules.md",
        ".cline/settings.json",
        ".roo/rules.md",
        ".continue/config.json",
        ".github/workflows/ci.yml",
        "proj/.git/HEAD",
        ".gitmodules",
        ".backups/20261230-000000/file.md",
        "conftest.py",
        "sub/conftest.py",
        "sitecustomize.py",
        "usercustomize.py",
        "evil.pth",
        "evil.pyw",
        "clean-tmp.ps1",
        "workspace/outbox/run.ps1",
        "workspace/outbox/run.bat",
        "workspace/outbox/run.cmd",
        "workspace/outbox/payload.vbs",
        "workspace/outbox/share.scf",
        "workspace/outbox/share.library-ms",
        "workspace/outbox/share.searchconnector-ms",
        "workspace/outbox/link.url",
        "workspace/outbox/link.website",
        "workspace/outbox/desktop.ini",
        "workspace/outbox/setup.inf",
        "workspace/outbox/app.jar",
        "workspace/outbox/help.chm",
        ".venv/Lib/site-packages/pkg.py",
        "venv/lib/python3.12/site-packages/evil.py",
        "node_modules/pkg/index.js",
        "__pycache__/mod.cpython-312.pyc",
        ".gitattributes",
        ".pre-commit-config.yaml",
    ],
)
def test_global_write_protected_files_blocked_even_with_allow_code_write(
    tmp_path: Path, global_protected_write_path: str
) -> None:
    """R2-H4 & R2-L1: Global auto-exec, NTLM zero-click, manuals, and IDE dirs are ALWAYS write-protected."""
    guard, ws, _, _ = _make_guard(tmp_path)
    if global_protected_write_path in ("GEMINI.md", "skills/code-dev.md"):
        p = ws.joinpath(*global_protected_write_path.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("# trusted", encoding="utf-8")
        r = guard.resolve("workspace", global_protected_write_path, require_write=False, must_exist=True)
        assert r.rel_posix == global_protected_write_path

    # Blocked on default workspace (allow_code_write=False) AND on code root (allow_code_write=True)
    for rid in ("workspace", "code"):
        with pytest.raises(PathGuardError) as exc_info:
            guard.resolve(rid, global_protected_write_path, require_write=True)
        assert exc_info.value.code in ("WRITE_PROTECTED", "SENSITIVE_PATH")


@pytest.mark.parametrize(
    "code_file",
    [
        "app.py",
        "index.js",
        "main.ts",
        "deploy.sh",
        "helper.rb",
        "package.json",
        "Package.JSON",
        "Makefile",
        "MAKEFILE",
        "sub/Makefile",
        ".envrc",
        ".ENVRC",
        "pyproject.toml",
        "PyProject.TOML",
    ],
)
def test_allow_code_write_per_root_policy(tmp_path: Path, code_file: str) -> None:
    """R2-H4 & T2: Code & build/hook configs blocked on allow_code_write=False roots, allowed on allow_code_write=True."""
    guard, _, _, _ = _make_guard(tmp_path)
    with pytest.raises(PathGuardError) as exc_info:
        guard.resolve("workspace", code_file, require_write=True)
    assert exc_info.value.code == "WRITE_PROTECTED"

    allowed = guard.resolve("code", code_file, require_write=True)
    assert allowed.rel_posix == code_file


@pytest.mark.parametrize("html_secret", ["passwords.html", "oauth_tokens.htm"])
def test_sensitive_html_files_blocked_for_read_and_write(tmp_path: Path, html_secret: str) -> None:
    guard, _, code_ws, _ = _make_guard(tmp_path)
    p = code_ws / html_secret
    p.write_text("<html>secret</html>", encoding="utf-8")
    with pytest.raises(PathGuardError) as read_exc:
        guard.resolve("code", html_secret, require_write=False, must_exist=True)
    assert read_exc.value.code == "SENSITIVE_PATH"
    with pytest.raises(PathGuardError) as write_exc:
        guard.resolve("code", html_secret, require_write=True)
    assert write_exc.value.code in ("SENSITIVE_PATH", "WRITE_PROTECTED")


def test_root_config_rejects_system_subtrees_and_storage_overlap(tmp_path: Path) -> None:
    """R2-M4 & R2-H1: Block system subtrees, private storage overlap, and browser without allowed_domains."""
    with pytest.raises(ValidationError):
        RootConfig(id="bad_drive", path="C:\\", mode="ro")
    with pytest.raises(ValidationError):
        RootConfig(id="bad_win", path="C:\\Windows", mode="ro")
    with pytest.raises(ValidationError):
        RootConfig(id="bad_sys32", path="C:\\Windows\\System32", mode="ro")
    with pytest.raises(ValidationError):
        RootConfig(id="bad_home", path=str(Path.home()), mode="ro")
    appdata = os.environ.get("APPDATA")
    if appdata:
        with pytest.raises(ValidationError):
            RootConfig(id="bad_appdata", path=str(Path(appdata) / "SubDir"), mode="ro")
    local_appdata = os.environ.get("LOCALAPPDATA")
    if local_appdata:
        with pytest.raises(ValidationError):
            RootConfig(id="bad_localappdata", path=str(Path(local_appdata) / "gemini-workmode-remote"), mode="ro")

    # Root overlapping storage.data_dir rejected by AppConfig
    data_dir = tmp_path / "private_state"
    ws_inside_data = data_dir / "ws"
    ws_inside_data.mkdir(parents=True)
    with pytest.raises(ValidationError, match="overlap private storage"):
        AppConfig(
            storage=StorageConfig(
                data_dir=str(data_dir),
                audit_log_path=str(data_dir / "audit.jsonl"),
                auth_db_path=str(data_dir / "oauth.db"),
            ),
            roots=[RootConfig(id="ws", path=str(ws_inside_data), mode="rw")],
        )

    # Browser feature enabled without allowed_domains rejected (R2-H1)
    safe_ws = tmp_path / "safe_ws"
    safe_ws.mkdir()
    with pytest.raises(ValidationError, match="allowed_domains"):
        AppConfig(
            storage=StorageConfig(
                data_dir=str(data_dir),
                audit_log_path=str(data_dir / "audit.jsonl"),
                auth_db_path=str(data_dir / "oauth.db"),
            ),
            roots=[RootConfig(id="workspace", path=str(safe_ws), mode="rw")],
            features=FeatureFlags(enable_tier2_browser=True),
        )


def test_symlink_escape_and_symlink_to_env_blocked(tmp_path: Path) -> None:
    guard, ws, _, _ = _make_guard(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside data", encoding="utf-8")
    env_file = ws / ".env"
    env_file.write_text("API_KEY=secret", encoding="utf-8")

    link_out = ws / "escape_link.txt"
    link_env = ws / "harmless_alias.txt"
    try:
        os.symlink(str(outside), str(link_out))
        os.symlink(str(env_file), str(link_env))
    except OSError:
        pytest.skip("OS policy does not allow creating symlinks in this environment")

    with pytest.raises(PathGuardError) as exc1:
        guard.resolve("workspace", "escape_link.txt", must_exist=True)
    assert exc1.value.code in ("SYMLINK_ESCAPE", "PATH_ESCAPE")

    with pytest.raises(PathGuardError) as exc2:
        guard.resolve("workspace", "harmless_alias.txt", must_exist=True)
    assert exc2.value.code == "SENSITIVE_PATH"


def test_code_package_dirs_named_token_or_password_are_browsable_and_lean_config_loads(tmp_path: Path) -> None:
    """Package directories like pkg/token/ or src/password/ remain browsable while secrets inside stay blocked."""
    import json

    from remote_mcp.config import load_config

    guard, _, code, _ = _make_guard(tmp_path)
    (code / "pkg" / "token").mkdir(parents=True)
    (code / "pkg" / "token" / "jwt.go").write_text("package token\n", encoding="utf-8")
    (code / "pkg" / "token" / "token.json").write_text('{"secret":1}', encoding="utf-8")

    # Directory itself is allowed for list_files / search_text traversal
    assert guard.is_rel_denied(["pkg", "token"], for_write=False, is_dir=True) is None
    dir_res = guard.resolve("code", "pkg/token", require_write=False, must_exist=True, allow_dir=True)
    assert dir_res.rel_posix == "pkg/token"

    # Source file inside pkg/token/ is readable, config secret inside pkg/token/ is still blocked
    assert guard.resolve("code", "pkg/token/jwt.go", require_write=False, must_exist=True).rel_posix == "pkg/token/jwt.go"
    with pytest.raises(PathGuardError) as exc_info:
        guard.resolve("code", "pkg/token/token.json", require_write=False, must_exist=True)
    assert exc_info.value.code == "SENSITIVE_PATH"

    # Lean config.json (without storage/security/doc_tools/safe_commands boilerplate) loads cleanly
    cfg_dir = tmp_path / "lean_state"
    ws_dir = tmp_path / "lean_ws"
    cfg_dir.mkdir()
    ws_dir.mkdir()
    cfg_file = cfg_dir / "config.json"
    cfg_file.write_text(
        json.dumps(
            {
                "server": {"port": 18799, "public_base_url": "http://127.0.0.1:18799"},
                "auth": {"password_hash": "scrypt$131072$8$1$aaaa$bbbb"},
                "roots": [{"id": "workspace", "path": str(ws_dir), "mode": "rw"}],
            }
        ),
        encoding="utf-8",
    )
    loaded = load_config(cfg_file)
    assert loaded.storage.resolved_data_dir() == cfg_dir.resolve()
    assert loaded.storage.resolved_audit_log_path() == (cfg_dir / "audit.jsonl").resolve()
    assert "git_status" in loaded.safe_commands.presets


@pytest.mark.parametrize(
    "blocked_non_code_write",
    [
        "main.go",
        "lib.rs",
        "infra.tf",
        "build.gradle",
        "script.ps1",
        "macro.xlsm",
        "macro.docm",
        "macro.pptm",
        "Makefile",
        "Dockerfile",
        "requirements.txt",
        "requirements-dev.txt",
        "package.json",
        "tsconfig.json",
        "pyproject.toml",
        "uv.lock",
        "config.json",
        "mcp.json",
        ".bashrc",
        ".gitconfig",
        "page.html",
        "diagram.svg",
        "extensionless_file",
        "evil.py.",
        "evil.py ",
        "note.txt:ads",
        "A.PY",
    ],
)
def test_non_code_write_whitelist_rejects_unlisted_and_bypass_attempts(
    tmp_path: Path, blocked_non_code_write: str
) -> None:
    """Step 1: allow_code_write=False enforces strict write extension whitelist + hard denylist."""
    guard, _, _, _ = _make_guard(tmp_path)
    with pytest.raises(PathGuardError) as exc_info:
        guard.resolve("workspace", blocked_non_code_write, require_write=True)
    assert exc_info.value.code in ("WRITE_PROTECTED", "INVALID_PATH", "ADS_FORBIDDEN", "SENSITIVE_PATH")


@pytest.mark.parametrize(
    "allowed_non_code_write",
    [
        "notes.md",
        "report.docx",
        "sheet.xlsx",
        "slides.pptx",
        "export.csv",
        "summary.pdf",
        "chart.png",
        "flow.mmd",
        "sub/readme.txt",
    ],
)
def test_non_code_write_whitelist_allows_safe_document_formats(
    tmp_path: Path, allowed_non_code_write: str
) -> None:
    """Step 1: Whitelisted non-code document/image formats remain writable on allow_code_write=False roots."""
    guard, _, _, _ = _make_guard(tmp_path)
    resolved = guard.resolve("workspace", allowed_non_code_write, require_write=True)
    assert resolved.rel_posix == allowed_non_code_write


def test_extra_allowed_write_exts_still_blocks_hard_denied_metadata(tmp_path: Path) -> None:
    """Even when .json is added to extra_allowed_write_exts, package.json/config.json/mcp.json stay blocked."""
    ws = tmp_path / "ws"
    ws.mkdir()
    guard = PathGuard(
        roots=[RootConfig(id="workspace", path=str(ws), mode="rw", allow_code_write=False)],
        security=SecurityConfig(extra_allowed_write_exts=[".json"]),
    )
    assert guard.resolve("workspace", "data/export.json", require_write=True).rel_posix == "data/export.json"
    for protected in ("package.json", "tsconfig.json", "config.json", "mcp.json"):
        with pytest.raises(PathGuardError) as exc_info:
            guard.resolve("workspace", protected, require_write=True)
        assert exc_info.value.code == "WRITE_PROTECTED"


