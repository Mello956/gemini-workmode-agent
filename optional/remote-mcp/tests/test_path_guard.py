"""Unit tests for PathGuard hard filesystem boundary enforcement (including H2, H3, M6, M12)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from remote_mcp.config import RootConfig, SecurityConfig
from remote_mcp.security.path_guard import PathGuard, PathGuardError


def _make_guard(tmp_path: Path) -> tuple[PathGuard, Path, Path]:
    ws = tmp_path / "workspace"
    ro = tmp_path / "readonly_repo"
    ws.mkdir()
    ro.mkdir()
    guard = PathGuard(
        roots=[
            RootConfig(id="workspace", path=str(ws), mode="rw", description="RW workspace"),
            RootConfig(id="repo", path=str(ro), mode="ro", description="RO repo"),
        ],
        security=SecurityConfig(),
    )
    return guard, ws, ro


def test_valid_resolve_and_ro_enforcement(tmp_path: Path) -> None:
    guard, ws, ro = _make_guard(tmp_path)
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
    guard, _, _ = _make_guard(tmp_path)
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
    guard, ws, _ = _make_guard(tmp_path)
    target = ws.joinpath(*secret_path.split("/"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("TOP_SECRET=12345", encoding="utf-8")

    with pytest.raises(PathGuardError) as exc_info:
        guard.resolve("workspace", secret_path, require_write=False, must_exist=True)
    assert exc_info.value.code == "SENSITIVE_PATH"


@pytest.mark.parametrize(
    "protected_write_path",
    [
        "GEMINI.md",
        "AGENTS.md",
        "CLAUDE.md",
        "skills/code-dev.md",
        ".agents/skills/evil.md",
        ".claude/settings.json",
        ".cursor/rules.md",
        ".vscode/tasks.json",
        ".github/workflows/ci.yml",
        "proj/.git/HEAD",
        ".backups/20261230-000000/file.md",
        "conftest.py",
        "sub/conftest.py",
        "clean-tmp.ps1",
        "workspace/outbox/run.ps1",
        "workspace/outbox/run.bat",
        "workspace/outbox/run.cmd",
        "workspace/outbox/payload.vbs",
    ],
)
def test_trusted_manuals_and_autorun_entrypoints_write_protected(tmp_path: Path, protected_write_path: str) -> None:
    guard, ws, _ = _make_guard(tmp_path)
    # Manuals under workspace are still readable, just never remotely writable (H3)
    if protected_write_path in ("GEMINI.md", "skills/code-dev.md"):
        p = ws.joinpath(*protected_write_path.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("# trusted", encoding="utf-8")
        r = guard.resolve("workspace", protected_write_path, require_write=False, must_exist=True)
        assert r.rel_posix == protected_write_path

    with pytest.raises(PathGuardError) as exc_info:
        guard.resolve("workspace", protected_write_path, require_write=True)
    assert exc_info.value.code in ("WRITE_PROTECTED", "SENSITIVE_PATH")


def test_root_config_rejects_drive_root_system_and_home(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        RootConfig(id="bad_drive", path="C:\\", mode="ro")
    with pytest.raises(ValidationError):
        RootConfig(id="bad_win", path="C:\\Windows", mode="ro")
    with pytest.raises(ValidationError):
        RootConfig(id="bad_home", path=str(Path.home()), mode="ro")
    # Dedicated subdir under temp is valid
    ok = RootConfig(id="ok_dir", path=str(tmp_path / "safe_ws"), mode="rw")
    assert ok.id == "ok_dir"


def test_symlink_escape_and_symlink_to_env_blocked(tmp_path: Path) -> None:
    guard, ws, _ = _make_guard(tmp_path)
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
