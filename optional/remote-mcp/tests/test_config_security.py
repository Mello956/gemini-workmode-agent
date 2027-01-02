"""Unit tests for Step 2: scrypt bounds, TOTP credential priority chain, keyring migration, and CLI alias."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from pydantic import ValidationError

import remote_mcp.config as cfg_mod
from remote_mcp.cli import main as cli_main
from remote_mcp.config import (
    TOTP_ENV_VAR,
    AuthConfig,
    _totp_at,
    generate_totp_secret,
    hash_password,
    load_config,
    migrate_config_secrets,
    validate_scrypt_params,
    verify_password,
    verify_totp,
)


@pytest.mark.parametrize(
    "n,r,p",
    [
        (1 << 30, 8, 1),     # n way above MAX_SCRYPT_N (OOM risk)
        (1 << 10, 8, 1),     # n below MIN_SCRYPT_N
        (100000, 8, 1),      # n not power of two
        (1 << 17, 64, 1),    # r above MAX_SCRYPT_R
        (1 << 17, 0, 1),     # r below MIN_SCRYPT_R
        (1 << 17, 8, 32),    # p above MAX_SCRYPT_P
        (1 << 20, 8, 1),     # estimated_mem = 1 GiB > SCRYPT_MAXMEM
    ],
)
def test_scrypt_param_bounds_reject_malformed_or_oom_values(n: int, r: int, p: int) -> None:
    with pytest.raises(ValueError):
        validate_scrypt_params(n, r, p)

    bad_hash = f"scrypt${n}${r}${p}$aaaa$bbbb"
    assert verify_password("ValidPassWord#1234", bad_hash) is False

    with pytest.raises(ValidationError):
        AuthConfig(password_hash=bad_hash)


def test_scrypt_valid_hash_and_verify() -> None:
    h = hash_password("StrongMasterPass#2027", n=1 << 14, r=8, p=1)
    assert verify_password("StrongMasterPass#2027", h) is True
    assert verify_password("WrongMasterPass#2027", h) is False


def test_totp_priority_chain_and_plaintext_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    cfg_dir = tmp_path / "state"
    cfg_dir.mkdir()
    cfg_file = cfg_dir / "config.json"

    plain_secret = generate_totp_secret()
    file_secret = generate_totp_secret()
    keyring_secret = generate_totp_secret()
    env_secret = generate_totp_secret()

    cfg_file.write_text(
        json.dumps(
            {
                "server": {"port": 18801},
                "auth": {
                    "password_hash": hash_password("StrongPass#2027", n=1 << 14),
                    "totp_enabled": True,
                    "totp_secret": plain_secret,
                },
                "roots": [{"id": "workspace", "path": str(ws), "mode": "rw"}],
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.delenv(TOTP_ENV_VAR, raising=False)
    monkeypatch.setattr(cfg_mod, "_keyring_get_secret", lambda _acct: "")

    # 1. Legacy plaintext works with loud stderr warning
    loaded_plain = load_config(cfg_file)
    assert loaded_plain.auth.totp_secret == plain_secret
    assert loaded_plain.auth.totp_secret_source == "config"
    captured = capsys.readouterr()
    assert "Plaintext auth.totp_secret detected" in captured.err

    # 2. Standalone secret file takes precedence over plaintext config
    (cfg_dir / "totp.secret").write_text(file_secret + "\n", encoding="utf-8")
    loaded_file = load_config(cfg_file)
    assert loaded_file.auth.totp_secret == file_secret
    assert loaded_file.auth.totp_secret_source == "file"

    # 3. Keyring takes precedence over secret file
    monkeypatch.setattr(cfg_mod, "_keyring_get_secret", lambda _acct: keyring_secret)
    loaded_kr = load_config(cfg_file)
    assert loaded_kr.auth.totp_secret == keyring_secret
    assert loaded_kr.auth.totp_secret_source == "keyring"

    # 4. Environment variable has highest priority
    monkeypatch.setenv(TOTP_ENV_VAR, env_secret)
    loaded_env = load_config(cfg_file)
    assert loaded_env.auth.totp_secret == env_secret
    assert loaded_env.auth.totp_secret_source == "env"


def test_migrate_secrets_to_keyring_and_totp_continuity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    cfg_dir = tmp_path / "state"
    cfg_dir.mkdir()
    cfg_file = cfg_dir / "config.json"

    original_secret = generate_totp_secret()
    now_ts = int(time.time())
    expected_code = _totp_at(original_secret, now_ts // 30)

    cfg_file.write_text(
        json.dumps(
            {
                "server": {"port": 18802},
                "auth": {
                    "password_hash": hash_password("MigratePass#2027", n=1 << 14),
                    "totp_enabled": True,
                    "totp_secret": original_secret,
                },
                "roots": [{"id": "workspace", "path": str(ws), "mode": "rw"}],
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.delenv(TOTP_ENV_VAR, raising=False)
    fake_store: dict[str, str] = {}
    monkeypatch.setattr(cfg_mod, "_keyring_set_secret", lambda acct, val: fake_store.__setitem__(acct, val))
    monkeypatch.setattr(cfg_mod, "_keyring_get_secret", lambda acct: fake_store.get(acct, ""))

    rc = cli_main(["--migrate-secrets", "--config", str(cfg_file)])
    assert rc == 0

    raw_after = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert "totp_secret" not in raw_after["auth"]
    assert raw_after["auth"]["totp_secret_source"] == "keyring"

    reloaded = load_config(cfg_file)
    assert reloaded.auth.totp_secret == original_secret
    assert verify_totp(reloaded.auth.totp_secret, expected_code, now=now_ts) is True


def test_migrate_secrets_falls_back_to_secret_file_when_keyring_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    cfg_dir = tmp_path / "state"
    cfg_dir.mkdir()
    cfg_file = cfg_dir / "config.json"

    original_secret = generate_totp_secret()
    cfg_file.write_text(
        json.dumps(
            {
                "server": {"port": 18803},
                "auth": {
                    "password_hash": hash_password("FallbackPass#2027", n=1 << 14),
                    "totp_enabled": True,
                    "totp_secret": original_secret,
                },
                "roots": [{"id": "workspace", "path": str(ws), "mode": "rw"}],
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.delenv(TOTP_ENV_VAR, raising=False)

    def _boom(_acct: str, _val: str) -> None:
        raise RuntimeError("No keyring backend available")

    monkeypatch.setattr(cfg_mod, "_keyring_set_secret", _boom)
    monkeypatch.setattr(cfg_mod, "_keyring_get_secret", lambda _acct: "")

    res = migrate_config_secrets(cfg_file, allow_file_fallback=True)
    assert res["migrated"] is True
    assert res["target_source"] == "file"
    assert (cfg_dir / "totp.secret").is_file()
    raw_after = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert "totp_secret" not in raw_after["auth"]
    assert load_config(cfg_file).auth.totp_secret == original_secret


def test_tier1b_writable_code_root_with_interpreter_requires_explicit_opt_in(tmp_path: Path) -> None:
    from remote_mcp.config import (
        AppConfig,
        CommandPreset,
        FeatureFlags,
        RootConfig,
        SafeCommandsConfig,
        StorageConfig,
    )

    ws = tmp_path / "ws"
    ws.mkdir()
    scripts_ro = tmp_path / "scripts_ro"
    scripts_ro.mkdir()

    base_kwargs = dict(
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            audit_log_path=str(tmp_path / "data" / "audit.jsonl"),
            auth_db_path=str(tmp_path / "data" / "oauth.db"),
        ),
        auth=AuthConfig(password_hash=hash_password("Tier1BGuard#2027", n=1 << 14)),
        features=FeatureFlags(enable_tier3_safe_cmd=True),
    )

    # Default (dangerously_allow_writable_script_exec=False) MUST reject Tier 1B RCE combo
    with pytest.raises(ValidationError, match="Tier 1B"):
        AppConfig(
            **base_kwargs,
            roots=[RootConfig(id="workspace", path=str(ws), mode="rw", allow_code_write=True)],
            safe_commands=SafeCommandsConfig(
                presets={
                    "run_py": CommandPreset(
                        argv=["python", "-X", "utf8"],
                        allowed_roots=["workspace"],
                        allow_rel_path_arg=True,
                    )
                }
            ),
        )

    # Tier 1A (separate read-only scripts root) MUST be allowed
    cfg_1a = AppConfig(
        **base_kwargs,
        roots=[
            RootConfig(id="workspace", path=str(ws), mode="rw", allow_code_write=True),
            RootConfig(id="scripts", path=str(scripts_ro), mode="ro"),
        ],
        safe_commands=SafeCommandsConfig(
            presets={
                "run_py": CommandPreset(
                    argv=["python", "-X", "utf8"],
                    allowed_roots=["scripts"],
                    allow_rel_path_arg=True,
                )
            }
        ),
    )
    assert cfg_1a.safe_commands.dangerously_allow_writable_script_exec is False

    # Explicit opt-in MUST be allowed
    cfg_1b = AppConfig(
        **base_kwargs,
        roots=[RootConfig(id="workspace", path=str(ws), mode="rw", allow_code_write=True)],
        safe_commands=SafeCommandsConfig(
            dangerously_allow_writable_script_exec=True,
            presets={
                "run_py": CommandPreset(
                    argv=["python", "-X", "utf8"],
                    allowed_roots=["workspace"],
                    allow_rel_path_arg=True,
                )
            },
        ),
    )
    assert cfg_1b.safe_commands.dangerously_allow_writable_script_exec is True
