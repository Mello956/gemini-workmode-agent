"""Unit tests for Stage 2 onboarding helpers: quickstart, pair auto-lock, password strength, and TOTP QR."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from remote_mcp.config import hash_password, load_config
from remote_mcp.onboarding import (
    evaluate_password_strength,
    generate_strong_password,
    render_totp_qr_terminal,
    run_pair_wizard,
    run_quickstart_wizard,
    snapshot_access_token_hashes,
    update_public_base_url,
    wait_for_new_binding,
)


def _init_test_db(db_path: Path, initial_hashes: list[str]) -> None:
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS access_tokens (
            token_hash TEXT PRIMARY KEY,
            family_id TEXT NOT NULL,
            client_id TEXT NOT NULL,
            scopes_json TEXT NOT NULL,
            resource TEXT,
            subject TEXT NOT NULL,
            expires_at INTEGER
        )
        """
    )
    for h in initial_hashes:
        conn.execute(
            "INSERT INTO access_tokens VALUES (?, 'f1', 'c1', '[\"mcp:tools\"]', NULL, 'owner', 9999999999)",
            (h,),
        )
    conn.commit()
    conn.close()


def test_password_generator_and_strength_checks() -> None:
    pw = generate_strong_password(20)
    assert len(pw) == 20
    level, hint = evaluate_password_strength(pw)
    assert level == "strong"
    assert "强" in hint

    assert evaluate_password_strength("short")[0] == "weak"
    assert evaluate_password_strength("abcdefghijkl")[0] == "weak"
    assert evaluate_password_strength("Abcdefgh1234")[0] == "medium"


def test_render_totp_qr_terminal_via_segno() -> None:
    uri = "otpauth://totp/GeminiWorkModeRemoteMCP:owner?secret=JBSWY3DPEHPK3PXP&issuer=GeminiWorkModeRemoteMCP&digits=6&period=30"
    rendered = render_totp_qr_terminal(uri)
    assert len(rendered) > 50
    assert "\n" in rendered


def test_update_public_base_url_backs_up_and_updates(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    data = tmp_path / "data"
    data.mkdir()
    cfg_path = data / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "server": {"host": "127.0.0.1", "port": 18890, "public_base_url": "http://127.0.0.1:18890"},
                "auth": {"password_hash": hash_password("QuickStartPass#2027", n=1 << 14), "allow_dynamic_registration": True},
                "roots": [{"id": "workspace", "path": str(ws), "mode": "rw"}],
            }
        ),
        encoding="utf-8",
    )

    res = update_public_base_url(cfg_path, "https://demo-pc.tail9999.ts.net/")
    assert res["ok"] is True
    assert res["new_url"] == "https://demo-pc.tail9999.ts.net"
    assert Path(res["backup"]).is_file()
    assert load_config(cfg_path).server.public_base_url == "https://demo-pc.tail9999.ts.net"


def test_wait_for_new_binding_detects_new_hash_even_when_old_expires(tmp_path: Path) -> None:
    db_path = tmp_path / "oauth.db"
    _init_test_db(db_path, ["old-token-hash"])
    baseline = snapshot_access_token_hashes(db_path)
    assert baseline == {"old-token-hash"}

    def _insert_new() -> None:
        time.sleep(0.15)
        conn = sqlite3.connect(str(db_path))
        conn.execute("DELETE FROM access_tokens WHERE token_hash = 'old-token-hash'")
        conn.execute(
            "INSERT INTO access_tokens VALUES ('new-token-hash', 'f2', 'c2', '[\"mcp:tools\"]', NULL, 'owner', 9999999999)"
        )
        conn.commit()
        conn.close()

    t = threading.Thread(target=_insert_new, daemon=True)
    t.start()
    assert wait_for_new_binding(db_path, baseline, timeout_seconds=5, poll_interval=0.05) is True
    t.join(timeout=2)


def test_run_pair_wizard_auto_locks_on_new_token(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    data = tmp_path / "data"
    data.mkdir()
    cfg_path = data / "config.json"
    db_path = data / "oauth.db"
    _init_test_db(db_path, [])
    cfg_path.write_text(
        json.dumps(
            {
                "server": {"host": "127.0.0.1", "port": 18891, "public_base_url": "http://127.0.0.1:18891"},
                "auth": {"password_hash": hash_password("PairWizardPass#2027", n=1 << 14), "allow_dynamic_registration": False},
                "roots": [{"id": "workspace", "path": str(ws), "mode": "rw"}],
            }
        ),
        encoding="utf-8",
    )

    def _simulate_oauth_approval() -> None:
        time.sleep(0.15)
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "INSERT INTO access_tokens VALUES ('bound-tok-1', 'f3', 'c3', '[\"mcp:tools\"]', NULL, 'owner', 9999999999)"
        )
        conn.commit()
        conn.close()

    t = threading.Thread(target=_simulate_oauth_approval, daemon=True)
    t.start()
    res = run_pair_wizard(
        cfg_path,
        timeout_seconds=5,
        open_browser=False,
        use_clipboard=False,
        auto_lock=True,
    )
    t.join(timeout=2)
    assert res["ok"] is True
    assert res["paired"] is True
    assert res["locked"] is True
    assert load_config(cfg_path).auth.allow_dynamic_registration is False


def test_run_quickstart_wizard_noninteractive_auto_fills_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import remote_mcp.config as cfg_mod

    ws = tmp_path / "ws"
    cfg_path = tmp_path / "state" / "config.json"
    fake_store: dict[str, str] = {}
    monkeypatch.setenv("REMOTE_MCP_SETUP_PASSWORD", "QuickStartEnvPass#2027")
    monkeypatch.setattr(cfg_mod, "_keyring_set_secret", lambda acct, val: fake_store.__setitem__(acct, val))
    monkeypatch.setattr(cfg_mod, "_keyring_get_secret", lambda acct: fake_store.get(acct, ""))

    res = run_quickstart_wizard(
        cfg_path,
        purpose="script",
        network="tailscale",
        workspace=str(ws),
        public_url="https://qs-demo.tail1234.ts.net",
        port=18892,
        enable_totp=True,
        non_interactive=True,
    )
    assert res["ok"] is True
    assert res["mcp_url"] == "https://qs-demo.tail1234.ts.net/mcp"
    loaded = load_config(cfg_path)
    assert loaded.server.public_base_url == "https://qs-demo.tail1234.ts.net"
    assert loaded.features.enable_tier3_safe_cmd is True
    assert loaded.safe_commands.dangerously_allow_writable_script_exec is False
    assert any(r.id == "scripts" and r.mode == "ro" for r in loaded.roots)
    assert loaded.auth.totp_enabled is True
    raw_after = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert "totp_secret" not in raw_after["auth"]
