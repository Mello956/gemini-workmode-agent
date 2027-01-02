"""Unit tests for Stage 1 ops helpers: doctor, root add/remove, backup/restore, profiles, and tailscale parsing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from remote_mcp.config import hash_password, load_config
from remote_mcp.ops import (
    apply_profile_to_config,
    backup_config,
    format_doctor_report,
    list_config_backups,
    manage_root_add,
    manage_root_list,
    manage_root_remove,
    parse_tailscale_funnel_url,
    restore_config,
    run_doctor,
)


def _write_minimal_config(tmp_path: Path) -> tuple[Path, Path]:
    ws = tmp_path / "ws"
    ws.mkdir()
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    cfg_path = data_dir / "config.json"
    cfg = {
        "server": {
            "host": "127.0.0.1",
            "port": 18881,
            "public_base_url": "http://127.0.0.1:18881",
        },
        "auth": {
            "password_hash": hash_password("OpsUnitTestPass#2027", n=1 << 14),
            "totp_enabled": False,
            "allow_dynamic_registration": True,
        },
        "roots": [
            {
                "id": "workspace",
                "path": str(ws),
                "mode": "rw",
                "allow_code_write": False,
            }
        ],
        "features": {
            "enable_tier1_read": True,
            "enable_tier2_write": True,
            "enable_tier2_doc": True,
            "enable_tier2_browser": False,
            "enable_tier3_safe_cmd": False,
        },
    }
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return cfg_path, ws


def test_backup_and_restore_config_roundtrip(tmp_path: Path) -> None:
    cfg_path, _ = _write_minimal_config(tmp_path)
    bak1 = backup_config(cfg_path)
    bak2 = backup_config(cfg_path)
    assert bak1 != bak2
    assert len(list_config_backups(cfg_path)) == 2

    # Mutate config, then restore latest backup
    raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    raw["server"]["port"] = 19999
    cfg_path.write_text(json.dumps(raw), encoding="utf-8")

    res = restore_config(cfg_path)
    assert res["ok"] is True
    assert load_config(cfg_path).server.port == 18881
    assert Path(res["safety_backup"]).is_file()


def test_root_add_list_remove_and_guards(tmp_path: Path) -> None:
    cfg_path, _ = _write_minimal_config(tmp_path)
    proj = tmp_path / "MyApp"
    proj.mkdir()

    added = manage_root_add(cfg_path, str(proj), mode="ro")
    assert added["ok"] is True
    assert added["root"]["id"] == "myapp"
    assert added["root"]["mode"] == "ro"
    assert added["root"]["allow_code_write"] is False

    # Duplicate path must be rejected
    with pytest.raises(ValueError, match="白名单"):
        manage_root_add(cfg_path, str(proj), mode="ro")

    # Protected system dir must be rejected
    with pytest.raises(ValueError):
        manage_root_add(cfg_path, "C:\\Windows", mode="ro")

    listed = manage_root_list(cfg_path)
    assert [r["id"] for r in listed] == ["workspace", "myapp"]

    # Remove by id
    removed = manage_root_remove(cfg_path, "myapp")
    assert removed["removed"]["id"] == "myapp"
    assert removed["remaining"] == 1

    # Refusing to remove last root without force
    with pytest.raises(ValueError, match="最后一个"):
        manage_root_remove(cfg_path, "workspace")


def test_apply_profiles_file_script_and_python_advanced(tmp_path: Path) -> None:
    cfg_path, ws = _write_minimal_config(tmp_path)
    raw = json.loads(cfg_path.read_text(encoding="utf-8"))

    # Create a fake sys_status.py example
    ex_sys = tmp_path / "sys_status.py"
    ex_sys.write_text("print('status')\n", encoding="utf-8")

    # 1. script profile (1A) creates sibling read-only scripts dir and binds presets
    scripts_dir = tmp_path / "_AI-Scripts"
    updated_1a, notes_1a = apply_profile_to_config(
        json.loads(json.dumps(raw)),
        profile="script",
        workspace_path=ws,
        scripts_path=scripts_dir,
        example_sys_status=ex_sys,
    )
    assert (scripts_dir / "sys_status.py").is_file()
    assert updated_1a["features"]["enable_tier3_safe_cmd"] is True
    assert updated_1a["safe_commands"]["dangerously_allow_writable_script_exec"] is False
    assert updated_1a["safe_commands"]["presets"]["run_py"]["allowed_roots"] == ["scripts"]
    assert any(r["id"] == "scripts" and r["mode"] == "ro" for r in updated_1a["roots"])
    assert any("读写分离" in n for n in notes_1a)

    # 2. python-advanced (1B) requires explicit confirmation
    with pytest.raises(ValueError, match="ENABLE-1B"):
        apply_profile_to_config(
            json.loads(json.dumps(raw)),
            profile="python-advanced",
            workspace_path=ws,
            confirm_advanced=False,
        )

    updated_1b, _ = apply_profile_to_config(
        json.loads(json.dumps(raw)),
        profile="python-advanced",
        workspace_path=ws,
        confirm_advanced=True,
    )
    assert updated_1b["safe_commands"]["dangerously_allow_writable_script_exec"] is True
    assert updated_1b["safe_commands"]["presets"]["run_py"]["allowed_roots"] == ["workspace"]

    # 3. file profile reverts cleanly to safest default
    updated_file, _ = apply_profile_to_config(
        updated_1a,
        profile="file",
        workspace_path=ws,
    )
    assert updated_file["features"]["enable_tier3_safe_cmd"] is False
    assert "safe_commands" not in updated_file


def test_parse_tailscale_funnel_url_and_doctor_report(tmp_path: Path) -> None:
    funnel_json = json.dumps(
        {
            "Web": {
                "my-pc.tail1234.ts.net:443": {
                    "Handlers": {"/": {"Proxy": "http://127.0.0.1:8787"}}
                }
            }
        }
    )
    assert parse_tailscale_funnel_url(funnel_json, port=8787) == "https://my-pc.tail1234.ts.net"

    status_json = json.dumps({"Self": {"DNSName": "alt-pc.tail5678.ts.net."}})
    assert parse_tailscale_funnel_url(status_json, port=8787) == "https://alt-pc.tail5678.ts.net"
    assert parse_tailscale_funnel_url("not-json", port=8787) is None

    # Doctor detects stopped local service and prints actionable fix hint
    cfg_path, _ = _write_minimal_config(tmp_path)
    report = run_doctor(cfg_path, check_public=False)
    assert report["ok"] is False
    by_name = {c["name"]: c for c in report["checks"]}
    assert by_name["config"]["status"] == "ok"
    assert by_name["password"]["status"] == "ok"
    assert by_name["local_service"]["status"] == "fail"
    assert "start" in by_name["local_service"]["fix"]
    rendered = format_doctor_report(report)
    assert "修复：" in rendered


def test_atomic_write_config_validates_keyring_totp_without_writing_plaintext(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import remote_mcp.config as cfg_mod
    from remote_mcp.ops import atomic_write_config

    ws = tmp_path / "ws"
    ws.mkdir()
    cfg_path = tmp_path / "data" / "config.json"
    cfg_path.parent.mkdir(parents=True)
    monkeypatch.setattr(cfg_mod, "_keyring_get_secret", lambda _acct: "JBSWY3DPEHPK3PXP")

    data = {
        "server": {"host": "127.0.0.1", "port": 18882, "public_base_url": "http://127.0.0.1:18882"},
        "auth": {
            "password_hash": hash_password("TotpAtomicPass#2027", n=1 << 14),
            "totp_enabled": True,
            "totp_secret_source": "keyring",
        },
        "roots": [{"id": "workspace", "path": str(ws), "mode": "rw"}],
    }
    atomic_write_config(cfg_path, data)
    written = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert "totp_secret" not in written["auth"]
    assert written["auth"]["totp_enabled"] is True


def test_cli_outputs_utf8_under_cp1252_console(tmp_path: Path) -> None:
    import os
    import subprocess
    import sys

    cfg_path, ws = _write_minimal_config(tmp_path)
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "cp1252"
    env["PYTHONUTF8"] = "0"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "remote_mcp.cli",
            "apply-profile",
            "--config",
            str(cfg_path),
            "--profile",
            "file",
            "--workspace",
            str(ws),
        ],
        capture_output=True,
        env=env,
        timeout=15,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    out_text = proc.stdout.decode("utf-8")
    assert '"profile": "file"' in out_text
    assert "仅读写文件" in out_text
