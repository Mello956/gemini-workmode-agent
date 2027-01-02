"""Tests for Stage 3 loopback-only local management UI and hardened login page wording."""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx
import pytest

from remote_mcp.auth.login_ui import _render_login_html
from remote_mcp.auth.store import OAuthStore, PendingAuthRequest
from remote_mcp.config import hash_password, load_config
from remote_mcp.local_ui import create_local_ui_app


def _make_ui_config(tmp_path: Path) -> tuple[Path, str]:
    ws = tmp_path / "ws"
    ws.mkdir()
    data = tmp_path / "data"
    data.mkdir()
    cfg_path = data / "config.json"
    pw_hash = hash_password("LocalUiTestPass#2027", n=1 << 14)
    cfg = {
        "server": {
            "host": "127.0.0.1",
            "port": 18895,
            "public_base_url": "http://127.0.0.1:18895",
        },
        "auth": {
            "password_hash": pw_hash,
            "totp_enabled": False,
            "allow_dynamic_registration": True,
        },
        "roots": [{"id": "workspace", "path": str(ws), "mode": "rw"}],
    }
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    # Seed an audit entry and OAuth DB
    (data / "audit.jsonl").write_text(
        json.dumps({"ts": "2027-01-02T12:00:00Z", "event_type": "tool_call", "action": "list_files", "status": "ok", "target": "workspace:."}) + "\n",
        encoding="utf-8",
    )
    OAuthStore(data / "oauth.db")
    return cfg_path, pw_hash


@pytest.mark.asyncio
async def test_local_ui_enforces_token_host_origin_csrf_and_hides_secrets(tmp_path: Path) -> None:
    cfg_path, pw_hash = _make_ui_config(tmp_path)
    app, token = create_local_ui_app(cfg_path, port=8788, check_public=False)

    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8788", follow_redirects=False) as client:
        # 1. No token -> 403
        no_tok = await client.get("/")
        assert no_tok.status_code == 403

        # 2. Bad Host header (DNS rebinding) -> 403
        bad_host = await client.get(f"/?token={token}", headers={"Host": "evil.example:8788"})
        assert bad_host.status_code == 403

        # 3. Valid token exchanges for HttpOnly SameSite=Strict cookie and redirects to /
        login = await client.get(f"/?token={token}")
        assert login.status_code == 302
        assert login.headers["location"] == "/"
        set_cookie = login.headers.get("set-cookie", "").lower()
        assert "httponly" in set_cookie
        assert "samesite=strict" in set_cookie

        # 4. Dashboard renders status & audit without leaking password_hash
        dash = await client.get("/")
        assert dash.status_code == 200
        assert "Remote MCP 本地控制台" in dash.text
        assert "workspace" in dash.text
        assert "list_files" in dash.text
        assert pw_hash not in dash.text

        # Extract CSRF token
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', dash.text)
        assert m is not None
        csrf = m.group(1)

        # 5. Cross-origin POST -> 403
        bad_origin = await client.post(
            "/action",
            data={"csrf_token": csrf, "op": "lock"},
            headers={"Origin": "https://evil.example"},
        )
        assert bad_origin.status_code == 403

        # 6. Bad CSRF -> 403
        bad_csrf = await client.post("/action", data={"csrf_token": "wrong", "op": "lock"})
        assert bad_csrf.status_code == 403

        # 7. Valid lock action updates config.json
        ok_lock = await client.post(
            "/action",
            data={"csrf_token": csrf, "op": "lock"},
            headers={"Origin": "http://127.0.0.1:8788"},
        )
        assert ok_lock.status_code == 303
        assert load_config(cfg_path).auth.allow_dynamic_registration is False


def test_login_page_clarifies_not_google_login() -> None:
    pending = PendingAuthRequest(
        request_id="req-1",
        csrf_token="csrf-1",
        client_id="client-1",
        client_name="Gemini",
        redirect_uri="https://oauth-redirect.googleusercontent.com/r/abc",
        redirect_uri_provided_explicitly=True,
        state="st",
        scopes=["mcp:tools"],
        code_challenge="ch",
        resource="https://example.ts.net/mcp",
        expires_at=9999999999.0,
    )
    rendered = _render_login_html(pending, totp_enabled=True)
    assert "家里电脑上的本地 MCP 服务授权页" in rendered
    assert "不是 Google 登录页" in rendered
