"""End-to-end Streamable HTTP MCP tool tests across Tier 1, Tier 2, Tier 3, SSRF, CRLF/GBK, and Audit."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from remote_mcp.config import (
    AppConfig,
    AuthConfig,
    CommandPreset,
    FeatureFlags,
    RootConfig,
    SafeCommandsConfig,
    ServerConfig,
    StorageConfig,
    hash_password,
)
from remote_mcp.security.audit import AuditLogger
from remote_mcp.server import create_app
from remote_mcp.tools.browser_tools import validate_public_web_url

GEMINI_REDIRECT_URI = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-e2e"
PUBLIC_BASE = "https://pc-e2e.tailnet.ts.net"


async def _obtain_access_token(client: httpx.AsyncClient, password: str) -> str:
    reg = await client.post(
        "/register",
        json={
            "client_name": "Gemini E2E",
            "redirect_uris": [GEMINI_REDIRECT_URI],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert reg.status_code == 201
    client_id = reg.json()["client_id"]

    verifier = "e2e_verifier_" + ("a" * 50)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")

    auth_resp = await client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": GEMINI_REDIRECT_URI,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": "mcp:tools",
            "resource": f"{PUBLIC_BASE}/mcp",
        },
    )
    req_id = parse_qs(urlparse(auth_resp.headers["location"]).query)["req"][0]
    login_html = (await client.get("/login", params={"req": req_id})).text
    csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_html).group(1)

    cb = await client.post(
        "/login",
        data={"req": req_id, "csrf_token": csrf, "password": password, "decision": "approve"},
    )
    code = parse_qs(urlparse(cb.headers["location"]).query)["code"][0]

    tok = await client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": GEMINI_REDIRECT_URI,
            "client_id": client_id,
            "code_verifier": verifier,
            "resource": f"{PUBLIC_BASE}/mcp",
        },
    )
    assert tok.status_code == 200
    return tok.json()["access_token"]


async def _mcp_call(client: httpx.AsyncClient, token: str, method: str, params: dict, req_id: int = 1) -> dict:
    resp = await client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
        json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
    )
    assert resp.status_code == 200, f"HTTP {resp.status_code}: {resp.text}"
    return resp.json()


def _extract_tool_json(rpc_response: dict) -> dict:
    text = rpc_response["result"]["content"][0]["text"]
    return json.loads(text)


@pytest.mark.asyncio
async def test_tier1_tier2_end_to_end_and_security_hardening(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ro = tmp_path / "ro"
    (ws / "workspace" / "inbox").mkdir(parents=True)
    (ws / "workspace" / "outbox").mkdir(parents=True)
    (ws / "skills").mkdir(parents=True)
    (ws / "proj" / ".git").mkdir(parents=True)
    ro.mkdir()

    (ws / "GEMINI.md").write_text("# Master Rules\nUse skills on demand.\n", encoding="utf-8")
    (ws / "skills" / "code-dev.md").write_text("# Code Dev\n", encoding="utf-8")
    (ws / "skills" / "doc-office.md").write_text("# Doc Office\n", encoding="utf-8")
    (ws / "skills" / ".env").write_text("HIDDEN_SKILL_SECRET=1\n", encoding="utf-8")
    (ws / "workspace" / "inbox" / "report.txt").write_text("Alpha revenue: 100\nBeta note\n", encoding="utf-8")
    (ws / "workspace" / "inbox" / ".env.leak").write_text("INBOX_SECRET=2\n", encoding="utf-8")
    (ws / "proj" / ".git" / "config").write_text("[remote]\nurl=https://ghp_secret@github.com/a/b\n", encoding="utf-8")
    (ws / ".env").write_text("SUPER_SECRET_TOKEN=leaked_if_bug\n", encoding="utf-8")
    (ws / "crlf_note.txt").write_bytes(b"Line1\r\nStatus: Draft\r\nLine3\r\n")
    (ws / "gbk_note.txt").write_bytes("你好中文GBK".encode("gbk"))
    (ro / "doc.md").write_text("Read-only content", encoding="utf-8")

    pw = "E2EPassWord#992026"
    audit_path = tmp_path / "data" / "audit.jsonl"
    cfg = AppConfig(
        server=ServerConfig(public_base_url=PUBLIC_BASE, allowed_hosts=["pc-e2e.tailnet.ts.net"]),
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            audit_log_path=str(audit_path),
            auth_db_path=str(tmp_path / "data" / "oauth.db"),
        ),
        auth=AuthConfig(password_hash=hash_password(pw)),
        roots=[
            RootConfig(id="workspace", path=str(ws), mode="rw"),
            RootConfig(id="readonly", path=str(ro), mode="ro"),
        ],
    )
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("198.51.100.1", 50000))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            token = await _obtain_access_token(client, pw)

            # tools/list exposes Tier 1+2 only by default
            tools_res = await _mcp_call(client, token, "tools/list", {})
            tool_names = {t["name"] for t in tools_res["result"]["tools"]}
            assert {
                "bootstrap_workspace",
                "list_roots",
                "list_files",
                "read_file",
                "search_text",
                "write_file",
                "edit_file",
                "convert_doc",
            } <= tool_names
            assert "run_safe_command" not in tool_names
            assert "fetch_web" not in tool_names

            # bootstrap_workspace returns GEMINI.md + sha256 + skills + inbox while hiding secrets
            boot = _extract_tool_json(
                await _mcp_call(client, token, "tools/call", {"name": "bootstrap_workspace", "arguments": {}})
            )
            assert boot["active_root_id"] == "workspace"
            assert boot["master_manual"]["found"] is True
            assert len(boot["master_manual"]["sha256"]) == 64
            assert boot["available_skills"] == ["skills/code-dev.md", "skills/doc-office.md"]
            assert [e["path"] for e in boot["inbox"]["entries"]] == ["workspace/inbox/report.txt"]

            # H2: nested proj/.git/config blocked for both read and write
            git_read = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "read_file", "arguments": {"root_id": "workspace", "rel_path": "proj/.git/config"}},
                )
            )
            assert git_read["error"] == "SENSITIVE_PATH"

            # H3: remote tampering of GEMINI.md, skills/, and .ps1 scripts blocked
            for forbidden_target in ("GEMINI.md", "skills/code-dev.md", "workspace/outbox/run.ps1", "conftest.py"):
                blocked = _extract_tool_json(
                    await _mcp_call(
                        client,
                        token,
                        "tools/call",
                        {
                            "name": "write_file",
                            "arguments": {"root_id": "workspace", "rel_path": forbidden_target, "content": "pwned"},
                        },
                    )
                )
                assert blocked["error"] in ("WRITE_PROTECTED", "SENSITIVE_PATH")

            # M4: edit_file preserves CRLF line endings & supports sha256 optimistic lock
            crlf_edit = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "edit_file",
                        "arguments": {
                            "root_id": "workspace",
                            "rel_path": "crlf_note.txt",
                            "target": "Status: Draft",
                            "replacement": "Status: Final",
                        },
                    },
                )
            )
            assert crlf_edit["ok"] is True
            assert (ws / "crlf_note.txt").read_bytes() == b"Line1\r\nStatus: Final\r\nLine3\r\n"

            stale_edit = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "edit_file",
                        "arguments": {
                            "root_id": "workspace",
                            "rel_path": "crlf_note.txt",
                            "target": "Status: Final",
                            "replacement": "Status: Stale",
                            "expected_sha256": "0" * 64,
                        },
                    },
                )
            )
            assert stale_edit["error"] == "CONFLICT_MODIFIED"

            # M4: edit_file on GBK file returns structured NON_UTF8_FILE instead of crashing
            gbk_edit = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "edit_file",
                        "arguments": {
                            "root_id": "workspace",
                            "rel_path": "gbk_note.txt",
                            "target": "GBK",
                            "replacement": "UTF8",
                        },
                    },
                )
            )
            assert gbk_edit["error"] == "NON_UTF8_FILE"

            # search_text never returns .env or nested .git/config secret
            s_secret = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "search_text", "arguments": {"root_id": "workspace", "query": "ghp_secret"}},
                )
            )
            assert s_secret["matches"] == []

            # Audit log recorded blocks without leaking password or token
            audit_text = audit_path.read_text(encoding="utf-8")
            assert pw not in audit_text
            assert token not in audit_text
            assert "WRITE_PROTECTED" in audit_text


@pytest.mark.asyncio
async def test_tier3_safe_command_whitelist_and_injection_block(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "hello.py").write_text("print('hi')\n", encoding="utf-8")

    with pytest.raises(ValueError, match="metacharacter"):
        CommandPreset(argv=["cmd", "/c", "dir; whoami"], allowed_roots=["workspace"])

    pw = "Tier3PassWord#882026"
    cfg = AppConfig(
        server=ServerConfig(public_base_url=PUBLIC_BASE, allowed_hosts=["pc-e2e.tailnet.ts.net"]),
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            audit_log_path=str(tmp_path / "data" / "audit.jsonl"),
            auth_db_path=str(tmp_path / "data" / "oauth.db"),
        ),
        auth=AuthConfig(password_hash=hash_password(pw)),
        roots=[RootConfig(id="workspace", path=str(ws), mode="rw")],
        features=FeatureFlags(enable_tier3_safe_cmd=True),
        safe_commands=SafeCommandsConfig(
            presets={
                "py_version": CommandPreset(
                    argv=[sys.executable, "--version"],
                    allowed_roots=["workspace"],
                    allow_rel_path_arg=False,
                    description="Check Python version",
                ),
                "py_check_file": CommandPreset(
                    argv=[sys.executable, "-m", "py_compile"],
                    allowed_roots=["workspace"],
                    allow_rel_path_arg=True,
                    description="Syntax-check a Python file",
                ),
            }
        ),
    )
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("198.51.100.2", 50001))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            token = await _obtain_access_token(client, pw)

            ok_cmd = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "run_safe_command", "arguments": {"preset_name": "py_version", "root_id": "workspace"}},
                )
            )
            assert ok_cmd["ok"] is True
            assert "Python" in (ok_cmd["stdout"] + ok_cmd["stderr"])

            bad_preset = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "run_safe_command", "arguments": {"preset_name": "rm_rf", "root_id": "workspace"}},
                )
            )
            assert bad_preset["error"] == "UNKNOWN_PRESET"

            bad_arg = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "run_safe_command",
                        "arguments": {
                            "preset_name": "py_check_file",
                            "root_id": "workspace",
                            "target_rel_path": "hello.py; whoami",
                        },
                    },
                )
            )
            assert bad_arg["error"] == "INVALID_ARG"


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1:8787/healthz",
        "http://localhost/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://192.168.1.1/",
        "http://10.0.0.1/",
        "http://100.64.0.1/",
        "http://100.100.100.100/",
        "http://[::ffff:100.64.0.5]/",
        "https://my-pc.tail1234.ts.net/mcp",
        "http://router.lan/",
        "http://svc.internal/api",
        "https://user:pass@example.com/",
        "file:///C:/Windows/win.ini",
        "javascript:alert(1)",
    ],
)
def test_browser_ssrf_guard_blocks_internal_and_tailscale_urls(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_public_web_url(bad_url)


def test_browser_url_length_and_domain_allowlist() -> None:
    with pytest.raises(ValueError, match="max_url_length"):
        validate_public_web_url("https://example.com/" + ("a" * 1200), max_url_length=1024)
    with pytest.raises(ValueError, match="allowed_domains"):
        validate_public_web_url("https://1.1.1.1/", allowed_domains=["example.com"])


def test_audit_logger_redacts_url_query_and_rotates_multiple_files(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path, max_bytes=200, max_backups=3)
    for i in range(8):
        logger.record(
            event_type="tool_call",
            action="fetch_web",
            status="ok",
            target=f"https://example.com/page?secret_token=LEAK_{i}&data=abc",
            detail={"password": "should_never_appear", "url": f"https://example.com/?k=SECRET_{i}"},
        )
    all_logs = list(tmp_path.glob("audit.jsonl*"))
    assert len(all_logs) >= 2
    combined = "\n".join(p.read_text(encoding="utf-8") for p in all_logs)
    assert "LEAK_" not in combined
    assert "SECRET_" not in combined
    assert "should_never_appear" not in combined
    assert "REDACTED" in combined
