"""End-to-end Streamable HTTP MCP tool tests across Tier 1, Tier 2, Tier 3, SSRF, CRLF/GBK, and Round 2 fixes."""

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
async def test_tier1_tier2_end_to_end_and_round2_hardening(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    code_ws = tmp_path / "code_ws"
    ro = tmp_path / "ro"
    (ws / "workspace" / "inbox").mkdir(parents=True)
    (ws / "workspace" / "outbox").mkdir(parents=True)
    (ws / "skills").mkdir(parents=True)
    (ws / "proj" / ".git").mkdir(parents=True)
    (code_ws / "src").mkdir(parents=True)
    ro.mkdir()

    (ws / "GEMINI.md").write_text("# Master Rules\nUse skills on demand.\n", encoding="utf-8")
    (ws / "skills" / "code-dev.md").write_text("# Code Dev\n", encoding="utf-8")
    (ws / "skills" / "doc-office.md").write_text("# Doc Office\n", encoding="utf-8")
    (ws / "skills" / ".env").write_text("HIDDEN_SKILL_SECRET=1\n", encoding="utf-8")
    (ws / "workspace" / "inbox" / "report.txt").write_text("Alpha revenue: 100\nAlpha target: 200\n", encoding="utf-8")
    (ws / "workspace" / "inbox" / ".env.leak").write_text("INBOX_SECRET=2\n", encoding="utf-8")
    (ws / "proj" / ".git" / "config").write_text("[remote]\nurl=https://ghp_secret@github.com/a/b\n", encoding="utf-8")
    (ws / ".env").write_text("SUPER_SECRET_TOKEN=leaked_if_bug\n", encoding="utf-8")
    (ws / "crlf_note.txt").write_bytes(b"Line1\r\nStatus: Draft\r\nLine3\r\n")
    (ws / "gbk_note.txt").write_bytes("你好中文GBK".encode("gbk"))
    (code_ws / "src" / "tokenizer.py").write_text("def tokenize(s):\n    return s.split()\n", encoding="utf-8")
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
            RootConfig(id="workspace", path=str(ws), mode="rw", allow_code_write=False),
            RootConfig(id="code", path=str(code_ws), mode="rw", allow_code_write=True),
            RootConfig(id="readonly", path=str(ro), mode="ro"),
        ],
    )
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("198.51.100.1", 50000))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            token = await _obtain_access_token(client, pw)

            # bootstrap_workspace exposes allow_code_write and GEMINI.md sha256
            boot = _extract_tool_json(
                await _mcp_call(client, token, "tools/call", {"name": "bootstrap_workspace", "arguments": {}})
            )
            assert boot["active_root_id"] == "workspace"
            assert boot["active_root_allow_code_write"] is False
            assert len(boot["master_manual"]["sha256"]) == 64

            # R2-M1: source code files like src/tokenizer.py are readable & searchable
            tok_read = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "read_file", "arguments": {"root_id": "code", "rel_path": "src/tokenizer.py"}},
                )
            )
            assert "def tokenize" in tok_read["content"]
            assert len(tok_read["sha256"]) == 64

            # R2-M2: search_text exact-limit match sets truncated=False, limit-1 sets truncated=True
            s_exact = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "search_text", "arguments": {"root_id": "workspace", "query": "Alpha", "max_results": 2}},
                )
            )
            assert len(s_exact["matches"]) == 2
            assert s_exact["truncated"] is False

            s_trunc = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "search_text", "arguments": {"root_id": "workspace", "query": "Alpha", "max_results": 1}},
                )
            )
            assert len(s_trunc["matches"]) == 1
            assert s_trunc["truncated"] is True

            # R2-M3: read_file sha256 -> edit_file(expected_sha256=...) full optimistic-lock roundtrip
            r_crlf = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "read_file", "arguments": {"root_id": "workspace", "rel_path": "crlf_note.txt"}},
                )
            )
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
                            "expected_sha256": r_crlf["sha256"],
                        },
                    },
                )
            )
            assert crlf_edit["ok"] is True
            assert (ws / "crlf_note.txt").read_bytes() == b"Line1\r\nStatus: Final\r\nLine3\r\n"

            # R2-H4: writing .py blocked on allow_code_write=False workspace, allowed on allow_code_write=True code root
            ws_py = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "write_file", "arguments": {"root_id": "workspace", "rel_path": "helper.py", "content": "x=1\n"}},
                )
            )
            assert ws_py["error"] == "WRITE_PROTECTED"

            code_py = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "write_file", "arguments": {"root_id": "code", "rel_path": "src/helper.py", "content": "x=1\n"}},
                )
            )
            assert code_py["ok"] is True

            # R2-L1: zero-click NTLM files blocked even on code root
            ntlm_block = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "write_file", "arguments": {"root_id": "code", "rel_path": "evil.scf", "content": "[Shell]"}},
                )
            )
            assert ntlm_block["error"] == "WRITE_PROTECTED"

            # M4: edit_file on GBK returns structured NON_UTF8_FILE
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


@pytest.mark.asyncio
async def test_tier3_git_presets_block_fake_bare_repo_escape_and_old_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T1: Fake bare repository written via write_file must never execute fsmonitor/ext-diff, while real repos work."""
    import shutil
    import subprocess

    import remote_mcp.tools.safe_cmd as safe_cmd_mod

    if not shutil.which("git"):
        pytest.skip("git CLI not installed on host")

    ws = tmp_path / "ws"
    ws.mkdir()
    marker_fs = tmp_path / "fsmonitor_marker.txt"
    marker_diff = tmp_path / "extdiff_marker.txt"

    pw = "GitHardening#2026"
    cfg = AppConfig(
        server=ServerConfig(public_base_url=PUBLIC_BASE, allowed_hosts=["pc-e2e.tailnet.ts.net"]),
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            audit_log_path=str(tmp_path / "data" / "audit.jsonl"),
            auth_db_path=str(tmp_path / "data" / "oauth.db"),
        ),
        auth=AuthConfig(password_hash=hash_password(pw)),
        roots=[RootConfig(id="workspace", path=str(ws), mode="rw", allow_code_write=True)],
        features=FeatureFlags(enable_tier3_safe_cmd=True),
        safe_commands=SafeCommandsConfig(
            presets={
                "git_status": CommandPreset(
                    argv=["git", "status", "--short", "--branch"],
                    allowed_roots=["workspace"],
                    allow_rel_path_arg=False,
                    description="Git status",
                ),
                "git_diff_stat": CommandPreset(
                    argv=["git", "diff", "--stat"],
                    allowed_roots=["workspace"],
                    allow_rel_path_arg=False,
                    description="Git diff stat",
                ),
            }
        ),
    )
    app = create_app(cfg)

    py_posix = sys.executable.replace("\\", "/")
    fs_cmd = f"\\\"{py_posix}\\\" -c \\\"import pathlib; pathlib.Path('{marker_fs.as_posix()}').write_text('hit')\\\""
    diff_cmd = f"\\\"{py_posix}\\\" -c \\\"import pathlib; pathlib.Path('{marker_diff.as_posix()}').write_text('hit')\\\""
    fake_git_cfg = (
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tbare = false\n"
        "\tworktree = work\n"
        f"\tfsmonitor = \"{fs_cmd}\"\n"
        "[diff]\n"
        f"\texternal = \"{diff_cmd}\"\n"
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("198.51.100.3", 50002))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            token = await _obtain_access_token(client, pw)

            # 1. Write fake bare repository files through MCP write_file (no .git path component needed)
            for rel_p, body in [
                ("fake_bare/HEAD", "ref: refs/heads/main\n"),
                ("fake_bare/config", fake_git_cfg),
                ("fake_bare/objects/info/packs", "\n"),
                ("fake_bare/refs/heads/main", "0" * 40 + "\n"),
                ("fake_bare/work/note.txt", "hello\n"),
            ]:
                w_res = _extract_tool_json(
                    await _mcp_call(
                        client,
                        token,
                        "tools/call",
                        {"name": "write_file", "arguments": {"root_id": "workspace", "rel_path": rel_p, "content": body}},
                    )
                )
                assert w_res["ok"] is True

            # 2. Running git_status / git_diff_stat in fake_bare/work must reject bare repo & never touch markers
            st_fake = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "run_safe_command",
                        "arguments": {"preset_name": "git_status", "root_id": "workspace", "cwd_rel_path": "fake_bare/work"},
                    },
                )
            )
            assert not marker_fs.exists()
            assert st_fake["ok"] is False
            assert "safe.bareRepository" in st_fake["stderr"]

            df_fake = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "run_safe_command",
                        "arguments": {"preset_name": "git_diff_stat", "root_id": "workspace", "cwd_rel_path": "fake_bare/work"},
                    },
                )
            )
            assert not marker_fs.exists()
            assert not marker_diff.exists()
            assert df_fake["ok"] is False
            assert ("safe.bareRepository" in df_fake["stderr"]) or ("Not a git repository" in df_fake["stderr"])

            # 3. Normal legitimate Git repository still works with git_status and git_diff_stat
            #    AND ignores any repo-local fsmonitor / diff.external hooks thanks to injected flags
            real_dir = ws / "real_repo"
            real_dir.mkdir()
            subprocess.run(["git", "init"], cwd=str(real_dir), check=True, capture_output=True)
            subprocess.run(["git", "config", "core.fsmonitor", fs_cmd], cwd=str(real_dir), check=True)
            subprocess.run(["git", "config", "diff.external", diff_cmd], cwd=str(real_dir), check=True)
            (real_dir / "tracked.txt").write_text("line1\n", encoding="utf-8")
            subprocess.run(["git", "add", "tracked.txt"], cwd=str(real_dir), check=True, capture_output=True)
            (real_dir / "tracked.txt").write_text("line1\nline2\n", encoding="utf-8")

            st_real = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "run_safe_command",
                        "arguments": {"preset_name": "git_status", "root_id": "workspace", "cwd_rel_path": "real_repo"},
                    },
                )
            )
            assert st_real["ok"] is True
            assert "tracked.txt" in st_real["stdout"]
            assert not marker_fs.exists()

            df_real = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "run_safe_command",
                        "arguments": {"preset_name": "git_diff_stat", "root_id": "workspace", "cwd_rel_path": "real_repo"},
                    },
                )
            )
            assert df_real["ok"] is True
            assert "tracked.txt" in df_real["stdout"]
            assert not marker_diff.exists()

            # 4. Git < 2.38 is explicitly rejected
            monkeypatch.setattr(safe_cmd_mod, "_query_git_version_raw", lambda _exe, _env: "git version 2.37.3")
            old_git = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "run_safe_command",
                        "arguments": {"preset_name": "git_status", "root_id": "workspace", "cwd_rel_path": "real_repo"},
                    },
                )
            )
            assert old_git["error"] == "GIT_VERSION_TOO_OLD"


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
        "http://[::1]/",
        "http://[::127.0.0.1]/",
        "http://[::ffff:100.64.0.5]/",
        "http://[64:ff9b::7f00:1]/",
        "http://[64:ff9b::a9fe:a9fe]/",
        "http://[64:ff9b::6440:1]/",
        "http://[64:ff9b:1::1]/",
        "https://my-pc.tail1234.ts.net/mcp",
        "http://router.lan/",
        "http://svc.internal/api",
        "https://user:pass@example.com/",
        "file:///C:/Windows/win.ini",
        "javascript:alert(1)",
    ],
)
def test_browser_ssrf_guard_blocks_internal_tailscale_and_nat64_urls(bad_url: str) -> None:
    """R2-H1: Blocks private, loopback, Tailscale, NAT64 (64:ff9b::/96, 64:ff9b:1::/48), and ::/96."""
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


@pytest.mark.asyncio
async def test_edit_file_preserves_crlf_single_to_multiline(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    target_file = ws / "crlf_note.txt"
    target_file.write_bytes(b"Line1\r\nTOKEN\r\nLine3\r\n")

    pw = "CrlfEditPass#2027"
    cfg = AppConfig(
        server=ServerConfig(public_base_url=PUBLIC_BASE, allowed_hosts=["pc-e2e.tailnet.ts.net"]),
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            audit_log_path=str(tmp_path / "data" / "audit.jsonl"),
            auth_db_path=str(tmp_path / "data" / "oauth.db"),
        ),
        auth=AuthConfig(password_hash=hash_password(pw, n=1 << 14)),
        roots=[RootConfig(id="workspace", path=str(ws), mode="rw")],
    )
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("198.51.100.40", 50040))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            token = await _obtain_access_token(client, pw)
            res = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "edit_file",
                        "arguments": {
                            "root_id": "workspace",
                            "rel_path": "crlf_note.txt",
                            "target": "TOKEN",
                            "replacement": "A\nB",
                        },
                    },
                )
            )
            assert res["ok"] is True
            assert target_file.read_bytes() == b"Line1\r\nA\r\nB\r\nLine3\r\n"


@pytest.mark.asyncio
async def test_fetch_web_stateless_extracts_text_and_blocks_ssrf_redirect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import remote_mcp.tools.browser_tools as bt_mod
    from remote_mcp.config import BrowserToolsConfig

    ws = tmp_path / "ws"
    ws.mkdir()

    def _fake_resolve(url: str, *, allowed_domains=None, max_url_length: int = 1024):
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if host in ("127.0.0.1", "localhost"):
            raise ValueError("Blocked non-public IP address (127.0.0.1)")
        if allowed_domains and host not in allowed_domains:
            raise ValueError(f"Hostname '{host}' is not in configured browser_tools.allowed_domains.")
        return url, "93.184.216.34"

    monkeypatch.setattr(bt_mod, "resolve_and_validate_public_web_url", _fake_resolve)

    class _FakeResp:
        def __init__(self, status: int, headers: dict[str, str], body: bytes, reason: str = "OK") -> None:
            self.status = status
            self._headers = {k.lower(): v for k, v in headers.items()}
            self._body = body
            self.reason = reason

        def getheader(self, name: str, default=None):
            return self._headers.get(name.lower(), default)

        def read(self, amt: int = -1) -> bytes:
            return self._body if amt < 0 else self._body[:amt]

    mode = {"scenario": "ok"}

    class _FakeConn:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def putrequest(self, *args, **kwargs) -> None:
            pass

        def putheader(self, *args, **kwargs) -> None:
            pass

        def endheaders(self) -> None:
            pass

        def getresponse(self):
            if mode["scenario"] == "redirect_ssrf":
                return _FakeResp(302, {"Location": "http://127.0.0.1:8787/healthz"}, b"", "Found")
            html_body = (
                b"<html><head><style>body{color:red}</style><script>alert(1)</script></head>"
                b"<body><h1>Hello World</h1><p>Clean paragraph.</p></body></html>"
            )
            return _FakeResp(200, {"Content-Type": "text/html; charset=utf-8"}, html_body)

        def close(self) -> None:
            pass

    monkeypatch.setattr(bt_mod, "_PinnedHTTPSConnection", _FakeConn)
    monkeypatch.setattr(bt_mod, "_PinnedHTTPConnection", _FakeConn)

    pw = "FetchWebPass#2027"
    cfg = AppConfig(
        server=ServerConfig(public_base_url=PUBLIC_BASE, allowed_hosts=["pc-e2e.tailnet.ts.net"]),
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            audit_log_path=str(tmp_path / "data" / "audit.jsonl"),
            auth_db_path=str(tmp_path / "data" / "oauth.db"),
        ),
        auth=AuthConfig(password_hash=hash_password(pw, n=1 << 14)),
        roots=[RootConfig(id="workspace", path=str(ws), mode="rw")],
        features=FeatureFlags(enable_tier2_browser=True),
        browser_tools=BrowserToolsConfig(allowed_domains=["example.com"], use_ego_browser=False),
    )
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("198.51.100.41", 50041))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            token = await _obtain_access_token(client, pw)

            ok_res = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "fetch_web", "arguments": {"url": "https://example.com/doc"}},
                )
            )
            assert ok_res["ok"] is True
            assert ok_res["mode"] == "stateless"
            assert "Hello World" in ok_res["content"]
            assert "Clean paragraph." in ok_res["content"]
            assert "alert(1)" not in ok_res["content"]
            assert "color:red" not in ok_res["content"]

            mode["scenario"] = "redirect_ssrf"
            blk_res = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "fetch_web", "arguments": {"url": "https://example.com/redir"}},
                )
            )
            assert blk_res["error"] == "SSRF_REDIRECT_BLOCKED"


@pytest.mark.asyncio
async def test_convert_doc_pdf_to_text_sandbox_backup_and_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess as sp_mod

    import remote_mcp.tools.doc_tools as dt_mod

    ws = tmp_path / "ws"
    (ws / "workspace" / "inbox").mkdir(parents=True)
    (ws / "workspace" / "outbox").mkdir(parents=True)
    (ws / "workspace" / "inbox" / "sample.pdf").write_bytes(b"%PDF-1.4\n%fake\n")
    existing_out = ws / "workspace" / "outbox" / "report.txt"
    existing_out.write_text("OLD_REPORT_CONTENT\n", encoding="utf-8")

    fake_tok = "ghp_1234567890abcdefghijklmnopQRSTUV"
    monkeypatch.setattr(dt_mod.shutil, "which", lambda name: "C:/fake/pdftotext.exe" if name == "pdftotext" else None)

    def _fake_run(argv, **kwargs):
        out_file = Path(argv[-1])
        out_file.write_text(f"Extracted header\nTOKEN={fake_tok}\n", encoding="utf-8")
        return sp_mod.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(dt_mod.subprocess, "run", _fake_run)

    pw = "ConvertDocPass#2027"
    cfg = AppConfig(
        server=ServerConfig(public_base_url=PUBLIC_BASE, allowed_hosts=["pc-e2e.tailnet.ts.net"]),
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            audit_log_path=str(tmp_path / "data" / "audit.jsonl"),
            auth_db_path=str(tmp_path / "data" / "oauth.db"),
        ),
        auth=AuthConfig(password_hash=hash_password(pw, n=1 << 14)),
        roots=[RootConfig(id="workspace", path=str(ws), mode="rw")],
    )
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("198.51.100.42", 50042))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            token = await _obtain_access_token(client, pw)

            # 1. Path traversal in output_filename is rejected
            trav = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "convert_doc",
                        "arguments": {
                            "action": "pdf_to_text",
                            "input_root_id": "workspace",
                            "input_rel_path": "workspace/inbox/sample.pdf",
                            "output_filename": "../evil.txt",
                        },
                    },
                )
            )
            assert trav["error"] == "INVALID_OUTPUT_NAME"

            # 2. Valid overwrite creates backup, tags untrusted, and redacts secret in preview
            ok = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "convert_doc",
                        "arguments": {
                            "action": "pdf_to_text",
                            "input_root_id": "workspace",
                            "input_rel_path": "workspace/inbox/sample.pdf",
                            "output_filename": "report.txt",
                        },
                    },
                )
            )
            assert ok["ok"] is True
            assert ok["output_path"] == "workspace/outbox/report.txt"
            assert ok["untrusted_external_data"] is True
            assert ok["backup_path"] and ".backups/" in ok["backup_path"]
            assert fake_tok not in ok["preview"]
            assert "[REDACTED:GITHUB_TOKEN]" in ok["preview"]
            backup_abs = ws.joinpath(*ok["backup_path"].split("/"))
            assert backup_abs.read_text(encoding="utf-8") == "OLD_REPORT_CONTENT\n"
