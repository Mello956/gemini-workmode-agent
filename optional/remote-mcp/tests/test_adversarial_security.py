"""Step 5 dedicated adversarial security test suite ("attacks must fail").

Covers:
1. Write whitelist bypass attempts (unlisted languages, macro Office, dotfiles, trailing dots/spaces, ADS, case-mixing).
2. Mixed-slash path traversal, Windows reserved names, and null-byte injection.
3. Concurrent WriteRateLimiter thread-safety race check.
4. Safe command argument injection and sensitive env var stripping.
5. OAuth adversarial checks: unapproved redirect_uri rejection, CSRF mismatch on /login, auth-code replay block.
"""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from test_mcp_tools import (
    GEMINI_REDIRECT_URI,
    PUBLIC_BASE,
    _extract_tool_json,
    _mcp_call,
    _obtain_access_token,
)

from remote_mcp.config import (
    AppConfig,
    AuthConfig,
    CommandPreset,
    FeatureFlags,
    RootConfig,
    SafeCommandsConfig,
    SecurityConfig,
    ServerConfig,
    StorageConfig,
    hash_password,
)
from remote_mcp.security.path_guard import PathGuard, PathGuardError
from remote_mcp.server import create_app
from remote_mcp.tools.fs_write import WriteRateLimiter
from remote_mcp.tools.safe_cmd import _build_sanitized_env


@pytest.mark.parametrize(
    "attack_path",
    [
        "payload.zig",
        "payload.rs",
        "infra.tf",
        "Build.GRADLE",
        "sheet.xlsm",
        "doc.docm",
        ".github/workflows/pwn.yml",
        "package.json",
        "a.py.",
        "a.md ",
        "a.txt:evil",
        "A.PY",
        "Config.JSON",
        "sub/..\\../outside.md",
        "foo/bar/../../../etc/passwd",
        "aux.md",
        "lpt1.txt",
        "good.md\x00.txt",
    ],
)
def test_adversarial_write_whitelist_and_path_escape_rejected(tmp_path: Path, attack_path: str) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    guard = PathGuard(
        roots=[RootConfig(id="workspace", path=str(ws), mode="rw", allow_code_write=False)],
        security=SecurityConfig(),
    )
    with pytest.raises(PathGuardError):
        guard.resolve("workspace", attack_path, require_write=True)


def test_adversarial_concurrent_write_rate_limiter_never_exceeds_cap() -> None:
    cap = 5
    limiter = WriteRateLimiter(cap)

    def _hit(_: int) -> bool:
        return limiter.allow()

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(_hit, range(40)))

    assert sum(1 for ok in results if ok) == cap


def test_adversarial_safe_cmd_strips_sensitive_env_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REMOTE_MCP_TOTP_SECRET", "JBSWY3DPEHPK3PXP")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_should_not_leak")
    monkeypatch.setenv("MY_API_KEY", "sk-should-not-leak")
    monkeypatch.setenv("DB_PASSWORD", "supersecret")
    monkeypatch.setenv("SAFE_APP_MODE", "production")

    clean = _build_sanitized_env()
    assert "REMOTE_MCP_TOTP_SECRET" not in clean
    assert "GITHUB_TOKEN" not in clean
    assert "MY_API_KEY" not in clean
    assert "DB_PASSWORD" not in clean
    assert clean.get("SAFE_APP_MODE") == "production"


@pytest.mark.asyncio
async def test_adversarial_safe_cmd_arg_injection_vectors(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "hello.py").write_text("print('ok')\n", encoding="utf-8")

    pw = "AdvSafeCmdPass#2027"
    cfg = AppConfig(
        server=ServerConfig(public_base_url=PUBLIC_BASE, allowed_hosts=["pc-e2e.tailnet.ts.net"]),
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            audit_log_path=str(tmp_path / "data" / "audit.jsonl"),
            auth_db_path=str(tmp_path / "data" / "oauth.db"),
        ),
        auth=AuthConfig(password_hash=hash_password(pw, n=1 << 14)),
        roots=[RootConfig(id="workspace", path=str(ws), mode="rw")],
        features=FeatureFlags(enable_tier3_safe_cmd=True),
        safe_commands=SafeCommandsConfig(
            presets={
                "py_check": CommandPreset(
                    argv=[sys.executable, "-m", "py_compile"],
                    allowed_roots=["workspace"],
                    allow_rel_path_arg=True,
                )
            }
        ),
    )
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("198.51.100.30", 50030))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            token = await _obtain_access_token(client, pw)
            for payload in ("hello.py | whoami", "hello.py\nwhoami", "hello.py&calc", "$(whoami)", "`id`"):
                res = _extract_tool_json(
                    await _mcp_call(
                        client,
                        token,
                        "tools/call",
                        {
                            "name": "run_safe_command",
                            "arguments": {
                                "preset_name": "py_check",
                                "root_id": "workspace",
                                "target_rel_path": payload,
                            },
                        },
                    )
                )
                assert res["error"] == "INVALID_ARG"


@pytest.mark.asyncio
async def test_adversarial_oauth_redirect_uri_csrf_and_code_replay(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    pw = "AdvOAuthPass#2027"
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
        transport = httpx.ASGITransport(app=app, client=("198.51.100.31", 50031))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            # 1. Unapproved redirect_uri host must be rejected at DCR
            bad_redirect = GEMINI_REDIRECT_URI.replace("googleusercontent.com", "evil.invalid")
            bad_reg = await client.post(
                "/register",
                json={
                    "client_name": "Evil Client",
                    "redirect_uris": [bad_redirect],
                    "grant_types": ["authorization_code"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert bad_reg.status_code in (400, 403)

            # 2. Valid DCR + /authorize -> forged CSRF token must be rejected on /login POST
            reg = await client.post(
                "/register",
                json={
                    "client_name": "Legit Client",
                    "redirect_uris": [GEMINI_REDIRECT_URI],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert reg.status_code == 201
            client_id = reg.json()["client_id"]

            verifier = "adv_verifier_" + ("z" * 50)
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
            real_csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_html).group(1)

            bad_csrf_resp = await client.post(
                "/login",
                data={"req": req_id, "csrf_token": "forged_csrf_token", "password": pw, "decision": "approve"},
            )
            assert bad_csrf_resp.status_code in (400, 403)

            # 3. Legitimate login yields auth code; replaying that code a second time must fail
            cb = await client.post(
                "/login",
                data={"req": req_id, "csrf_token": real_csrf, "password": pw, "decision": "approve"},
            )
            code = parse_qs(urlparse(cb.headers["location"]).query)["code"][0]

            tok1 = await client.post(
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
            assert tok1.status_code == 200

            tok2_replay = await client.post(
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
            assert tok2_replay.status_code == 400


@pytest.mark.asyncio
async def test_adversarial_safe_cmd_output_redacts_secrets(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    leaked_tok = "ghp_1234567890abcdefghijklmnopQRSTUV"
    pw = "AdvRedactCmd#2027"
    cfg = AppConfig(
        server=ServerConfig(public_base_url=PUBLIC_BASE, allowed_hosts=["pc-e2e.tailnet.ts.net"]),
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            audit_log_path=str(tmp_path / "data" / "audit.jsonl"),
            auth_db_path=str(tmp_path / "data" / "oauth.db"),
        ),
        auth=AuthConfig(password_hash=hash_password(pw, n=1 << 14)),
        roots=[RootConfig(id="workspace", path=str(ws), mode="rw")],
        features=FeatureFlags(enable_tier3_safe_cmd=True),
        safe_commands=SafeCommandsConfig(
            presets={
                "emit_tok": CommandPreset(
                    argv=[sys.executable, "-c", f"print('{leaked_tok}')"],
                    allowed_roots=["workspace"],
                    allow_rel_path_arg=False,
                )
            }
        ),
    )
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("198.51.100.32", 50032))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            token = await _obtain_access_token(client, pw)
            res = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "run_safe_command", "arguments": {"preset_name": "emit_tok", "root_id": "workspace"}},
                )
            )
            assert res["ok"] is True
            assert leaked_tok not in res["stdout"]
            assert "[REDACTED:GITHUB_TOKEN]" in res["stdout"]
