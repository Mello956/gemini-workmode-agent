"""Unit and MCP integration tests for read-side secret scanning, redaction, and owner allowlists."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from test_mcp_tools import (
    PUBLIC_BASE,
    _extract_tool_json,
    _mcp_call,
    _obtain_access_token,
)

from remote_mcp.config import (
    AppConfig,
    AuthConfig,
    RootConfig,
    SecurityConfig,
    ServerConfig,
    StorageConfig,
    hash_password,
)
from remote_mcp.security.secret_scanner import (
    build_secret_block_payload,
    is_path_secret_scan_allowlisted,
    redact_line_secrets,
    scan_lines_for_secrets,
)
from remote_mcp.server import create_app


def test_secret_scanner_detects_rules_and_respects_inline_ignore() -> None:
    lines = [
        (1, "normal_var = 'hello'"),
        (2, "GH_TOKEN = 'ghp_1234567890abcdefghijklmnopQRSTUV'"),
        (3, "DOC_EXAMPLE = 'ghp_1234567890abcdefghijklmnopQRSTUV'  # secret-scan: ignore"),
        (4, "API_KEY = 'example_placeholder_value_123456'"),
        (5, "-----BEGIN RSA PRIVATE KEY-----"),
    ]
    findings = scan_lines_for_secrets(lines)
    assert [(f.line, f.rule) for f in findings] == [
        (2, "GITHUB_TOKEN"),
        (5, "PEM_PRIVATE_KEY"),
    ]

    payload = build_secret_block_payload("code", "src/secrets.py", findings)
    assert payload["error"] == "SECRET_DETECTED"
    assert "line 2 (GITHUB_TOKEN)" in str(payload["message"])
    assert "ghp_1234567890" not in str(payload)
    assert len(payload["alternatives"]) >= 3


def test_secret_scanner_redaction_and_allowlist() -> None:
    raw = "token = 'ghp_1234567890abcdefghijklmnopQRSTUV'"
    redacted, findings = redact_line_secrets(7, raw)
    assert "ghp_1234567890" not in redacted
    assert "[REDACTED:GITHUB_TOKEN]" in redacted
    assert len(findings) == 1 and findings[0].line == 7

    assert is_path_secret_scan_allowlisted("code", "docs/examples.py", ["docs/*.py"]) is True
    assert is_path_secret_scan_allowlisted("code", "src/secrets.py", ["code:src/secrets.py"]) is True
    assert is_path_secret_scan_allowlisted("workspace", "src/secrets.py", ["code:src/secrets.py"]) is False


@pytest.mark.asyncio
async def test_mcp_read_file_and_search_text_secret_scanning(tmp_path: Path) -> None:
    code_ws = tmp_path / "code_ws"
    (code_ws / "src").mkdir(parents=True)
    secret_val = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz012345"
    (code_ws / "src" / "secrets.py").write_text(
        f"# config module\nAPI = '{secret_val}'\nSAFE = 'ok'\n",
        encoding="utf-8",
    )
    (code_ws / "src" / "allowed_demo.py").write_text(
        f"DEMO = '{secret_val}'\n",
        encoding="utf-8",
    )

    pw = "SecretScanPass#2027"
    cfg = AppConfig(
        server=ServerConfig(public_base_url=PUBLIC_BASE, allowed_hosts=["pc-e2e.tailnet.ts.net"]),
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            audit_log_path=str(tmp_path / "data" / "audit.jsonl"),
            auth_db_path=str(tmp_path / "data" / "oauth.db"),
        ),
        auth=AuthConfig(password_hash=hash_password(pw)),
        roots=[RootConfig(id="code", path=str(code_ws), mode="rw", allow_code_write=True)],
        security=SecurityConfig(secret_scan_allowlist=["src/allowed_demo.py"]),
    )
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("198.51.100.10", 50010))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            token = await _obtain_access_token(client, pw)

            # 1. Default read_file blocks and returns actionable details without raw secret
            blocked = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "read_file", "arguments": {"root_id": "code", "rel_path": "src/secrets.py"}},
                )
            )
            assert blocked["error"] == "SECRET_DETECTED"
            assert blocked["findings"][0]["line"] == 2
            assert blocked["findings"][0]["rule"] == "GITHUB_TOKEN"
            assert secret_val not in str(blocked)
            assert any("redact_secrets=True" in alt for alt in blocked["alternatives"])

            # 2. Safe redacted read returns content with secret replaced by [REDACTED:...]
            redacted = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "read_file",
                        "arguments": {"root_id": "code", "rel_path": "src/secrets.py", "redact_secrets": True},
                    },
                )
            )
            assert redacted["secrets_redacted"] is True
            assert secret_val not in redacted["content"]
            assert "[REDACTED:GITHUB_TOKEN]" in redacted["content"]

            # 3. Host-owner allowlisted file is readable normally
            allowed = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "read_file", "arguments": {"root_id": "code", "rel_path": "src/allowed_demo.py"}},
                )
            )
            assert secret_val in allowed["content"]

            # 4. search_text redacts secret snippets in non-allowlisted files
            srch = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {"name": "search_text", "arguments": {"root_id": "code", "query": "API ="}},
                )
            )
            assert len(srch["matches"]) == 1
            assert secret_val not in srch["matches"][0]["text"]
            assert "[REDACTED:GITHUB_TOKEN]" in srch["matches"][0]["text"]

            # 5. Blind search oracle prevention: querying secret prefix must NOT reveal a match
            blind = _extract_tool_json(
                await _mcp_call(
                    client,
                    token,
                    "tools/call",
                    {
                        "name": "search_text",
                        "arguments": {"root_id": "code", "rel_path": "src/secrets.py", "query": "ghp_AbCd"},
                    },
                )
            )
            assert blind["matches"] == []


def test_secret_scanner_strong_password_uri_and_jwt() -> None:
    strong_pw_line = 'DB_PASSWORD = "Str0ng!@#$%^&*?Pass"'
    uri_line = "DATABASE_URL = 'postgres://admin:S3cr3t!Pass@db.internal:5432/app'"
    jwt_line = (
        "AUTH = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'"
    )

    findings = scan_lines_for_secrets([(1, strong_pw_line), (2, uri_line), (3, jwt_line)])
    rules = {(f.line, f.rule) for f in findings}
    assert (1, "GENERIC_SECRET_ASSIGNMENT") in rules
    assert (2, "CONNECTION_URI_SECRET") in rules
    assert (3, "JWT_TOKEN") in rules

    red_pw, _ = redact_line_secrets(1, strong_pw_line)
    assert "Str0ng!@#$%^&*?Pass" not in red_pw
    assert "[REDACTED:GENERIC_SECRET_ASSIGNMENT]" in red_pw

    red_uri, _ = redact_line_secrets(2, uri_line)
    assert "S3cr3t!Pass" not in red_uri
    assert "[REDACTED:CONNECTION_URI_SECRET]" in red_uri

    red_jwt, _ = redact_line_secrets(3, jwt_line)
    assert "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" not in red_jwt
    assert "[REDACTED:JWT_TOKEN]" in red_jwt
