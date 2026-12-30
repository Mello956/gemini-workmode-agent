"""End-to-end OAuth 2.1 + PKCE + RFC 9728 + DCR + Refresh Rotation + Brute-Force Lockout tests."""

from __future__ import annotations

import base64
import hashlib
import re
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from remote_mcp.config import (
    AppConfig,
    AuthConfig,
    RootConfig,
    ServerConfig,
    StorageConfig,
    _totp_at,
    generate_totp_secret,
    hash_password,
)
from remote_mcp.server import create_app

GEMINI_REDIRECT_URI = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test123"
PUBLIC_BASE = "https://pc-demo.tailnet.ts.net"


def _pkce_pair() -> tuple[str, str]:
    verifier = "v" * 64 + "0123456789abcdef"
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def _build_config(tmp_path: Path, *, totp_secret: str = "", max_failures: int = 3) -> AppConfig:
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    return AppConfig(
        server=ServerConfig(
            host="127.0.0.1",
            port=8787,
            public_base_url=PUBLIC_BASE,
            mcp_path="/mcp",
            allowed_hosts=["pc-demo.tailnet.ts.net"],
        ),
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            audit_log_path=str(tmp_path / "data" / "audit.jsonl"),
            auth_db_path=str(tmp_path / "data" / "oauth.db"),
        ),
        auth=AuthConfig(
            password_hash=hash_password("MyStrongPass#2026"),
            totp_enabled=bool(totp_secret),
            totp_secret=totp_secret,
            max_login_failures=max_failures,
            lockout_seconds=120,
        ),
        roots=[RootConfig(id="workspace", path=str(ws), mode="rw")],
    )


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    assert m is not None, "CSRF hidden input not found in /login HTML"
    return m.group(1)


@pytest.mark.asyncio
async def test_oauth_full_lifecycle_and_security_guards(tmp_path: Path) -> None:
    cfg = _build_config(tmp_path, max_failures=2)
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            # 1. Health check
            h = await client.get("/healthz")
            assert h.status_code == 200
            assert h.json()["status"] == "ok"

            # 2. Metadata discovery (RFC 8414 & RFC 9728)
            as_meta = await client.get("/.well-known/oauth-authorization-server")
            assert as_meta.status_code == 200
            as_json = as_meta.json()
            assert "S256" in as_json["code_challenge_methods_supported"]
            assert as_json["registration_endpoint"] == f"{PUBLIC_BASE}/register"

            pr_meta = await client.get("/.well-known/oauth-protected-resource/mcp")
            assert pr_meta.status_code == 200
            assert pr_meta.json()["resource"] == f"{PUBLIC_BASE}/mcp"

            pr_root = await client.get("/.well-known/oauth-protected-resource")
            assert pr_root.status_code == 200

            # 3. Unauthenticated /mcp returns 401 with WWW-Authenticate challenge
            unauth = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            assert unauth.status_code == 401
            assert "resource_metadata" in unauth.headers.get("www-authenticate", "")

            # 4. DCR rejects untrusted redirect_uri
            bad_reg = await client.post(
                "/register",
                json={
                    "client_name": "EvilApp",
                    "redirect_uris": ["https://evil.attacker.example/steal"],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert bad_reg.status_code == 400

            # 5. DCR accepts official Gemini redirect_uri
            good_reg = await client.post(
                "/register",
                json={
                    "client_name": "Gemini Custom Connector",
                    "redirect_uris": [GEMINI_REDIRECT_URI],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert good_reg.status_code == 201
            reg_data = good_reg.json()
            client_id = reg_data["client_id"]

            # 6. Start /authorize with PKCE S256
            verifier, challenge = _pkce_pair()
            auth_resp = await client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": GEMINI_REDIRECT_URI,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "state-xyz",
                    "scope": "mcp:tools",
                    "resource": f"{PUBLIC_BASE}/mcp",
                },
            )
            assert auth_resp.status_code == 302
            login_url = auth_resp.headers["location"]
            assert login_url.startswith(f"{PUBLIC_BASE}/login?req=")
            req_id = parse_qs(urlparse(login_url).query)["req"][0]

            # 7. GET /login and test brute-force lockout (max_failures=2)
            login_page = await client.get("/login", params={"req": req_id})
            assert login_page.status_code == 200
            csrf = _extract_csrf(login_page.text)

            # Wrong CSRF rejected
            bad_csrf = await client.post(
                "/login",
                data={"req": req_id, "csrf_token": "wrong", "password": "MyStrongPass#2026", "decision": "approve"},
            )
            assert bad_csrf.status_code == 403

            # Wrong password x2 triggers lockout (429)
            f1 = await client.post(
                "/login",
                data={"req": req_id, "csrf_token": csrf, "password": "wrong1", "decision": "approve"},
                headers={"x-forwarded-for": "203.0.113.10"},
            )
            assert f1.status_code == 403
            f2 = await client.post(
                "/login",
                data={"req": req_id, "csrf_token": csrf, "password": "wrong2", "decision": "approve"},
                headers={"x-forwarded-for": "203.0.113.10"},
            )
            assert f2.status_code == 429

            # Even valid password from locked IP stays locked (429)
            f3 = await client.post(
                "/login",
                data={"req": req_id, "csrf_token": csrf, "password": "MyStrongPass#2026", "decision": "approve"},
                headers={"x-forwarded-for": "203.0.113.10"},
            )
            assert f3.status_code == 429

            # Valid password from a non-locked client IP succeeds
            ok_login = await client.post(
                "/login",
                data={"req": req_id, "csrf_token": csrf, "password": "MyStrongPass#2026", "decision": "approve"},
                headers={"x-forwarded-for": "198.51.100.5"},
            )
            assert ok_login.status_code == 302
            cb_url = ok_login.headers["location"]
            assert cb_url.startswith(GEMINI_REDIRECT_URI)
            cb_params = parse_qs(urlparse(cb_url).query)
            assert cb_params["state"][0] == "state-xyz"
            code = cb_params["code"][0]

            # 8. Exchange code with WRONG PKCE verifier fails
            bad_tok = await client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": GEMINI_REDIRECT_URI,
                    "client_id": client_id,
                    "code_verifier": "wrong_verifier_" + ("x" * 40),
                },
            )
            assert bad_tok.status_code == 400

            # 9. Exchange code with CORRECT PKCE verifier succeeds
            good_tok = await client.post(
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
            assert good_tok.status_code == 200
            tok_data = good_tok.json()
            access_token = tok_data["access_token"]
            refresh_token = tok_data["refresh_token"]

            # 10. Replaying the same authorization code fails
            replay = await client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": GEMINI_REDIRECT_URI,
                    "client_id": client_id,
                    "code_verifier": verifier,
                },
            )
            assert replay.status_code == 400

            # 11. Refresh token rotates and invalidates old refresh token
            ref_resp = await client.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": client_id,
                },
            )
            assert ref_resp.status_code == 200
            new_tok = ref_resp.json()
            assert new_tok["access_token"] != access_token
            assert new_tok["refresh_token"] != refresh_token

            old_ref_replay = await client.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token,
                    "client_id": client_id,
                },
            )
            assert old_ref_replay.status_code == 400

            # 12. Revoke token immediately invalidates bearer access
            rev = await client.post(
                "/revoke",
                data={"token": new_tok["access_token"], "client_id": client_id},
            )
            assert rev.status_code == 200

            after_rev = await client.post(
                "/mcp",
                headers={"Authorization": f"Bearer {new_tok['access_token']}"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
            assert after_rev.status_code == 401


@pytest.mark.asyncio
async def test_totp_2fa_login_enforcement(tmp_path: Path) -> None:
    secret = generate_totp_secret()
    cfg = _build_config(tmp_path, totp_secret=secret, max_failures=5)
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            reg = await client.post(
                "/register",
                json={
                    "client_name": "Gemini TOTP Test",
                    "redirect_uris": [GEMINI_REDIRECT_URI],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            client_id = reg.json()["client_id"]
            _, challenge = _pkce_pair()
            auth_resp = await client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": GEMINI_REDIRECT_URI,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "scope": "mcp:tools",
                },
            )
            req_id = parse_qs(urlparse(auth_resp.headers["location"]).query)["req"][0]
            csrf = _extract_csrf((await client.get("/login", params={"req": req_id})).text)

            # Missing/wrong TOTP rejected even with correct master password
            bad_totp = await client.post(
                "/login",
                data={
                    "req": req_id,
                    "csrf_token": csrf,
                    "password": "MyStrongPass#2026",
                    "totp_code": "000000",
                    "decision": "approve",
                },
            )
            assert bad_totp.status_code == 403

            # Valid current TOTP succeeds
            valid_code = _totp_at(secret, int(time.time()) // 30)
            ok_totp = await client.post(
                "/login",
                data={
                    "req": req_id,
                    "csrf_token": csrf,
                    "password": "MyStrongPass#2026",
                    "totp_code": valid_code,
                    "decision": "approve",
                },
            )
            assert ok_totp.status_code == 302
            assert "code=" in ok_totp.headers["location"]
