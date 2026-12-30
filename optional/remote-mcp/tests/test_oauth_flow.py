"""End-to-end OAuth 2.1 + PKCE + RFC 9728 + DCR + Refresh Family Revocation + TOTP Replay + CSP tests."""

from __future__ import annotations

import base64
import hashlib
import re
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from remote_mcp.auth.store import OAuthStore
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


def _build_config(
    tmp_path: Path,
    *,
    totp_secret: str = "",
    max_failures: int = 3,
    allow_dcr: bool = True,
    dcr_rate_limit: int = 15,
) -> AppConfig:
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
            allow_dynamic_registration=allow_dcr,
            dcr_rate_limit_per_hour=dcr_rate_limit,
        ),
        roots=[RootConfig(id="workspace", path=str(ws), mode="rw")],
    )


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    assert m is not None, "CSRF hidden input not found in /login HTML"
    return m.group(1)


def test_password_minimum_length_12_enforced() -> None:
    with pytest.raises(ValueError, match="at least 12"):
        hash_password("short12345")
    h = hash_password("LongEnoughPass#2026")
    assert h.startswith("scrypt$131072$")


@pytest.mark.asyncio
async def test_oauth_full_lifecycle_csp_xff_and_refresh_family_revocation(tmp_path: Path) -> None:
    cfg = _build_config(tmp_path, max_failures=2)
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("203.0.113.10", 54321))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            # 1. Health check exposes status only (no version disclosure)
            h = await client.get("/healthz")
            assert h.status_code == 200
            assert h.json() == {"status": "ok"}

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
            client_id = good_reg.json()["client_id"]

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
            req_id = parse_qs(urlparse(login_url).query)["req"][0]

            # 7. GET /login shows full redirect_uri & client_id (H5) and omits form-action in CSP (M1)
            login_page = await client.get("/login", params={"req": req_id})
            assert login_page.status_code == 200
            assert GEMINI_REDIRECT_URI in login_page.text
            assert client_id in login_page.text
            assert "form-action" not in login_page.headers.get("content-security-policy", "")
            csrf = _extract_csrf(login_page.text)

            # Oversized /login form body rejected with 413
            huge = await client.post("/login", content=("a=" + ("x" * 9000)).encode("utf-8"))
            assert huge.status_code == 413

            # Spoofing X-Forwarded-For cannot bypass per-peer lockout (H6)
            f1 = await client.post(
                "/login",
                data={"req": req_id, "csrf_token": csrf, "password": "wrong1", "decision": "approve"},
                headers={"x-forwarded-for": "1.1.1.1"},
            )
            assert f1.status_code == 403
            f2 = await client.post(
                "/login",
                data={"req": req_id, "csrf_token": csrf, "password": "wrong2", "decision": "approve"},
                headers={"x-forwarded-for": "2.2.2.2"},
            )
            assert f2.status_code == 429

        # Owner from a different real peer IP is NOT locked out by attacker failures (H6)
        owner_transport = httpx.ASGITransport(app=app, client=("198.51.100.5", 54322))
        async with httpx.AsyncClient(transport=owner_transport, base_url=PUBLIC_BASE, follow_redirects=False) as owner:
            ok_login = await owner.post(
                "/login",
                data={"req": req_id, "csrf_token": csrf, "password": "MyStrongPass#2026", "decision": "approve"},
            )
            assert ok_login.status_code == 302
            cb_url = ok_login.headers["location"]
            assert cb_url.startswith(GEMINI_REDIRECT_URI)
            cb_params = parse_qs(urlparse(cb_url).query)
            assert cb_params["state"][0] == "state-xyz"
            code = cb_params["code"][0]

            # 8. Exchange code with correct PKCE verifier
            good_tok = await owner.post(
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
            refresh_token_1 = tok_data["refresh_token"]

            # 9. Rotate refresh token -> obtain pair #2
            ref_resp = await owner.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token_1,
                    "client_id": client_id,
                },
            )
            assert ref_resp.status_code == 200
            access_token_2 = ref_resp.json()["access_token"]
            refresh_token_2 = ref_resp.json()["refresh_token"]

            # 10. M3: Replaying old refresh_token_1 revokes ENTIRE family (including access_token_2 & refresh_token_2!)
            replay_old = await owner.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token_1,
                    "client_id": client_id,
                },
            )
            assert replay_old.status_code == 400

            after_family_revoke = await owner.post(
                "/mcp",
                headers={"Authorization": f"Bearer {access_token_2}"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
            assert after_family_revoke.status_code == 401

            ref2_revoked = await owner.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_token_2,
                    "client_id": client_id,
                },
            )
            assert ref2_revoked.status_code == 400


@pytest.mark.asyncio
async def test_totp_2fa_replay_blocked_and_dcr_rate_limited(tmp_path: Path) -> None:
    secret = generate_totp_secret()
    cfg = _build_config(tmp_path, totp_secret=secret, max_failures=5, dcr_rate_limit=2)
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("198.51.100.8", 44444))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            # DCR succeeds twice, 3rd hits rate limit (H5)
            for idx in range(2):
                r = await client.post(
                    "/register",
                    json={
                        "client_name": f"Gemini {idx}",
                        "redirect_uris": [GEMINI_REDIRECT_URI],
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                        "token_endpoint_auth_method": "none",
                    },
                )
                assert r.status_code == 201
                client_id = r.json()["client_id"]

            r3 = await client.post(
                "/register",
                json={
                    "client_name": "Gemini Rate Limited",
                    "redirect_uris": [GEMINI_REDIRECT_URI],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert r3.status_code == 400

            _, challenge = _pkce_pair()
            valid_code = _totp_at(secret, int(time.time()) // 30)

            # First login with current valid TOTP succeeds
            auth1 = await client.get(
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
            req1 = parse_qs(urlparse(auth1.headers["location"]).query)["req"][0]
            csrf1 = _extract_csrf((await client.get("/login", params={"req": req1})).text)
            ok1 = await client.post(
                "/login",
                data={
                    "req": req1,
                    "csrf_token": csrf1,
                    "password": "MyStrongPass#2026",
                    "totp_code": valid_code,
                    "decision": "approve",
                },
            )
            assert ok1.status_code == 302

            # Second login reusing the SAME TOTP code in the same 30s window is blocked (H6 replay protection)
            auth2 = await client.get(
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
            req2 = parse_qs(urlparse(auth2.headers["location"]).query)["req"][0]
            csrf2 = _extract_csrf((await client.get("/login", params={"req": req2})).text)
            replay_totp = await client.post(
                "/login",
                data={
                    "req": req2,
                    "csrf_token": csrf2,
                    "password": "MyStrongPass#2026",
                    "totp_code": valid_code,
                    "decision": "approve",
                },
            )
            assert replay_totp.status_code == 403

            # Verify revoke_all_tokens wipes auth codes & pending requests cleanly (M3)
            store = OAuthStore(cfg.storage.resolved_auth_db_path())
            counts = store.revoke_all_tokens()
            assert counts["auth_codes"] >= 1
