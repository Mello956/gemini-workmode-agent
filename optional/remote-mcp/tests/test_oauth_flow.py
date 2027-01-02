"""End-to-end OAuth 2.1 + PKCE + RFC 9728 + DCR + Refresh Family Revocation + R2-H2/R2-H3/R2-M6 tests."""

from __future__ import annotations

import base64
import hashlib
import re
import sqlite3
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
    verify_password,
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
    max_pending_auth: int = 100,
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
            max_pending_auth=max_pending_auth,
        ),
        roots=[RootConfig(id="workspace", path=str(ws), mode="rw")],
    )


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    assert m is not None, "CSRF hidden input not found in /login HTML"
    return m.group(1)


def test_password_length_bounds_and_verify_guard() -> None:
    with pytest.raises(ValueError, match="at least 12"):
        hash_password("short12345")
    with pytest.raises(ValueError, match="not exceed 256"):
        hash_password("A" * 257)
    h = hash_password("LongEnoughPass#2026")
    assert h.startswith("scrypt$131072$")
    assert verify_password("A" * 300, h) is False


def test_sqlite_legacy_migration_and_ever_authorized_protection(tmp_path: Path) -> None:
    """R2-H3: Old DB migrates cleanly and ever_authorized clients survive revoke_all + purge_expired."""
    db_path = tmp_path / "legacy_oauth.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE oauth_clients (
            client_id TEXT PRIMARY KEY,
            client_json TEXT NOT NULL,
            created_at REAL NOT NULL
        );
        CREATE TABLE pending_auth (
            request_id TEXT PRIMARY KEY,
            csrf_token TEXT NOT NULL,
            client_id TEXT NOT NULL,
            client_name TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            redirect_uri_explicit INTEGER NOT NULL,
            state TEXT,
            scopes_json TEXT NOT NULL,
            code_challenge TEXT NOT NULL,
            resource TEXT,
            expires_at REAL NOT NULL
        );
        CREATE TABLE access_tokens (
            token_hash TEXT PRIMARY KEY,
            family_id TEXT NOT NULL,
            client_id TEXT NOT NULL,
            scopes_json TEXT NOT NULL,
            resource TEXT,
            subject TEXT NOT NULL,
            expires_at INTEGER
        );
        """
    )
    conn.execute("INSERT INTO oauth_clients VALUES ('bound-client', '{\"client_id\":\"bound-client\"}', 100.0)")
    conn.execute("INSERT INTO oauth_clients VALUES ('unused-client', '{\"client_id\":\"unused-client\"}', 100.0)")
    conn.execute("INSERT INTO access_tokens VALUES ('h1', 'f1', 'bound-client', '[\"mcp:tools\"]', NULL, 'owner', 9999999999)")
    conn.commit()
    conn.close()

    store = OAuthStore(db_path)
    # Revoke all tokens, then purge far into the future
    store.revoke_all_tokens()
    store.purge_expired(now=time.time() + 100000.0, unused_client_ttl=60)

    # Bound client MUST survive; never-authorized client MUST be purged
    assert store.get_client("bound-client") is not None
    assert store.get_client("unused-client") is None


@pytest.mark.asyncio
async def test_oauth_full_lifecycle_csp_xff_req_invalidation_and_refresh_family(tmp_path: Path) -> None:
    cfg = _build_config(tmp_path, max_failures=2)
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("203.0.113.10", 54321))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            h = await client.get("/healthz")
            assert h.status_code == 200
            assert h.json() == {"status": "ok"}

            # R2-M6: Reject redirect_uri host/path prefix spoofing WITHOUT consuming DCR quota
            for spoof in (
                "https://evil.attacker.example/steal",
                "https://oauth-redirect.googleusercontent.com/r-evil/abc",
                "https://vertexaisearch.cloud.google.com.evil.com/oauth-redirect",
            ):
                bad_reg = await client.post(
                    "/register",
                    json={
                        "client_name": "Spoof",
                        "redirect_uris": [spoof],
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                        "token_endpoint_auth_method": "none",
                    },
                )
                assert bad_reg.status_code == 400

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
            req_id = parse_qs(urlparse(auth_resp.headers["location"]).query)["req"][0]

            login_page = await client.get("/login", params={"req": req_id})
            assert login_page.status_code == 200
            assert GEMINI_REDIRECT_URI in login_page.text
            assert client_id in login_page.text
            assert "form-action" not in login_page.headers.get("content-security-policy", "")
            csrf = _extract_csrf(login_page.text)

            # Spoofing X-Forwarded-For cannot bypass lockout, AND req_id is invalidated after 2 failures (R2-H2)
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

        # Even from a fresh IP, the exhausted req_id was invalidated (400) (R2-H2)
        owner_transport = httpx.ASGITransport(app=app, client=("198.51.100.5", 54322))
        async with httpx.AsyncClient(transport=owner_transport, base_url=PUBLIC_BASE, follow_redirects=False) as owner:
            dead_req = await owner.post(
                "/login",
                data={"req": req_id, "csrf_token": csrf, "password": "MyStrongPass#2026", "decision": "approve"},
            )
            assert dead_req.status_code == 400

            # Owner starts a fresh /authorize and logs in cleanly (not locked out by attacker IP)
            auth2 = await owner.get(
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
            req2 = parse_qs(urlparse(auth2.headers["location"]).query)["req"][0]
            csrf2 = _extract_csrf((await owner.get("/login", params={"req": req2})).text)
            ok_login = await owner.post(
                "/login",
                data={"req": req2, "csrf_token": csrf2, "password": "MyStrongPass#2026", "decision": "approve"},
            )
            assert ok_login.status_code == 302
            cb_params = parse_qs(urlparse(ok_login.headers["location"]).query)
            code = cb_params["code"][0]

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
            refresh_token_1 = good_tok.json()["refresh_token"]

            # Rotate refresh token -> obtain pair #2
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

            # M3: Replaying old refresh_token_1 revokes ENTIRE family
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
async def test_totp_2fa_replay_dcr_rate_and_pending_cap(tmp_path: Path) -> None:
    secret = generate_totp_secret()
    cfg = _build_config(tmp_path, totp_secret=secret, max_failures=5, dcr_rate_limit=2, max_pending_auth=5)
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("198.51.100.8", 44444))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            # Invalid DCR does NOT consume rate budget (R2-M6)
            for _ in range(3):
                bad = await client.post(
                    "/register",
                    json={
                        "client_name": "Bad",
                        "redirect_uris": ["https://evil.example/cb"],
                        "grant_types": ["authorization_code"],
                        "response_types": ["code"],
                        "token_endpoint_auth_method": "none",
                    },
                )
                assert bad.status_code == 400

            # 2 valid DCRs succeed, 3rd hits rate limit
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

            # Reusing same TOTP code in same window is blocked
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

            # R2-M6: pending_auth row cap (max_pending_auth=5; 1 already live from auth2, 4 more ok, 6th rejected)
            for _ in range(4):
                a_ok = await client.get(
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
                assert a_ok.status_code == 302

            a_cap = await client.get(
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
            # AuthorizeError redirects with error=temporarily_unavailable or returns 4xx/5xx
            if a_cap.status_code == 302:
                assert "temporarily_unavailable" in a_cap.headers["location"]
            else:
                assert a_cap.status_code >= 400


@pytest.mark.asyncio
async def test_loopback_peer_no_global_self_lockout_and_ignores_spoofed_xff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import remote_mcp.auth.login_ui as login_ui_mod

    async def _fast_sleep(_seconds: float) -> None:
        return None

    monkeypatch.setattr(login_ui_mod.anyio, "sleep", _fast_sleep)

    cfg = _build_config(tmp_path, max_failures=2)
    assert cfg.server.trusted_proxy_mode == "none"
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 55001))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            reg = await client.post(
                "/register",
                json={
                    "client_name": "Loopback Client",
                    "redirect_uris": [GEMINI_REDIRECT_URI],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert reg.status_code == 201
            client_id = reg.json()["client_id"]
            _, challenge = _pkce_pair()

            # Attacker sends wrong password twice with spoofed X-Forwarded-For headers
            a1 = await client.get(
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
            req1 = parse_qs(urlparse(a1.headers["location"]).query)["req"][0]
            csrf1 = _extract_csrf((await client.get("/login", params={"req": req1})).text)

            r_fail1 = await client.post(
                "/login",
                data={"req": req1, "csrf_token": csrf1, "password": "wrong-password-1", "decision": "approve"},
                headers={"X-Forwarded-For": "198.51.100.1"},
            )
            assert r_fail1.status_code == 403

            r_fail2 = await client.post(
                "/login",
                data={"req": req1, "csrf_token": csrf1, "password": "wrong-password-2", "decision": "approve"},
                headers={"X-Forwarded-For": "198.51.100.2"},
            )
            # Only req1 is invalidated (403, NOT global loopback 429 lockout)
            assert r_fail2.status_code == 403

            # Owner starts a fresh /authorize + /login from loopback and succeeds
            a2 = await client.get(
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
            req2 = parse_qs(urlparse(a2.headers["location"]).query)["req"][0]
            csrf2 = _extract_csrf((await client.get("/login", params={"req": req2})).text)
            r_ok = await client.post(
                "/login",
                data={"req": req2, "csrf_token": csrf2, "password": "MyStrongPass#2026", "decision": "approve"},
            )
            assert r_ok.status_code == 302


@pytest.mark.asyncio
async def test_cloudflare_trusted_proxy_mode_isolates_cf_connecting_ip(tmp_path: Path) -> None:
    cfg = _build_config(tmp_path, max_failures=2)
    cfg.server.trusted_proxy_mode = "cloudflare"
    app = create_app(cfg)

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 55002))
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_BASE, follow_redirects=False) as client:
            reg = await client.post(
                "/register",
                json={
                    "client_name": "CF Client",
                    "redirect_uris": [GEMINI_REDIRECT_URI],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            assert reg.status_code == 201
            client_id = reg.json()["client_id"]
            _, challenge = _pkce_pair()

            async def _new_req() -> tuple[str, str]:
                ar = await client.get(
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
                rid = parse_qs(urlparse(ar.headers["location"]).query)["req"][0]
                cs = _extract_csrf((await client.get("/login", params={"req": rid})).text)
                return rid, cs

            req_att, csrf_att = await _new_req()
            await client.post(
                "/login",
                data={"req": req_att, "csrf_token": csrf_att, "password": "bad-1", "decision": "approve"},
                headers={"CF-Connecting-IP": "198.51.100.77"},
            )
            r_locked = await client.post(
                "/login",
                data={"req": req_att, "csrf_token": csrf_att, "password": "bad-2", "decision": "approve"},
                headers={"CF-Connecting-IP": "198.51.100.77"},
            )
            assert r_locked.status_code == 429

            # Owner coming from a different CF-Connecting-IP is NOT locked out
            req_owner, csrf_owner = await _new_req()
            r_owner = await client.post(
                "/login",
                data={"req": req_owner, "csrf_token": csrf_owner, "password": "MyStrongPass#2026", "decision": "approve"},
                headers={"CF-Connecting-IP": "203.0.113.42"},
            )
            assert r_owner.status_code == 302
