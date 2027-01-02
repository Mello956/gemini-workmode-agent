"""Local zero-dependency HTML authorization page (/login) with CSRF, serialized scrypt, TOTP replay guard, and lockout.

Hardening:
- Serializes password/TOTP verification and failure-counter updates under `anyio.Lock()` so concurrent
  requests cannot exhaust memory (128 MiB per scrypt N=2^17) or race past lockout thresholds (R2-H2).
- Invalidates a single `req_id` once its own failure count reaches `max_login_failures` (R2-H2).
- Omits `form-action` from CSP so Chromium allows post-auth 302 redirects to Google's callback URL (M1).
- Displays full `redirect_uri` and `client_id` so the owner can verify the binding request (H5).
- Uses `request.client.host` (never raw spoofable X-Forwarded-For) and enforces max POST body size (8 KiB).
"""

from __future__ import annotations

import hmac
import html
import ipaddress
from urllib.parse import parse_qs

import anyio
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from remote_mcp.auth.provider import LocalOAuthProvider
from remote_mcp.auth.store import PendingAuthRequest
from remote_mcp.config import ServerConfig, verify_password, verify_totp_step

MAX_LOGIN_FORM_BYTES = 8192
LOOPBACK_PEERS = frozenset({"127.0.0.1", "::1", "localhost", "unknown"})

SECURITY_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Pragma": "no-cache",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    # Omit form-action so Chrome permits 302 redirect from POST /login to Google's OAuth callback URL
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
}


def _client_bucket(request: Request, server_cfg: ServerConfig | None = None) -> str:
    """Resolve client IP bucket according to configured trusted_proxy_mode."""
    peer = (request.client.host if request.client and request.client.host else "unknown").strip()
    mode = server_cfg.trusted_proxy_mode if server_cfg is not None else "none"
    if mode == "cloudflare" and peer in ("127.0.0.1", "::1"):
        cf_ip = (request.headers.get("cf-connecting-ip") or "").strip()
        if cf_ip:
            try:
                parsed_ip = ipaddress.ip_address(cf_ip)
                return f"ip:{parsed_ip}"
            except ValueError:
                pass
    return f"ip:{peer}"


def _is_loopback_bucket(bucket: str) -> bool:
    peer = bucket[3:].lower() if bucket.startswith("ip:") else bucket.lower()
    return peer in LOOPBACK_PEERS


def _render_login_html(
    pending: PendingAuthRequest,
    *,
    totp_enabled: bool,
    error_message: str = "",
) -> str:
    client_name = html.escape(pending.client_name)
    client_id = html.escape(pending.client_id)
    full_redirect_uri = html.escape(pending.redirect_uri)
    scopes_text = html.escape(", ".join(pending.scopes))
    req_id = html.escape(pending.request_id)
    csrf = html.escape(pending.csrf_token)

    error_block = (
        f'<div class="err" role="alert">{html.escape(error_message)}</div>'
        if error_message
        else ""
    )
    totp_field = (
        """
        <label for="totp_code">Authenticator 6-Digit Code (TOTP)</label>
        <input id="totp_code" name="totp_code" type="text" inputmode="numeric"
               pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required />
        """
        if totp_enabled
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize Remote MCP</title>
  <style>
    body {{
      margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif;
      background: #0f172a; color: #e2e8f0; display: flex; min-height: 100vh;
      align-items: center; justify-content: center; padding: 16px;
    }}
    .card {{
      width: 100%; max-width: 460px; background: #1e293b; border: 1px solid #334155;
      border-radius: 14px; padding: 24px; box-shadow: 0 20px 50px rgba(0,0,0,0.45);
    }}
    h1 {{ margin: 0 0 8px; font-size: 20px; color: #f8fafc; }}
    p.sub {{ margin: 0 0 14px; font-size: 13px; color: #94a3b8; line-height: 1.5; }}
    .warn {{
      background: #422006; border: 1px solid #d97706; color: #fde68a;
      border-radius: 8px; padding: 10px 12px; font-size: 12px; margin-bottom: 14px; line-height: 1.5;
    }}
    .meta {{
      background: #0f172a; border: 1px solid #334155; border-radius: 10px;
      padding: 12px; font-size: 12px; margin-bottom: 16px;
    }}
    .meta div {{ margin: 6px 0; word-break: break-all; }}
    .meta span {{ color: #94a3b8; }}
    .meta code {{ color: #93c5fd; font-family: ui-monospace, Consolas, monospace; }}
    label {{ display: block; font-size: 13px; margin: 12px 0 6px; color: #cbd5e1; }}
    input[type="password"], input[type="text"] {{
      width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px;
      border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 15px;
    }}
    .err {{
      background: #450a0a; border: 1px solid #dc2626; color: #fecaca;
      border-radius: 8px; padding: 10px 12px; font-size: 13px; margin-bottom: 14px;
    }}
    .actions {{ display: flex; gap: 10px; margin-top: 20px; }}
    button {{
      flex: 1; padding: 10px 14px; border-radius: 8px; border: 0; font-size: 14px;
      font-weight: 600; cursor: pointer;
    }}
    button.approve {{ background: #2563eb; color: #ffffff; }}
    button.deny {{ background: #334155; color: #e2e8f0; }}
  </style>
</head>
<body>
  <main class="card">
    <h1>家里电脑 MCP 服务授权确认</h1>
    <p class="sub"><strong>说明：这是你家里电脑上的本地 MCP 服务授权页，不是 Google 登录页。</strong>请仅批准你本人刚刚在 Gemini 连接器设置页中主动发起的绑定请求。</p>
    <div class="warn">安全核对：请确认下方完整回调地址与 Client ID 属于你自己的连接器；如果不是你本人刚刚点开的，请立即点击“拒绝”。</div>
    <section class="meta">
      <div><span>客户端名称：</span>{client_name}</div>
      <div><span>Client ID：</span><code>{client_id}</code></div>
      <div><span>完整回调地址：</span><code>{full_redirect_uri}</code></div>
      <div><span>权限范围：</span>{scopes_text}</div>
    </section>
    {error_block}
    <form method="post" action="/login">
      <input type="hidden" name="req" value="{req_id}" />
      <input type="hidden" name="csrf_token" value="{csrf}" />
      <label for="password">本机主密码 (Master Password)</label>
      <input id="password" name="password" type="password" autocomplete="current-password" autofocus />
      {totp_field}
      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny">拒绝</button>
        <button class="approve" type="submit" name="decision" value="approve">批准授权</button>
      </div>
    </form>
  </main>
</body>
</html>"""


def _render_error_page(title: str, message: str, status_code: int = 400) -> HTMLResponse:
    body = f"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8" /><title>{html.escape(title)}</title>
<style>body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:40px;}}
.box{{max-width:460px;margin:0 auto;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px;}}
</style></head><body><div class="box"><h2>{html.escape(title)}</h2><p>{html.escape(message)}</p></div></body></html>"""
    return HTMLResponse(content=body, status_code=status_code, headers=SECURITY_HEADERS)


def build_login_handlers(provider: LocalOAuthProvider):
    """Create Starlette GET/POST /login endpoint handler bound to provider."""
    auth_lock = anyio.Lock()
    loopback_failures = 0

    async def login_endpoint(request: Request) -> Response:
        nonlocal loopback_failures
        auth_cfg = provider.config.auth
        server_cfg = provider.config.server
        store = provider.store
        audit = provider.audit

        if not auth_cfg.password_hash:
            return _render_error_page(
                "尚未初始化主密码",
                "请先运行 setup-remote.ps1 设置本机主密码后再启动远程服务。",
                status_code=503,
            )

        if request.method == "GET":
            req_id = request.query_params.get("req", "").strip()
            if not req_id:
                return _render_error_page("无效请求", "缺少授权请求编号。", status_code=400)
            pending = store.get_pending_auth(req_id)
            if pending is None:
                return _render_error_page("授权请求已过期", "请返回 Gemini 客户端重新发起连接器授权。", status_code=400)
            return HTMLResponse(
                _render_login_html(pending, totp_enabled=auth_cfg.totp_enabled),
                status_code=200,
                headers=SECURITY_HEADERS,
            )

        # POST /login with strict body size limit
        raw_body = await request.body()
        if len(raw_body) > MAX_LOGIN_FORM_BYTES:
            return _render_error_page("请求体过大", "表单内容超过安全限制。", status_code=413)

        parsed_form = parse_qs(raw_body.decode("utf-8", errors="replace"), keep_blank_values=True)
        req_id = (parsed_form.get("req", [""])[0]).strip()
        csrf_submitted = (parsed_form.get("csrf_token", [""])[0]).strip()
        decision = (parsed_form.get("decision", ["approve"])[0]).strip().lower()
        password = parsed_form.get("password", [""])[0]
        totp_code = parsed_form.get("totp_code", [""])[0]

        # Serialize auth critical section to cap scrypt RAM to 1x 128 MiB and eliminate failure-count races (R2-H2)
        async with auth_lock:
            pending = store.get_pending_auth(req_id)
            if pending is None:
                return _render_error_page("授权请求已过期", "请返回 Gemini 客户端重新发起连接器授权。", status_code=400)

            if not csrf_submitted or not hmac.compare_digest(csrf_submitted, pending.csrf_token):
                audit.record(
                    event_type="security_block",
                    action="login_csrf",
                    status="denied",
                    client_id=pending.client_id,
                    detail={"reason": "csrf_mismatch"},
                )
                return _render_error_page("安全校验失败", "CSRF 令牌无效，请刷新页面重试。", status_code=403)

            if decision == "deny":
                redirect_url = provider.deny_pending_request(req_id)
                return RedirectResponse(url=redirect_url, status_code=302, headers=SECURITY_HEADERS)

            ip_bucket = _client_bucket(request, server_cfg)
            is_loopback = _is_loopback_bucket(ip_bucket)
            if not is_loopback:
                lock_rem = store.get_lockout_remaining(ip_bucket)
                if lock_rem > 0:
                    audit.record(
                        event_type="security_block",
                        action="login_lockout",
                        status="denied",
                        client_id=pending.client_id,
                        detail={"bucket": ip_bucket, "remaining_seconds": lock_rem},
                    )
                    return HTMLResponse(
                        _render_login_html(
                            pending,
                            totp_enabled=auth_cfg.totp_enabled,
                            error_message=f"认证错误次数过多，已锁定当前来源。请在 {lock_rem} 秒后重试。",
                        ),
                        status_code=429,
                        headers=SECURITY_HEADERS,
                    )

            pw_ok = await anyio.to_thread.run_sync(verify_password, password, auth_cfg.password_hash)

            totp_ok = True
            totp_replayed = False
            if auth_cfg.totp_enabled:
                matched_step = verify_totp_step(auth_cfg.totp_secret, totp_code)
                if matched_step is None:
                    totp_ok = False
                elif pw_ok:
                    if not store.try_consume_totp_step(matched_step):
                        totp_ok = False
                        totp_replayed = True

            if not (pw_ok and totp_ok):
                if is_loopback:
                    loopback_failures += 1
                    ip_fails = loopback_failures
                    ip_lock = 0
                else:
                    ip_fails, ip_lock = store.record_login_failure(
                        ip_bucket,
                        max_failures=auth_cfg.max_login_failures,
                        lockout_seconds=auth_cfg.lockout_seconds,
                    )
                req_fails, req_invalidated = store.increment_pending_failure(
                    req_id,
                    max_failures=auth_cfg.max_login_failures,
                )
                audit.record(
                    event_type="security_block",
                    action="login_failed",
                    status="denied",
                    client_id=pending.client_id,
                    detail={
                        "bucket": ip_bucket,
                        "is_loopback": is_loopback,
                        "failures": ip_fails,
                        "req_failures": req_fails,
                        "req_invalidated": req_invalidated,
                        "pw_ok": pw_ok,
                        "totp_ok": totp_ok,
                        "totp_replayed": totp_replayed,
                    },
                )
                if is_loopback:
                    await anyio.sleep(min(0.5 * (2 ** min(ip_fails, 4)), 5.0))
                if req_invalidated:
                    return _render_error_page(
                        "授权请求已作废",
                        "本次授权请求失败次数已达上限并已自动作废，请返回 Gemini 客户端重新发起绑定。",
                        status_code=429 if ip_lock > 0 else 403,
                    )
                if ip_lock > 0:
                    msg = f"认证失败次数达到上限，已锁定 {ip_lock} 秒。"
                    code = 429
                elif totp_replayed:
                    msg = "该 6 位动态验证码已被使用，请等待下一组新验证码再试。"
                    code = 403
                else:
                    left_basis = req_fails if is_loopback else max(ip_fails, req_fails)
                    left = max(0, auth_cfg.max_login_failures - left_basis)
                    msg = f"主密码或动态验证码不正确（还可尝试 {left} 次）。"
                    code = 403
                return HTMLResponse(
                    _render_login_html(pending, totp_enabled=auth_cfg.totp_enabled, error_message=msg),
                    status_code=code,
                    headers=SECURITY_HEADERS,
                )

            if is_loopback:
                loopback_failures = 0
            else:
                store.clear_login_failures(ip_bucket)
            redirect_url = provider.approve_pending_request(req_id)
            return RedirectResponse(url=redirect_url, status_code=302, headers=SECURITY_HEADERS)

    return login_endpoint
