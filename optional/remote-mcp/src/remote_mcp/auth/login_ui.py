"""Local zero-dependency HTML authorization page (/login) with CSRF, scrypt, TOTP, and lockout."""

from __future__ import annotations

import hmac
import html
from urllib.parse import urlparse

from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from remote_mcp.auth.provider import LocalOAuthProvider
from remote_mcp.auth.store import PendingAuthRequest
from remote_mcp.config import verify_password, verify_totp

SECURITY_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Pragma": "no-cache",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
}


def _client_bucket(request: Request) -> str:
    """Derive a rate-limit bucket key (combines global guard with forwarded IP)."""
    forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    peer = forwarded or (request.client.host if request.client else "unknown")
    return f"ip:{peer}"


def _render_login_html(
    pending: PendingAuthRequest,
    *,
    totp_enabled: bool,
    error_message: str = "",
) -> str:
    client_name = html.escape(pending.client_name)
    redirect_host = html.escape(urlparse(pending.redirect_uri).netloc or pending.redirect_uri)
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
      width: 100%; max-width: 420px; background: #1e293b; border: 1px solid #334155;
      border-radius: 14px; padding: 24px; box-shadow: 0 20px 50px rgba(0,0,0,0.45);
    }}
    h1 {{ margin: 0 0 8px; font-size: 20px; color: #f8fafc; }}
    p.sub {{ margin: 0 0 18px; font-size: 13px; color: #94a3b8; line-height: 1.5; }}
    .meta {{
      background: #0f172a; border: 1px solid #334155; border-radius: 10px;
      padding: 12px; font-size: 13px; margin-bottom: 18px;
    }}
    .meta div {{ margin: 4px 0; word-break: break-all; }}
    .meta span {{ color: #94a3b8; }}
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
    <h1>远程电脑 MCP 授权确认</h1>
    <p class="sub">请确认这是你本人在 Gemini 客户端发起的绑定请求，输入本机主密码后批准访问。</p>
    <section class="meta">
      <div><span>客户端：</span>{client_name}</div>
      <div><span>回调域名：</span>{redirect_host}</div>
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

    async def login_endpoint(request: Request) -> Response:
        auth_cfg = provider.config.auth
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

        # POST /login
        form = await request.form()
        req_id = str(form.get("req", "")).strip()
        csrf_submitted = str(form.get("csrf_token", "")).strip()
        decision = str(form.get("decision", "approve")).strip().lower()
        password = str(form.get("password", ""))
        totp_code = str(form.get("totp_code", ""))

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

        # Brute-force lockout check (both per-IP and global bucket)
        ip_bucket = _client_bucket(request)
        global_bucket = "global"
        lock_rem = max(store.get_lockout_remaining(ip_bucket), store.get_lockout_remaining(global_bucket))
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
                    error_message=f"密码错误次数过多，已锁定登录。请在 {lock_rem} 秒后重试。",
                ),
                status_code=429,
                headers=SECURITY_HEADERS,
            )

        pw_ok = verify_password(password, auth_cfg.password_hash)
        totp_ok = (not auth_cfg.totp_enabled) or verify_totp(auth_cfg.totp_secret, totp_code)

        if not (pw_ok and totp_ok):
            ip_fails, ip_lock = store.record_login_failure(
                ip_bucket,
                max_failures=auth_cfg.max_login_failures,
                lockout_seconds=auth_cfg.lockout_seconds,
            )
            _, global_lock = store.record_login_failure(
                global_bucket,
                max_failures=auth_cfg.max_login_failures * 2,
                lockout_seconds=auth_cfg.lockout_seconds,
            )
            audit.record(
                event_type="security_block",
                action="login_failed",
                status="denied",
                client_id=pending.client_id,
                detail={"bucket": ip_bucket, "failures": ip_fails, "pw_ok": pw_ok, "totp_ok": totp_ok},
            )
            active_lock = max(ip_lock, global_lock)
            if active_lock > 0:
                msg = f"认证失败次数达到上限，已锁定 {active_lock} 秒。"
                code = 429
            else:
                left = max(0, auth_cfg.max_login_failures - ip_fails)
                msg = f"主密码或动态验证码不正确（还可尝试 {left} 次）。"
                code = 403
            return HTMLResponse(
                _render_login_html(pending, totp_enabled=auth_cfg.totp_enabled, error_message=msg),
                status_code=code,
                headers=SECURITY_HEADERS,
            )

        # Success: clear failure counters and issue authorization code
        store.clear_login_failures(ip_bucket)
        store.clear_login_failures(global_bucket)
        redirect_url = provider.approve_pending_request(req_id)
        return RedirectResponse(url=redirect_url, status_code=302, headers=SECURITY_HEADERS)

    return login_endpoint
