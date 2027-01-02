"""On-demand loopback-only local status & control dashboard (127.0.0.1).

Security properties:
- Binds strictly to 127.0.0.1 (never exposed via Tailscale Funnel / Cloudflare Tunnel).
- Requires a random per-launch access token (exchanged for an HttpOnly SameSite=Strict cookie).
- Enforces strict Host allowlist (blocks DNS rebinding) and Origin + CSRF checks on POST actions.
- Never displays password hashes, TOTP secrets, or raw OAuth tokens.
"""

from __future__ import annotations

import hmac
import html
import json
import secrets
import sqlite3
import webbrowser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from remote_mcp.auth.store import OAuthStore
from remote_mcp.config import AppConfig, expand_win_path, load_config
from remote_mcp.onboarding import GEMINI_CONNECTORS_URL, set_dcr_locked
from remote_mcp.ops import run_doctor
from remote_mcp.security.audit import AuditLogger

UI_COOKIE_NAME = "rmcp_local_ui"
UI_SECURITY_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Pragma": "no-cache",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'",
}


def _count_bound_tokens(db_path: Path) -> dict[str, int]:
    if not db_path.is_file():
        return {"active_access_tokens": 0, "bound_clients": 0}
    try:
        conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=5.0)
        try:
            tok_count = int(conn.execute("SELECT COUNT(*) FROM access_tokens").fetchone()[0])
            cli_count = int(conn.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0])
            return {"active_access_tokens": tok_count, "bound_clients": cli_count}
        finally:
            conn.close()
    except sqlite3.Error:
        return {"active_access_tokens": 0, "bound_clients": 0}


def _read_recent_audit(audit_path: Path, limit: int = 20) -> list[dict[str, Any]]:
    if not audit_path.is_file():
        return []
    try:
        lines = audit_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    items: list[dict[str, Any]] = []
    for raw in reversed(lines):
        if not raw.strip():
            continue
        try:
            items.append(json.loads(raw))
        except json.JSONDecodeError:
            continue
        if len(items) >= limit:
            break
    return items


def _describe_profile(cfg: AppConfig) -> str:
    if not cfg.features.enable_tier3_safe_cmd:
        return "仅读写文件（安全标准版）"
    if cfg.safe_commands.dangerously_allow_writable_script_exec:
        return "可写 Python（1B 高阶模式）"
    return "文件读写 + 已审核脚本（1A 读写分离）"


def _allowed_host_header(request: Request, port: int) -> bool:
    host = (request.headers.get("host") or "").strip().lower()
    allowed = {"127.0.0.1", "localhost", f"127.0.0.1:{port}", f"localhost:{port}"}
    return host in allowed


def _allowed_origin_header(request: Request, port: int) -> bool:
    origin = (request.headers.get("origin") or "").strip().lower()
    if not origin:
        return True
    allowed = {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}
    return origin in allowed


def _render_dashboard_html(
    cfg: AppConfig,
    *,
    doctor: dict[str, Any],
    stats: dict[str, int],
    audit_items: list[dict[str, Any]],
    csrf_token: str,
    notice: str = "",
) -> str:
    mcp_url = html.escape(cfg.server.resource_server_url)
    profile_label = html.escape(_describe_profile(cfg))
    dcr_state = "已锁定（安全）" if not cfg.auth.allow_dynamic_registration else "开放中（仅绑定期间）"
    totp_state = f"已开启（{html.escape(cfg.auth.totp_secret_source)}）" if cfg.auth.totp_enabled else "未开启"
    notice_html = f'<div class="notice">{html.escape(notice)}</div>' if notice else ""

    checks_rows = "".join(
        f'<tr><td><span class="badge {html.escape(c["status"])}">{html.escape(c["status"].upper())}</span></td>'
        f'<td>{html.escape(c["name"])}</td>'
        f'<td>{html.escape(c["message"])}'
        + (f'<div class="fix">修复：{html.escape(c["fix"])}</div>' if c.get("fix") else "")
        + "</td></tr>"
        for c in doctor.get("checks", [])
    )

    roots_rows = "".join(
        f"<tr><td><code>{html.escape(r.id)}</code></td>"
        f"<td><code>{html.escape(str(r.resolved_path()))}</code></td>"
        f"<td>{html.escape(r.mode)}</td>"
        f"<td>{'允许' if r.allow_code_write else '禁止'}</td></tr>"
        for r in cfg.roots
    )

    audit_rows = "".join(
        f"<tr><td><code>{html.escape(str(e.get('ts', ''))[:19])}</code></td>"
        f"<td>{html.escape(str(e.get('event_type', '')))}</td>"
        f"<td>{html.escape(str(e.get('action', '')))}</td>"
        f"<td><span class=\"badge {'fail' if e.get('status') == 'denied' else 'ok'}\">{html.escape(str(e.get('status', '')))}</span></td>"
        f"<td><code>{html.escape(str(e.get('target', ''))[:80])}</code></td></tr>"
        for e in audit_items
    ) or '<tr><td colspan="5" class="muted">暂无审计记录</td></tr>'

    toggle_lock_val = "unlock" if not cfg.auth.allow_dynamic_registration else "lock"
    toggle_lock_label = "临时解锁注册（重绑设备用）" if not cfg.auth.allow_dynamic_registration else "立即锁定注册 (/register)"
    csrf_esc = html.escape(csrf_token)

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Remote MCP 本地控制台</title>
  <style>
    body {{
      margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif;
      background: #0f172a; color: #e2e8f0; padding: 24px; line-height: 1.5;
    }}
    .wrap {{ max-width: 980px; margin: 0 auto; }}
    .head {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }}
    h1 {{ margin: 0; font-size: 22px; color: #f8fafc; }}
    .sub {{ color: #94a3b8; font-size: 13px; margin-top: 4px; }}
    .notice {{
      margin: 14px 0; padding: 10px 14px; border-radius: 8px;
      background: #172554; border: 1px solid #3b82f6; color: #dbeafe; font-size: 13px;
    }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; margin: 18px 0; }}
    .card {{
      background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 16px;
    }}
    .kpi {{ font-size: 18px; font-weight: 700; color: #f8fafc; margin-top: 4px; }}
    .label {{ font-size: 12px; color: #94a3b8; }}
    .actions {{ display: flex; gap: 10px; flex-wrap: wrap; margin: 14px 0; align-items: center; }}
    button, a.btn {{
      padding: 8px 14px; border-radius: 8px; border: 0; font-size: 13px; font-weight: 600;
      cursor: pointer; text-decoration: none; display: inline-block;
    }}
    .primary {{ background: #2563eb; color: #fff; }}
    .secondary {{ background: #334155; color: #e2e8f0; }}
    .danger {{ background: #991b1b; color: #fee2e2; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; margin-top: 8px; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #334155; vertical-align: top; }}
    th {{ color: #94a3b8; font-weight: 600; }}
    code {{ color: #93c5fd; font-family: ui-monospace, Consolas, monospace; word-break: break-all; }}
    .badge {{ padding: 2px 7px; border-radius: 99px; font-size: 11px; font-weight: 700; }}
    .badge.ok {{ background: #14532d; color: #bbf7d0; }}
    .badge.warn {{ background: #713f12; color: #fef08a; }}
    .badge.fail {{ background: #7f1d1d; color: #fecaca; }}
    .fix {{ color: #fde68a; font-size: 12px; margin-top: 2px; }}
    .muted {{ color: #64748b; text-align: center; }}
    section {{ margin-top: 16px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="head">
      <div>
        <h1>Remote MCP 本地控制台（仅本机可访问）</h1>
        <div class="sub">仅监听 127.0.0.1，不经公网隧道暴露；关闭终端窗口即自动退出。</div>
      </div>
      <div class="label">权限档位：{profile_label}</div>
    </div>
    {notice_html}
    <div class="grid">
      <div class="card"><div class="label">自检总状态</div><div class="kpi">{'正常' if doctor.get('ok') else '需处理'}</div></div>
      <div class="card"><div class="label">已授权令牌 / 客户端</div><div class="kpi">{stats['active_access_tokens']} / {stats['bound_clients']}</div></div>
      <div class="card"><div class="label">动态注册 (DCR)</div><div class="kpi">{dcr_state}</div></div>
      <div class="card"><div class="label">TOTP 二次验证</div><div class="kpi">{totp_state}</div></div>
    </div>

    <section class="card">
      <div class="label">Gemini 连接器地址（绑定后手机 Gemini App 会自动同步）</div>
      <div style="margin:8px 0;"><code id="mcpUrl">{mcp_url}</code></div>
      <div class="actions">
        <button class="primary" type="button" onclick="navigator.clipboard.writeText(document.getElementById('mcpUrl').textContent);this.textContent='已复制!';">一键复制 MCP 地址</button>
        <a class="btn secondary" href="{html.escape(GEMINI_CONNECTORS_URL)}" target="_blank" rel="noreferrer">打开 Gemini 连接器页</a>
        <form method="post" action="/action" style="margin:0;">
          <input type="hidden" name="csrf_token" value="{csrf_esc}" />
          <input type="hidden" name="op" value="{toggle_lock_val}" />
          <button class="secondary" type="submit">{toggle_lock_label}</button>
        </form>
        <form method="post" action="/action" style="margin:0;">
          <input type="hidden" name="csrf_token" value="{csrf_esc}" />
          <input type="hidden" name="op" value="revoke" />
          <button class="danger" type="submit" onclick="return confirm('确认立即吊销全部已授权设备的令牌？')">一键吊销全部令牌</button>
        </form>
      </div>
      <div class="label">提示：切换锁定/解锁后，请运行 <code>.\remote.ps1 restart</code> 使运行中的主服务生效。</div>
    </section>

    <section class="card">
      <div class="label">已授权目录</div>
      <table><thead><tr><th>ID</th><th>本地路径</th><th>模式</th><th>写代码</th></tr></thead><tbody>{roots_rows}</tbody></table>
    </section>

    <section class="card">
      <div class="label">自检结果 (doctor)</div>
      <table><thead><tr><th>状态</th><th>项目</th><th>详情</th></tr></thead><tbody>{checks_rows}</tbody></table>
    </section>

    <section class="card">
      <div class="label">最近 20 条审计日志</div>
      <table><thead><tr><th>时间</th><th>类型</th><th>动作</th><th>状态</th><th>目标</th></tr></thead><tbody>{audit_rows}</tbody></table>
    </section>
  </div>
</body>
</html>"""


def create_local_ui_app(
    cfg_path: Path,
    *,
    port: int = 8788,
    access_token: str | None = None,
    check_public: bool = False,
) -> tuple[Starlette, str]:
    """Create the loopback-only management ASGI app and return (app, access_token)."""
    resolved_cfg = expand_win_path(str(cfg_path))
    session_token = access_token or secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)

    def _is_authenticated(request: Request) -> bool:
        cookie = request.cookies.get(UI_COOKIE_NAME, "")
        return bool(cookie) and hmac.compare_digest(cookie, session_token)

    async def dashboard(request: Request) -> Response:
        if not _allowed_host_header(request, port):
            return HTMLResponse("Forbidden host", status_code=403, headers=UI_SECURITY_HEADERS)

        query_tok = (request.query_params.get("token") or "").strip()
        if query_tok:
            if not hmac.compare_digest(query_tok, session_token):
                return HTMLResponse("Invalid access token", status_code=403, headers=UI_SECURITY_HEADERS)
            resp = RedirectResponse(url="/", status_code=302, headers=UI_SECURITY_HEADERS)
            resp.set_cookie(
                key=UI_COOKIE_NAME,
                value=session_token,
                httponly=True,
                samesite="strict",
                path="/",
            )
            return resp

        if not _is_authenticated(request):
            return HTMLResponse(
                "Forbidden: please open this page using the tokenized URL printed by 'remote.ps1 ui'.",
                status_code=403,
                headers=UI_SECURITY_HEADERS,
            )

        notice = request.query_params.get("notice", "").strip()
        cfg = load_config(resolved_cfg)
        doctor = run_doctor(resolved_cfg, check_public=check_public)
        stats = _count_bound_tokens(cfg.storage.resolved_auth_db_path())
        audit_items = _read_recent_audit(cfg.storage.resolved_audit_log_path(), limit=20)
        page = _render_dashboard_html(
            cfg,
            doctor=doctor,
            stats=stats,
            audit_items=audit_items,
            csrf_token=csrf_token,
            notice=notice,
        )
        return HTMLResponse(page, status_code=200, headers=UI_SECURITY_HEADERS)

    async def action(request: Request) -> Response:
        if not _allowed_host_header(request, port) or not _allowed_origin_header(request, port):
            return HTMLResponse("Forbidden host/origin", status_code=403, headers=UI_SECURITY_HEADERS)
        if not _is_authenticated(request):
            return HTMLResponse("Forbidden", status_code=403, headers=UI_SECURITY_HEADERS)

        body = (await request.body()).decode("utf-8", errors="replace")
        form = parse_qs(body, keep_blank_values=True)
        submitted_csrf = (form.get("csrf_token", [""])[0]).strip()
        if not submitted_csrf or not hmac.compare_digest(submitted_csrf, csrf_token):
            return HTMLResponse("Invalid CSRF token", status_code=403, headers=UI_SECURITY_HEADERS)

        op = (form.get("op", [""])[0]).strip()
        msg = "未执行操作"
        if op == "lock":
            set_dcr_locked(resolved_cfg, locked=True)
            msg = "已写入锁定配置（allow_dynamic_registration=false），请重启主服务生效。"
        elif op == "unlock":
            set_dcr_locked(resolved_cfg, locked=False)
            msg = "已写入解锁配置（allow_dynamic_registration=true），绑定后请及时锁定并重启。"
        elif op == "revoke":
            cfg = load_config(resolved_cfg)
            store = OAuthStore(cfg.storage.resolved_auth_db_path())
            counts = store.revoke_all_tokens()
            AuditLogger(cfg.storage.resolved_audit_log_path()).record(
                event_type="auth",
                action="revoke_all_tokens_ui",
                status="ok",
                detail=counts,
            )
            msg = f"已吊销全部令牌（access={counts.get('access_tokens', 0)}, refresh={counts.get('refresh_tokens', 0)}）。"

        from urllib.parse import quote

        return RedirectResponse(url=f"/?notice={quote(msg)}", status_code=303, headers=UI_SECURITY_HEADERS)

    app = Starlette(
        routes=[
            Route("/", endpoint=dashboard, methods=["GET"]),
            Route("/action", endpoint=action, methods=["POST"]),
        ]
    )
    return app, session_token


def run_local_ui(cfg_path: Path, *, port: int = 8788, open_browser: bool = True) -> int:
    """Launch loopback-only dashboard until Ctrl+C."""
    app, token = create_local_ui_app(cfg_path, port=port, check_public=False)
    url = f"http://127.0.0.1:{port}/?token={token}"
    print("============================================================")
    print("  Remote MCP 本地管理控制台（仅本机 127.0.0.1 可访问）")
    print(f"  打开地址：{url}")
    print("  按 Ctrl+C 立即退出并关闭控制台。")
    print("============================================================")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
    return 0
