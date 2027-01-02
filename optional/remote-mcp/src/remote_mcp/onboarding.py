"""Stage 2 low-friction onboarding wizards: quickstart, pair, password helper, and TOTP QR."""

from __future__ import annotations

import getpass
import io
import json
import os
import secrets
import shutil
import sqlite3
import string
import subprocess
import sys
import time
import webbrowser
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

from remote_mcp.config import (
    MIN_PASSWORD_LENGTH,
    expand_win_path,
    generate_totp_secret,
    hash_password,
    load_config,
    migrate_config_secrets,
)
from remote_mcp.ops import (
    ADVANCED_CONFIRM_PHRASE,
    apply_profile_to_config,
    atomic_write_config,
    backup_config,
    detect_tailscale_funnel_url,
    format_doctor_report,
    run_doctor,
)

GEMINI_CONNECTORS_URL = "https://gemini.google.com/customize/connectors"
TAILSCALE_DNS_ADMIN_URL = "https://login.tailscale.com/admin/dns"


def generate_strong_password(length: int = 20) -> str:
    """Generate a high-entropy readable master password meeting all strength checks."""
    eff_len = max(MIN_PASSWORD_LENGTH, min(length, 64))
    alphabet_upper = string.ascii_uppercase
    alphabet_lower = string.ascii_lowercase
    alphabet_digits = string.digits
    alphabet_sym = "!@#$%^&*-_=+"
    all_chars = alphabet_upper + alphabet_lower + alphabet_digits + alphabet_sym

    chars = [
        secrets.choice(alphabet_upper),
        secrets.choice(alphabet_lower),
        secrets.choice(alphabet_digits),
        secrets.choice(alphabet_sym),
    ]
    chars.extend(secrets.choice(all_chars) for _ in range(eff_len - 4))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def evaluate_password_strength(password: str) -> tuple[str, str]:
    """Return (level, chinese_hint) for a candidate master password."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return "weak", f"长度不足（当前 {len(password)} 位，至少需要 {MIN_PASSWORD_LENGTH} 位）"
    categories = sum(
        [
            any(c.islower() for c in password),
            any(c.isupper() for c in password),
            any(c.isdigit() for c in password),
            any(not c.isalnum() for c in password),
        ]
    )
    if len(password) >= 16 and categories >= 3:
        return "strong", "强（推荐存入密码管理器如 Bitwarden / 1Password）"
    if len(password) >= 12 and categories >= 2:
        return "medium", "中（建议增加到 16 位以上并混合大小写与符号）"
    return "weak", "偏弱（建议混合大小写、数字与符号，或直接回车自动生成）"


def render_totp_qr_terminal(otpauth_uri: str) -> str:
    """Render an otpauth:// URI as a compact scannable terminal QR code using segno."""
    try:
        import segno

        qr = segno.make(otpauth_uri, error="m")
        buf = io.StringIO()
        qr.terminal(out=buf, compact=True, border=2)
        return buf.getvalue()
    except Exception:
        return ""


def copy_to_clipboard(text: str) -> bool:
    """Best-effort copy UTF-8 text into OS clipboard."""
    if os.name == "nt":
        ps_exe = shutil.which("powershell.exe") or shutil.which("pwsh")
        if ps_exe:
            try:
                proc = subprocess.run(
                    [ps_exe, "-NoProfile", "-Command", "Set-Clipboard -Value ([Console]::In.ReadToEnd())"],
                    input=text,
                    shell=False,
                    text=True,
                    encoding="utf-8",
                    capture_output=True,
                    timeout=5,
                )
                if proc.returncode == 0:
                    return True
            except (OSError, subprocess.SubprocessError):
                pass
        clip_exe = shutil.which("clip")
        if clip_exe:
            try:
                proc = subprocess.run(
                    [clip_exe],
                    input=text.encode("utf-8"),
                    shell=False,
                    capture_output=True,
                    timeout=5,
                )
                return proc.returncode == 0
            except (OSError, subprocess.SubprocessError):
                return False
    for cmd in (["pbcopy"], ["wl-copy"], ["xclip", "-selection", "clipboard"]):
        exe = shutil.which(cmd[0])
        if exe:
            try:
                proc = subprocess.run(
                    [exe, *cmd[1:]],
                    input=text.encode("utf-8"),
                    shell=False,
                    capture_output=True,
                    timeout=5,
                )
                if proc.returncode == 0:
                    return True
            except (OSError, subprocess.SubprocessError):
                continue
    return False


def snapshot_access_token_hashes(db_path: Path) -> set[str]:
    """Return the set of currently stored access_tokens.token_hash values (read-only)."""
    if not db_path.is_file():
        return set()
    try:
        conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=5.0)
        try:
            rows = conn.execute("SELECT token_hash FROM access_tokens").fetchall()
            return {str(r[0]) for r in rows}
        finally:
            conn.close()
    except sqlite3.Error:
        return set()


def wait_for_new_binding(
    db_path: Path,
    baseline_hashes: set[str],
    *,
    timeout_seconds: int = 180,
    poll_interval: float = 1.0,
    on_tick: Callable[[int], None] | None = None,
) -> bool:
    """Poll oauth.db until a new access_token hash appears (proving OAuth binding completed)."""
    deadline = time.monotonic() + max(1, timeout_seconds)
    elapsed = 0
    while True:
        current = snapshot_access_token_hashes(db_path)
        if current - baseline_hashes:
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        if on_tick is not None:
            on_tick(elapsed)
        sleep_for = min(poll_interval, remaining)
        time.sleep(sleep_for)
        elapsed += 1


def update_public_base_url(cfg_path: Path, new_url: str) -> dict[str, Any]:
    """Backup config.json and atomically update server.public_base_url."""
    resolved = expand_win_path(str(cfg_path))
    cleaned = new_url.strip().rstrip("/")
    data = json.loads(resolved.read_text(encoding="utf-8-sig"))
    old_url = str(data.get("server", {}).get("public_base_url", ""))
    data.setdefault("server", {})["public_base_url"] = cleaned
    bak = backup_config(resolved)
    atomic_write_config(resolved, data)
    return {"ok": True, "old_url": old_url, "new_url": cleaned, "backup": str(bak)}


def set_dcr_locked(cfg_path: Path, *, locked: bool) -> dict[str, Any]:
    """Update auth.allow_dynamic_registration atomically with schema validation."""
    resolved = expand_win_path(str(cfg_path))
    data = json.loads(resolved.read_text(encoding="utf-8-sig"))
    data.setdefault("auth", {})["allow_dynamic_registration"] = not locked
    atomic_write_config(resolved, data)
    return {"ok": True, "locked": locked, "config": str(resolved)}


def _tighten_windows_acl(data_dir: Path) -> None:
    if os.name != "nt":
        return
    try:
        ps_cmd = "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"
        sid_proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_cmd],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        sid = sid_proc.stdout.strip()
        if sid_proc.returncode == 0 and sid:
            subprocess.run(
                ["icacls.exe", str(data_dir), "/inheritance:r", "/grant:r", f"*{sid}:(OI)(CI)F"],
                shell=False,
                capture_output=True,
                timeout=5,
            )
    except (OSError, subprocess.SubprocessError):
        pass


def _default_workspace_dir() -> Path:
    if os.name == "nt" and Path("D:\\").exists():
        return Path("D:\\_AI-Workspace")
    return Path.home() / "_AI-Workspace"


def run_pair_wizard(
    cfg_path: Path,
    *,
    timeout_seconds: int = 180,
    open_browser: bool = True,
    use_clipboard: bool = True,
    auto_lock: bool = True,
) -> dict[str, Any]:
    """Guide user through Gemini connector pairing and auto-lock DCR after a new token is issued."""
    cfg = load_config(cfg_path)
    mcp_url = cfg.server.resource_server_url
    db_path = cfg.storage.resolved_auth_db_path()
    baseline = snapshot_access_token_hashes(db_path)

    unlocked_for_pair = False
    if not cfg.auth.allow_dynamic_registration:
        set_dcr_locked(cfg_path, locked=False)
        unlocked_for_pair = True

    copied = copy_to_clipboard(mcp_url) if use_clipboard else False
    opened = False
    if open_browser:
        try:
            opened = bool(webbrowser.open(GEMINI_CONNECTORS_URL))
        except Exception:
            opened = False

    print("\n=== Gemini 连接器绑定向导 (pair) ===")
    print(f"1. 连接器 MCP 地址：{mcp_url}" + ("（已自动复制到剪贴板）" if copied else ""))
    print(f"2. 在浏览器打开：{GEMINI_CONNECTORS_URL}" + ("（已自动打开）" if opened else ""))
    print("3. 点击 [+ Custom]，粘贴上面的地址并选择 OAuth 连接；")
    print("   弹出你家里电脑的授权页时，输入【本机主密码】" + (" + 6 位动态验证码。" if cfg.auth.totp_enabled else "。"))
    print("   提示：绑完后同一 Google 账号的手机 Gemini App 会自动同步，无需手机扫码配连接器。\n")

    if not auto_lock:
        return {
            "ok": True,
            "paired": False,
            "locked": False,
            "unlocked_for_pair": unlocked_for_pair,
            "mcp_url": mcp_url,
        }

    print(f"正在等待绑定完成（最长 {timeout_seconds} 秒，检测到新令牌后会自动锁定 /register）...")
    paired = wait_for_new_binding(db_path, baseline, timeout_seconds=timeout_seconds, poll_interval=1.0)
    if paired:
        set_dcr_locked(cfg_path, locked=True)
        print("[OK] 检测到新授权令牌！已自动关闭动态客户端注册（lock）。")
        return {
            "ok": True,
            "paired": True,
            "locked": True,
            "need_restart": True,
            "mcp_url": mcp_url,
        }

    print("[WARN] 等待超时，未检测到新令牌。")
    print("       如果稍后绑定完成，请运行 .\\remote.ps1 lock 关闭注册；")
    print("       如果取消本次绑定，也建议运行 .\\remote.ps1 lock 恢复锁定状态。")
    return {
        "ok": False,
        "paired": False,
        "locked": False,
        "need_restart": unlocked_for_pair,
        "mcp_url": mcp_url,
    }


def _prompt_purpose(default_profile: str = "file") -> tuple[str, bool]:
    print("\n[第 1/2 步] 你打算让手机/网页远程做什么？")
    print("  1) 仅读写文件 / 处理文档（最安全，推荐）")
    print("  2) 读写文件 + 运行我审核过的脚本（自动建平级 _AI-Scripts 只读目录）")
    ans = input("请选择 [1/2]（直接回车选 1）: ").strip()
    if ans == "2":
        return "script", False
    if ans.lower() in ("1b", "python-advanced"):
        print("  [高危提示] python-advanced (1B) 等同于远程无弹窗本机代码执行。")
        confirm = input(f"  如确定接受风险，请输入 {ADVANCED_CONFIRM_PHRASE}: ").strip()
        if confirm != ADVANCED_CONFIRM_PHRASE:
            raise ValueError("未输入正确确认语，已取消高阶模式。")
        return "python-advanced", True
    return default_profile or "file", False


def _prompt_network() -> str:
    print("\n[第 2/2 步] 公网 HTTPS 隧道方式：")
    print("  1) 没有域名，使用 Tailscale Funnel（默认，免费永久域名）")
    print("  2) 已有自己的 Cloudflare 域名（Named Tunnel）")
    ans = input("请选择 [1/2]（直接回车选 1）: ").strip()
    return "cloudflare" if ans == "2" else "tailscale"


def _ensure_tunnel_url(network: str, port: int, preset_url: str | None = None) -> str:
    if preset_url and preset_url.strip():
        return preset_url.strip().rstrip("/")

    if network == "local":
        return f"http://127.0.0.1:{port}"

    if network == "tailscale":
        ts_exe = shutil.which("tailscale")
        if not ts_exe:
            print("\n未检测到 tailscale，请先打开新终端安装后按回车继续：")
            print("  winget install --id Tailscale.Tailscale -e")
            print(f"  安装并登录后，前往 {TAILSCALE_DNS_ADMIN_URL} 开启 MagicDNS 与 HTTPS/Funnel。")
            input("完成后按回车重试（或直接关闭稍后重跑）...")
            ts_exe = shutil.which("tailscale")
        if ts_exe:
            print(f"\n正在尝试启动 Tailscale Funnel（映射本机端口 {port}）...")
            try:
                subprocess.run([ts_exe, "funnel", "--bg", str(port)], shell=False, timeout=20)
            except (OSError, subprocess.SubprocessError):
                pass
            detected = detect_tailscale_funnel_url(port=port)
            if detected:
                print(f"[OK] 自动检测到公网地址：{detected}")
                return detected
            print("\n未能自动获取 Tailscale Funnel 地址，请确认：")
            print(f"  1. 已在控制台 {TAILSCALE_DNS_ADMIN_URL} 开启 MagicDNS 和 HTTPS Certificates；")
            print(f"  2. 在终端运行 tailscale funnel --bg {port} 确认无报错。")
            manual = input(f"手动粘贴你的 https://xxx.ts.net 地址（回车暂用 http://127.0.0.1:{port}）: ").strip()
            if manual:
                return manual.rstrip("/")
        return f"http://127.0.0.1:{port}"

    # cloudflare
    cf_exe = shutil.which("cloudflared")
    if not cf_exe:
        print("\n未检测到 cloudflared，可运行以下命令安装：")
        print("  winget install --id Cloudflare.cloudflared -e")
    manual = input(f"请输入你绑定到 127.0.0.1:{port} 的公网 HTTPS 域名（如 https://mcp.example.com）: ").strip()
    return manual.rstrip("/") if manual else f"http://127.0.0.1:{port}"


def run_quickstart_wizard(
    cfg_path: Path,
    *,
    purpose: str | None = None,
    network: str | None = None,
    workspace: str | None = None,
    public_url: str | None = None,
    port: int = 8787,
    enable_totp: bool = True,
    confirm_advanced: bool = False,
    non_interactive: bool = False,
    module_root: Path | None = None,
) -> dict[str, Any]:
    """Low-friction interactive (or non-interactive) setup + tunnel URL auto-fill + doctor check."""
    print("============================================================")
    print("  gemini-workmode-agent 远程模式快速上手 (quickstart)")
    print("============================================================")

    resolved_cfg = expand_win_path(str(cfg_path))
    data_dir = resolved_cfg.parent
    data_dir.mkdir(parents=True, exist_ok=True)
    _tighten_windows_acl(data_dir)

    # 1. Purpose
    if purpose:
        chosen_profile = purpose
        adv_ok = confirm_advanced
    elif non_interactive:
        chosen_profile = "file"
        adv_ok = False
    else:
        chosen_profile, adv_ok = _prompt_purpose("file")

    # 2. Network
    if network:
        chosen_net = network
    elif non_interactive:
        chosen_net = "local"
    else:
        chosen_net = _prompt_network()

    # 3. Workspace
    default_ws = _default_workspace_dir()
    if workspace:
        ws_path = expand_win_path(workspace)
    elif non_interactive:
        ws_path = default_ws
    else:
        ans_ws = input(f"\n要开放给远程的文件夹（直接回车用默认 {default_ws}）: ").strip()
        ws_path = expand_win_path(ans_ws) if ans_ws else default_ws
    ws_path.mkdir(parents=True, exist_ok=True)

    # 4. Master password
    env_pw = os.environ.get("REMOTE_MCP_SETUP_PASSWORD", "").strip()
    generated_pw = ""
    if env_pw:
        pw_plain = env_pw
    elif non_interactive:
        raise ValueError("非交互模式下请通过环境变量 REMOTE_MCP_SETUP_PASSWORD 提供至少 12 位主密码。")
    else:
        print("\n设置授权页【本机主密码】（至少 12 位，输入不回显）：")
        entered = getpass.getpass("  输入主密码（直接回车自动生成 20 位强密码）: ")
        if not entered:
            pw_plain = generate_strong_password(20)
            generated_pw = pw_plain
            level, hint = evaluate_password_strength(pw_plain)
            print(f"  [已生成强密码] 强度：{level} — {hint}")
            print(f"  请立即保存到密码管理器（关闭窗口后不再显示）：{pw_plain}")
        else:
            pw_plain = entered
            level, hint = evaluate_password_strength(pw_plain)
            print(f"  密码强度：{level} — {hint}")
            confirm = getpass.getpass("  再次确认主密码: ")
            if pw_plain != confirm:
                raise ValueError("两次输入的主密码不一致。")
    pw_hash = hash_password(pw_plain)

    # 5. Optional TOTP with scannable terminal QR code
    totp_secret = ""
    otpauth_uri = ""
    if enable_totp and not (non_interactive and not env_pw):
        totp_secret = generate_totp_secret()
        issuer = quote("GeminiWorkModeRemoteMCP")
        otpauth_uri = f"otpauth://totp/{issuer}:owner?secret={totp_secret}&issuer={issuer}&digits=6&period=30"

    # 6. Write initial local config first (safe local -> tunnel -> auto-fill flow)
    if resolved_cfg.is_file():
        backup_config(resolved_cfg)

    cfg_data: dict[str, Any] = {
        "server": {
            "host": "127.0.0.1",
            "port": port,
            "public_base_url": f"http://127.0.0.1:{port}",
        },
        "auth": {
            "password_hash": pw_hash,
            "totp_enabled": bool(totp_secret),
            "totp_secret": totp_secret,
            "allow_dynamic_registration": True,
        },
        "roots": [],
        "features": {},
    }

    ex_sys = (module_root / "examples" / "sys_status.py") if module_root else None
    cfg_data, prof_notes = apply_profile_to_config(
        cfg_data,
        profile=chosen_profile,
        workspace_path=ws_path,
        confirm_advanced=adv_ok,
        python_exe=sys.executable,
        example_sys_status=ex_sys if (ex_sys and ex_sys.is_file()) else None,
    )
    atomic_write_config(resolved_cfg, cfg_data)

    if totp_secret:
        mig_res = migrate_config_secrets(resolved_cfg, allow_file_fallback=True)
        print(f"\n[OK] 已启用 6 位 TOTP 二次验证，并已从 config.json 迁出明文密钥（存储方式：{mig_res['target_source']}）。")
        if not non_interactive:
            qr_text = render_totp_qr_terminal(otpauth_uri)
            if qr_text:
                print("\n请用手机验证器 App（Google Authenticator / Bitwarden / Authy）扫码添加：")
                print(qr_text)
            print(f"手动添加密钥（请同时备份到密码管理器）：{totp_secret}")
            print(f"URI：{otpauth_uri}")

    for note in prof_notes:
        print(f"[INFO] {note}")

    # 7. Auto-detect / fill public HTTPS tunnel URL
    resolved_pub_url = _ensure_tunnel_url(chosen_net, port, preset_url=public_url)
    if resolved_pub_url != f"http://127.0.0.1:{port}":
        update_public_base_url(resolved_cfg, resolved_pub_url)
        print(f"[OK] 已自动回填公网地址到配置：{resolved_pub_url}")

    # 8. Optional local doctor check
    report = run_doctor(resolved_cfg, check_public=False)
    print("\n" + format_doctor_report(report))

    mcp_url = f"{resolved_pub_url.rstrip('/')}/mcp"
    print("\n=== 下一步 ===")
    print("1. 启动常驻服务：.\\remote.ps1 autostart（推荐，关窗口不掉线）或 .\\remote.ps1 start")
    print("2. 一键绑定连接器：.\\remote.ps1 pair（自动复制地址、打开网页、绑完自动 lock）")
    print(f"   Gemini 连接器地址：{mcp_url}")

    return {
        "ok": True,
        "config": str(resolved_cfg),
        "profile": chosen_profile,
        "network": chosen_net,
        "public_base_url": resolved_pub_url,
        "mcp_url": mcp_url,
        "totp_enabled": bool(totp_secret),
        "generated_password": bool(generated_pw),
    }
