"""High-level ops helpers for Stage 1 onboarding: doctor, root management, config backup/restore, and profiles."""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from remote_mcp.config import (
    AppConfig,
    expand_win_path,
    load_config,
    resolve_totp_secret,
)

ProfileName = str  # "file" | "script" | "python-advanced"
ADVANCED_CONFIRM_PHRASE = "ENABLE-1B"


def _slugify_root_id(path: Path) -> str:
    raw = path.name.strip().lower() or "root"
    slug = re.sub(r"[^a-z0-9_-]+", "_", raw).strip("_-")
    if not slug:
        slug = "root"
    return slug[:48]


def _backup_base_dir(cfg_path: Path) -> Path:
    return cfg_path.parent / ".backups"


def list_config_backups(cfg_path: Path) -> list[Path]:
    """Return config.json backup files sorted newest-first."""
    base = _backup_base_dir(cfg_path)
    if not base.is_dir():
        return []
    found = [p for p in base.glob("*/config.json") if p.is_file()]
    return sorted(found, key=lambda p: (p.stat().st_mtime, p.parent.name), reverse=True)


def backup_config(cfg_path: Path) -> Path:
    """Create a verified, collision-free backup of config.json under <cfg_dir>/.backups/<timestamp>/."""
    resolved = expand_win_path(str(cfg_path))
    if not resolved.is_file():
        raise FileNotFoundError(f"配置文件不存在：{resolved}")
    base = _backup_base_dir(resolved)
    base.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    dest_dir = base / stamp
    seq = 1
    while dest_dir.exists():
        dest_dir = base / f"{stamp}-{seq:02d}"
        seq += 1
    dest_dir.mkdir(parents=True, exist_ok=False)
    dest = dest_dir / "config.json"
    shutil.copy2(str(resolved), str(dest))
    if not dest.is_file() or dest.stat().st_size != resolved.stat().st_size:
        raise RuntimeError(f"备份校验失败：{dest}")
    return dest


def atomic_write_config(cfg_path: Path, data: dict[str, Any]) -> None:
    """Validate AppConfig schema before atomically writing UTF-8 (no BOM) config.json.

    When auth.totp_enabled is true and totp_secret was migrated out of config.json, resolves
    the secret into an in-memory copy for validation only (never writes plaintext back to disk).
    """
    resolved = expand_win_path(str(cfg_path))
    val_data = copy.deepcopy(data)
    auth_raw = val_data.get("auth")
    if isinstance(auth_raw, dict) and auth_raw.get("totp_enabled") and not str(auth_raw.get("totp_secret") or "").strip():
        secret_val, _ = resolve_totp_secret(auth_raw, config_dir=resolved.parent)
        if secret_val:
            auth_raw["totp_secret"] = secret_val
    AppConfig.model_validate(val_data)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".config-tmp-", dir=str(resolved.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(str(tmp_path), str(resolved))
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def restore_config(cfg_path: Path, backup_path: Path | None = None) -> dict[str, Any]:
    """Restore config.json from the latest (or specified) backup after validating schema."""
    resolved = expand_win_path(str(cfg_path))
    if backup_path is None:
        backups = list_config_backups(resolved)
        if not backups:
            raise FileNotFoundError(f"未找到任何配置备份（目录：{_backup_base_dir(resolved)}）。")
        chosen = backups[0]
    else:
        chosen = expand_win_path(str(backup_path))
        if not chosen.is_file():
            raise FileNotFoundError(f"指定的备份文件不存在：{chosen}")

    raw_data = json.loads(chosen.read_text(encoding="utf-8-sig"))
    if not isinstance(raw_data, dict):
        raise ValueError("备份文件格式无效：根节点必须是 JSON 对象。")
    AppConfig.model_validate(raw_data)

    safety_backup = ""
    if resolved.is_file():
        safety_backup = str(backup_config(resolved))

    atomic_write_config(resolved, raw_data)
    return {
        "ok": True,
        "restored_from": str(chosen),
        "safety_backup": safety_backup,
        "config": str(resolved),
    }


def _read_raw_config_dict(cfg_path: Path) -> dict[str, Any]:
    resolved = expand_win_path(str(cfg_path))
    if not resolved.is_file():
        raise FileNotFoundError(f"配置文件不存在：{resolved}。请先运行 .\\remote.ps1 setup。")
    data = json.loads(resolved.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError("config.json 根节点必须是 JSON 对象。")
    return data


def manage_root_list(cfg_path: Path) -> list[dict[str, Any]]:
    data = _read_raw_config_dict(cfg_path)
    roots = data.get("roots") or []
    items: list[dict[str, Any]] = []
    for r in roots:
        p = expand_win_path(str(r.get("path", "")))
        items.append(
            {
                "id": str(r.get("id", "")),
                "path": str(p),
                "mode": str(r.get("mode", "ro")),
                "allow_code_write": bool(r.get("allow_code_write", False)),
                "exists": p.is_dir(),
                "description": str(r.get("description", "")),
            }
        )
    return items


def manage_root_add(
    cfg_path: Path,
    raw_path: str,
    *,
    mode: str = "ro",
    root_id: str = "",
    allow_code_write: bool = False,
    description: str = "",
) -> dict[str, Any]:
    """Add a whitelisted root directory to config.json with full schema validation and pre-backup."""
    if mode not in ("ro", "rw"):
        raise ValueError("mode 必须是 'ro' 或 'rw'。")
    resolved_cfg = expand_win_path(str(cfg_path))
    target_path = expand_win_path(raw_path)
    if not target_path.exists() or not target_path.is_dir():
        raise ValueError(f"目录不存在或不是文件夹：{target_path}")

    data = _read_raw_config_dict(resolved_cfg)
    roots = list(data.get("roots") or [])
    existing_norm = {os.path.normcase(str(expand_win_path(str(r.get("path", ""))))) for r in roots}
    if os.path.normcase(str(target_path)) in existing_norm:
        raise ValueError(f"该目录已在白名单中：{target_path}")

    existing_ids = {str(r.get("id", "")).lower() for r in roots}
    cand_id = root_id.strip() or _slugify_root_id(target_path)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", cand_id):
        raise ValueError(f"root_id '{cand_id}' 只能包含字母、数字、下划线和短横线。")
    if cand_id.lower() in existing_ids:
        base_id = cand_id
        seq = 2
        while f"{base_id}_{seq}".lower() in existing_ids:
            seq += 1
        cand_id = f"{base_id}_{seq}"

    new_entry = {
        "id": cand_id,
        "path": str(target_path),
        "mode": mode,
        "allow_code_write": bool(allow_code_write) if mode == "rw" else False,
        "description": description.strip() or f"Added via remote.ps1 root add ({mode})",
    }
    roots.append(new_entry)
    data["roots"] = roots

    # Validate before touching disk or creating backups
    AppConfig.model_validate(data)
    bak = backup_config(resolved_cfg)
    atomic_write_config(resolved_cfg, data)
    return {
        "ok": True,
        "action": "added",
        "root": new_entry,
        "backup": str(bak),
        "config": str(resolved_cfg),
    }


def manage_root_remove(cfg_path: Path, target: str, *, allow_empty: bool = False) -> dict[str, Any]:
    """Remove a whitelisted root by id or exact path with pre-backup and validation."""
    resolved_cfg = expand_win_path(str(cfg_path))
    data = _read_raw_config_dict(resolved_cfg)
    roots = list(data.get("roots") or [])

    needle = target.strip()
    target_norm_path = ""
    if ("\\" in needle or "/" in needle or ":" in needle) and needle:
        try:
            target_norm_path = os.path.normcase(str(expand_win_path(needle)))
        except Exception:
            target_norm_path = ""

    kept: list[dict[str, Any]] = []
    removed: dict[str, Any] | None = None
    for r in roots:
        rid = str(r.get("id", ""))
        rpath_norm = os.path.normcase(str(expand_win_path(str(r.get("path", "")))))
        if removed is None and (rid == needle or (target_norm_path and rpath_norm == target_norm_path)):
            removed = r
            continue
        kept.append(r)

    if removed is None:
        raise ValueError(f"未找到匹配的目录或 ID：{target}")
    if not kept and not allow_empty:
        raise ValueError("不能移除最后一个白名单目录（若确定要清空请加 --force）。")

    data["roots"] = kept
    AppConfig.model_validate(data)
    bak = backup_config(resolved_cfg)
    atomic_write_config(resolved_cfg, data)
    return {
        "ok": True,
        "action": "removed",
        "removed": removed,
        "remaining": len(kept),
        "backup": str(bak),
        "config": str(resolved_cfg),
    }


def parse_tailscale_funnel_url(status_json: str, port: int = 8787) -> str | None:
    """Extract https://<hostname> from `tailscale funnel status --json` or `tailscale status --json`."""
    try:
        payload = json.loads(status_json)
    except json.JSONDecodeError:
        return None
    if not isinstance(payload, dict):
        return None

    # 1. `tailscale funnel status --json` shape: {"Web": {"host.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8787"}}}}}
    web = payload.get("Web")
    if isinstance(web, dict):
        port_token = f":{port}"
        fallback_host = ""
        for host_port, cfg in web.items():
            host = str(host_port).split(":", 1)[0].strip().rstrip(".")
            if not host:
                continue
            if not fallback_host:
                fallback_host = host
            handlers = cfg.get("Handlers") if isinstance(cfg, dict) else None
            if isinstance(handlers, dict):
                for h_cfg in handlers.values():
                    proxy = str(h_cfg.get("Proxy", "")) if isinstance(h_cfg, dict) else ""
                    if proxy.rstrip("/").endswith(port_token):
                        return f"https://{host}"
        if fallback_host:
            return f"https://{fallback_host}"

    # 2. `tailscale status --json` shape: {"Self": {"DNSName": "host.tailnet.ts.net."}}
    self_info = payload.get("Self")
    if isinstance(self_info, dict):
        dns = str(self_info.get("DNSName", "")).strip().rstrip(".")
        if dns:
            return f"https://{dns}"

    return None


def detect_tailscale_funnel_url(port: int = 8787) -> str | None:
    """Best-effort detection of active Tailscale Funnel HTTPS base URL for the given local port."""
    ts_exe = shutil.which("tailscale")
    if not ts_exe:
        return None
    for argv in ([ts_exe, "funnel", "status", "--json"], [ts_exe, "status", "--json"]):
        try:
            proc = subprocess.run(
                argv,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                url = parse_tailscale_funnel_url(proc.stdout, port=port)
                if url:
                    return url
        except (OSError, subprocess.SubprocessError):
            continue
    return None


def default_scripts_dir_for_workspace(workspace_path: Path) -> Path:
    """Return a sibling read-only scripts directory (never nested inside workspace)."""
    parent = workspace_path.resolve().parent
    return parent / "_AI-Scripts"


def apply_profile_to_config(
    data: dict[str, Any],
    *,
    profile: ProfileName,
    workspace_path: Path,
    scripts_path: Path | None = None,
    confirm_advanced: bool = False,
    python_exe: str | None = None,
    example_sys_status: Path | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Apply user-friendly purpose profile (file / script / python-advanced) to raw config dict.

    Returns (updated_config_dict, human_readable_notes).
    """
    notes: list[str] = []
    ws_resolved = workspace_path.resolve()
    py_path = python_exe or sys.executable

    roots = list(data.get("roots") or [])
    ws_entry = next((r for r in roots if r.get("id") == "workspace"), None)
    if ws_entry is None:
        ws_entry = {
            "id": "workspace",
            "path": str(ws_resolved),
            "mode": "rw",
            "allow_code_write": False,
            "description": "Default fake-agent workspace",
        }
        roots.insert(0, ws_entry)

    features = data.setdefault("features", {})
    features.setdefault("enable_tier1_read", True)
    features.setdefault("enable_tier2_write", True)
    features.setdefault("enable_tier2_doc", True)
    features["enable_tier2_browser"] = False  # Never auto-mix web fetch with script execution

    if profile == "file":
        ws_entry["mode"] = "rw"
        ws_entry["allow_code_write"] = False
        ws_entry["description"] = "Default fake-agent workspace (files & docs only; scripts write-protected)"
        features["enable_tier3_safe_cmd"] = False
        data["roots"] = roots
        data.pop("safe_commands", None)
        notes.append("已启用【仅读写文件】模式（最安全，推荐日常文档与检索）。")
        return data, notes

    if profile == "script":
        ws_entry["mode"] = "rw"
        ws_entry["allow_code_write"] = True
        ws_entry["description"] = "Workspace drafts (code write allowed; scripts execute ONLY from read-only scripts root)"

        target_scripts = (scripts_path or default_scripts_dir_for_workspace(ws_resolved)).resolve()
        target_scripts.mkdir(parents=True, exist_ok=True)
        sys_status_dest = target_scripts / "sys_status.py"
        if not sys_status_dest.exists() and example_sys_status is not None and example_sys_status.is_file():
            shutil.copy2(str(example_sys_status), str(sys_status_dest))
            notes.append(f"已将只读示例脚本复制到：{sys_status_dest}")

        roots = [r for r in roots if r.get("id") != "scripts"]
        roots.append(
            {
                "id": "scripts",
                "path": str(target_scripts),
                "mode": "ro",
                "allow_code_write": False,
                "description": "Reviewed read-only scripts for Tier 1A execution",
            }
        )
        data["roots"] = roots
        features["enable_tier3_safe_cmd"] = True
        data["safe_commands"] = {
            "timeout_seconds": 60,
            "max_output_bytes": 32768,
            "dangerously_allow_writable_script_exec": False,
            "presets": {
                "run_py": {
                    "argv": [py_path, "-X", "utf8"],
                    "allowed_roots": ["scripts"],
                    "allow_rel_path_arg": True,
                    "description": "Run a reviewed Python script inside the read-only scripts root.",
                },
                "sys_status": {
                    "argv": [py_path, str(sys_status_dest)],
                    "allowed_roots": ["scripts"],
                    "allow_rel_path_arg": False,
                    "description": "Show host memory, disk usage, and top 10 processes (read-only).",
                },
            },
        }
        notes.append(f"已启用【文件读写 + 已审核脚本】模式（读写分离，只读脚本目录：{target_scripts}）。")
        notes.append("以后想让手机跑新脚本，只需在电脑前审过并放进上述只读目录即可。")
        return data, notes

    if profile == "python-advanced":
        if not confirm_advanced:
            raise ValueError(
                f"启用高阶模式 'python-advanced' (1B) 必须显式确认（传 --confirm-advanced 或输入 '{ADVANCED_CONFIRM_PHRASE}'）。"
            )
        ws_entry["mode"] = "rw"
        ws_entry["allow_code_write"] = True
        ws_entry["description"] = "Workspace with writable code and Tier 1B Python execution (high risk)"
        data["roots"] = roots
        features["enable_tier3_safe_cmd"] = True
        data["safe_commands"] = {
            "timeout_seconds": 60,
            "max_output_bytes": 32768,
            "dangerously_allow_writable_script_exec": True,
            "presets": {
                "run_py": {
                    "argv": [py_path, "-X", "utf8"],
                    "allowed_roots": ["workspace"],
                    "allow_rel_path_arg": True,
                    "description": "Execute a Python script inside workspace (Tier 1B high-risk opt-in).",
                }
            },
        }
        notes.append("警告：已启用高阶【可写 Python (1B)】模式，等同于远程无弹窗本机代码执行，请勿在会话中接触不可信外部文件。")
        return data, notes

    raise ValueError(f"未知用途预设：'{profile}'（可选：file / script / python-advanced）。")


def _tcp_port_open(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _http_probe(url: str, *, method: str = "GET", body: bytes | None = None, timeout: float = 5.0) -> tuple[int, str]:
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read(2048).decode("utf-8", errors="replace")
            return int(resp.status), text
    except urllib.error.HTTPError as exc:
        try:
            text = exc.read(2048).decode("utf-8", errors="replace")
        except Exception:
            text = ""
        return int(exc.code), text


def _add_check(checks: list[dict[str, str]], name: str, status: str, message: str, fix: str = "") -> None:
    checks.append({"name": name, "status": status, "message": message, "fix": fix})


def run_doctor(
    cfg_path: Path | None = None,
    *,
    http_timeout: float = 5.0,
    check_public: bool = True,
) -> dict[str, Any]:
    """Run actionable health and security diagnostics for Remote MCP."""
    checks: list[dict[str, str]] = []
    raw_path = cfg_path or Path(os.environ.get("REMOTE_MCP_CONFIG") or "")
    if not str(raw_path).strip() or str(raw_path) == ".":
        from remote_mcp.config import DEFAULT_CONFIG_PATH

        resolved_cfg = expand_win_path(DEFAULT_CONFIG_PATH)
    else:
        resolved_cfg = expand_win_path(str(raw_path))

    if not resolved_cfg.is_file():
        _add_check(
            checks,
            "config",
            "fail",
            f"找不到配置文件：{resolved_cfg}",
            "先运行 .\\remote.ps1 setup 完成初始化。",
        )
        return {"ok": False, "config": str(resolved_cfg), "checks": checks}

    try:
        raw_dict = json.loads(resolved_cfg.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        _add_check(
            checks,
            "config",
            "fail",
            f"配置文件 JSON 损坏：{exc}",
            "运行 .\\remote.ps1 restore 从最近备份恢复。",
        )
        return {"ok": False, "config": str(resolved_cfg), "checks": checks}

    try:
        cfg = load_config(resolved_cfg)
        _add_check(checks, "config", "ok", f"配置校验通过：{resolved_cfg}")
    except Exception as exc:
        _add_check(
            checks,
            "config",
            "fail",
            f"配置校验失败：{exc}",
            "按上方提示修正配置，或运行 .\\remote.ps1 restore 恢复上一版备份。",
        )
        return {"ok": False, "config": str(resolved_cfg), "checks": checks}

    # Password check
    if cfg.auth.password_hash:
        _add_check(checks, "password", "ok", "已配置本机主密码（scrypt 哈希）")
    else:
        _add_check(
            checks,
            "password",
            "fail",
            "尚未设置本机主密码",
            "运行 .\\remote.ps1 setup 重新设置主密码。",
        )

    # TOTP check
    raw_auth = raw_dict.get("auth") if isinstance(raw_dict, dict) else {}
    has_plain_totp = bool(str((raw_auth or {}).get("totp_secret") or "").strip())
    is_public_https = cfg.server.public_base_url.startswith("https://")
    if cfg.auth.totp_enabled:
        if has_plain_totp:
            _add_check(
                checks,
                "totp",
                "warn",
                "TOTP 已开启，但 config.json 中仍留有明文 totp_secret",
                "运行 .\\.venv\\Scripts\\python.exe -m remote_mcp.cli migrate-secrets 迁移至系统凭据库。",
            )
        else:
            _add_check(checks, "totp", "ok", f"TOTP 已开启（密钥来源：{cfg.auth.totp_secret_source}）")
    elif is_public_https:
        _add_check(
            checks,
            "totp",
            "warn",
            "公网 HTTPS 已启用，但尚未开启 6 位 TOTP 二次验证",
            "建议重新运行 .\\remote.ps1 setup -EnableTotp -Force 开启二次验证。",
        )
    else:
        _add_check(checks, "totp", "ok", "本地模式未开启 TOTP")

    # DCR lock check
    if not cfg.auth.allow_dynamic_registration:
        _add_check(checks, "dcr_lock", "ok", "动态客户端注册已锁定（/register 关闭）")
    elif is_public_https:
        _add_check(
            checks,
            "dcr_lock",
            "warn",
            "动态客户端注册仍处于开放状态",
            "在 Gemini 网页端完成绑定后，立即运行 .\\remote.ps1 lock 关闭注册。",
        )
    else:
        _add_check(checks, "dcr_lock", "ok", "动态客户端注册开放（本地测试模式）")

    # Roots existence check
    missing_roots = [r.id for r in cfg.roots if not r.resolved_path().is_dir()]
    if missing_roots:
        _add_check(
            checks,
            "roots",
            "fail",
            f"以下白名单目录在磁盘上不存在：{', '.join(missing_roots)}",
            "创建对应目录或运行 .\\remote.ps1 root remove <id> 移除无效条目。",
        )
    else:
        summary = ", ".join(f"{r.id}({r.mode})" for r in cfg.roots)
        _add_check(checks, "roots", "ok", f"已授权 {len(cfg.roots)} 个目录：{summary}")

    # Local port & healthz
    local_host = cfg.server.host
    local_port = cfg.server.port
    port_open = _tcp_port_open(local_host, local_port)
    if not port_open:
        _add_check(
            checks,
            "local_service",
            "fail",
            f"本地端口 {local_host}:{local_port} 未在监听",
            "运行 .\\remote.ps1 start（若希望关窗口也常驻，推荐用计划任务或 .\\remote.ps1 autostart）。",
        )
    else:
        try:
            code, body = _http_probe(f"http://{local_host}:{local_port}/healthz", timeout=http_timeout)
            if code == 200 and '"ok"' in body:
                _add_check(checks, "local_service", "ok", f"本地服务健康：{local_host}:{local_port}/healthz 返回 ok")
            else:
                _add_check(
                    checks,
                    "local_service",
                    "fail",
                    f"端口 {local_port} 已被占用，但返回的不是 Remote MCP /healthz（HTTP {code}）",
                    "关闭占用该端口的程序，或在 config.json 中更换 server.port 后重启。",
                )
        except Exception as exc:
            _add_check(
                checks,
                "local_service",
                "fail",
                f"端口 {local_port} 监听中但 /healthz 探测失败：{exc}",
                "运行 .\\remote.ps1 restart 重启服务，或查看 server.stderr.log。",
            )

    # Tailscale domain mismatch check
    parsed_pub = urlparse(cfg.server.public_base_url)
    if parsed_pub.hostname and parsed_pub.hostname.endswith(".ts.net"):
        detected_ts = detect_tailscale_funnel_url(port=local_port)
        if not detected_ts:
            _add_check(
                checks,
                "tunnel",
                "warn",
                "未检测到活跃的 Tailscale Funnel 信息（可能未登录或未启动 Funnel）",
                f"运行 tailscale funnel --bg {local_port} 开启公网隧道。",
            )
        elif detected_ts.rstrip("/").lower() != cfg.server.public_base_url.rstrip("/").lower():
            _add_check(
                checks,
                "tunnel",
                "fail",
                f"域名不一致：config.json 为 {cfg.server.public_base_url}，Tailscale 实际为 {detected_ts}",
                "将 server.public_base_url 更新为 Tailscale 实际地址后运行 .\\remote.ps1 restart。",
            )
        else:
            _add_check(checks, "tunnel", "ok", f"Tailscale Funnel 域名一致：{detected_ts}")

    # Public endpoint probes
    if check_public and is_public_https:
        pub = cfg.server.public_base_url.rstrip("/")
        try:
            code, body = _http_probe(f"{pub}/healthz", timeout=http_timeout)
            if code == 200 and '"ok"' in body:
                _add_check(checks, "public_healthz", "ok", f"公网可达：{pub}/healthz 返回 200 ok")
            else:
                _add_check(
                    checks,
                    "public_healthz",
                    "fail",
                    f"公网 /healthz 返回异常状态（HTTP {code}）",
                    f"确认隧道已运行（tailscale funnel --bg {local_port} 或 cloudflared tunnel run）。",
                )
        except Exception as exc:
            _add_check(
                checks,
                "public_healthz",
                "fail",
                f"公网地址不可达：{exc}",
                f"检查网络及隧道是否开启（tailscale funnel --bg {local_port}）。",
            )

        try:
            code, _ = _http_probe(f"{pub}{cfg.server.mcp_path}", method="POST", body=b"{}", timeout=http_timeout)
            if code == 401:
                _add_check(checks, "public_mcp_auth", "ok", f"公网鉴权正常：无凭据 POST {cfg.server.mcp_path} 返回 401")
            else:
                _add_check(
                    checks,
                    "public_mcp_auth",
                    "fail",
                    f"异常：无凭据 POST {cfg.server.mcp_path} 返回 HTTP {code}（预期 401）",
                    "立即运行 .\\remote.ps1 stop -StopTunnel 检查鉴权配置。",
                )
        except Exception as exc:
            _add_check(
                checks,
                "public_mcp_auth",
                "warn",
                f"未能完成公网 /mcp 401 检查：{exc}",
                "先修复上方公网可达性检查项。",
            )

        if not cfg.auth.allow_dynamic_registration:
            try:
                code, _ = _http_probe(f"{pub}/register", method="POST", body=b"{}", timeout=http_timeout)
                if code == 404:
                    _add_check(checks, "public_register_lock", "ok", "公网 DCR 锁定生效：POST /register 返回 404")
                else:
                    _add_check(
                        checks,
                        "public_register_lock",
                        "fail",
                        f"DCR 锁定未生效：POST /register 返回 HTTP {code}（预期 404）",
                        "运行 .\\remote.ps1 lock 并确认服务已重启。",
                    )
            except Exception as exc:
                _add_check(
                    checks,
                    "public_register_lock",
                    "warn",
                    f"未能完成 /register 404 检查：{exc}",
                    "先修复上方公网可达性检查项。",
                )

    has_fail = any(c["status"] == "fail" for c in checks)
    return {
        "ok": not has_fail,
        "config": str(resolved_cfg),
        "public_mcp_url": cfg.server.resource_server_url,
        "checks": checks,
    }


def format_doctor_report(report: dict[str, Any]) -> str:
    """Render doctor JSON report into concise, actionable Chinese terminal output."""
    lines = ["=== Remote MCP 自检报告 (doctor) ==="]
    for c in report.get("checks", []):
        tag = {"ok": "[OK]  ", "warn": "[WARN]", "fail": "[FAIL]"}.get(c["status"], "[INFO]")
        lines.append(f"{tag} {c['name']}: {c['message']}")
        if c.get("fix"):
            lines.append(f"       修复：{c['fix']}")
    if report.get("ok"):
        lines.append("结论：全部关键项通过。")
        if report.get("public_mcp_url"):
            lines.append(f"Gemini 连接器地址：{report['public_mcp_url']}")
    else:
        lines.append("结论：存在阻塞项，请先按上方 [FAIL] 的“修复”提示处理。")
    return "\n".join(lines)
