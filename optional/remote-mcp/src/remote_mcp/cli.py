"""Command-line entrypoint for gemini-workmode-agent V2.0 Remote MCP Server."""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import shutil
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import quote

import uvicorn

from remote_mcp import __version__
from remote_mcp.auth.store import OAuthStore
from remote_mcp.config import (
    DEFAULT_CONFIG_PATH,
    MIN_PASSWORD_LENGTH,
    expand_win_path,
    generate_totp_secret,
    hash_password,
    load_config,
    migrate_config_secrets,
)
from remote_mcp.local_ui import run_local_ui
from remote_mcp.onboarding import run_pair_wizard, run_quickstart_wizard
from remote_mcp.ops import (
    ADVANCED_CONFIRM_PHRASE,
    apply_profile_to_config,
    atomic_write_config,
    backup_config,
    format_doctor_report,
    list_config_backups,
    manage_root_add,
    manage_root_list,
    manage_root_remove,
    restore_config,
    run_doctor,
)
from remote_mcp.security.audit import AuditLogger
from remote_mcp.server import create_app


class _HealthzAccessFilter(logging.Filter):
    """Suppress noisy periodic GET /healthz access log lines."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            return True
        return "GET /healthz" not in msg


def _configure_server_logging(log_file: str | None) -> None:
    access_logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, _HealthzAccessFilter) for f in access_logger.filters):
        access_logger.addFilter(_HealthzAccessFilter())
    if log_file:
        target = expand_win_path(log_file)
        target.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            str(target),
            maxBytes=10 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
            logging.getLogger(name).addHandler(handler)


def _cmd_serve(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    if not config.auth.password_hash:
        print(
            "[ERROR] auth.password_hash is empty. Run setup-remote.ps1 or 'remote-mcp hash-password' first.",
            file=sys.stderr,
        )
        return 2

    if config.server.host not in ("127.0.0.1", "localhost", "::1") and not args.allow_non_loopback:
        print(
            f"[ERROR] Refusing to bind non-loopback host '{config.server.host}'. "
            "Bind 127.0.0.1 behind Tailscale Funnel or Cloudflare Tunnel (or pass --allow-non-loopback).",
            file=sys.stderr,
        )
        return 2

    _configure_server_logging(getattr(args, "log_file", None))
    app = create_app(config)
    use_proxy_headers = config.server.trusted_proxy_mode == "xff"
    uvicorn.run(
        app,
        host=config.server.host,
        port=config.server.port,
        proxy_headers=use_proxy_headers,
        forwarded_allow_ips="127.0.0.1,::1" if use_proxy_headers else None,
        log_level=args.log_level,
    )
    return 0


def _cmd_hash_password(args: argparse.Namespace) -> int:
    if args.stdin:
        raw = sys.stdin.read().strip("\r\n")
    else:
        raw = getpass.getpass(f"Enter master password (min {MIN_PASSWORD_LENGTH} chars): ")
        confirm = getpass.getpass("Confirm master password: ")
        if raw != confirm:
            print("[ERROR] Passwords do not match.", file=sys.stderr)
            return 1
    try:
        hashed = hash_password(raw)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    print(hashed)
    return 0


def _cmd_init_totp(args: argparse.Namespace) -> int:
    secret = generate_totp_secret()
    account = quote(args.account)
    issuer = quote("GeminiWorkModeRemoteMCP")
    uri = f"otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&digits=6&period=30"
    print(json.dumps({"totp_secret": secret, "otpauth_uri": uri}, ensure_ascii=False, indent=2))
    return 0


def _cmd_check_config(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    detected_cli = {
        name: bool(shutil.which(name))
        for name in ("rg", "pdftotext", "pandoc", "soffice", "ego-browser", "tailscale", "cloudflared")
    }
    report = {
        "version": __version__,
        "bind": f"{config.server.host}:{config.server.port}",
        "public_mcp_url": config.server.resource_server_url,
        "password_configured": bool(config.auth.password_hash),
        "totp_enabled": config.auth.totp_enabled,
        "allow_dynamic_registration": config.auth.allow_dynamic_registration,
        "roots": [
            {
                "id": r.id,
                "path": str(r.resolved_path()),
                "mode": r.mode,
                "exists": r.resolved_path().is_dir(),
            }
            for r in config.roots
        ],
        "features": config.features.model_dump(),
        "detected_cli": detected_cli,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def _cmd_revoke_all(args: argparse.Namespace) -> int:
    """Emergency revocation of all active access/refresh tokens and auth codes (M3)."""
    config = load_config(args.config)
    store = OAuthStore(config.storage.resolved_auth_db_path())
    counts = store.revoke_all_tokens()
    audit = AuditLogger(config.storage.resolved_audit_log_path())
    audit.record(event_type="auth", action="revoke_all_tokens", status="ok", detail=counts)
    print(json.dumps({"ok": True, "revoked": counts}, ensure_ascii=False, indent=2))
    return 0


def _cmd_lock_registration(args: argparse.Namespace) -> int:
    """Toggle auth.allow_dynamic_registration in config.json after binding Gemini (H5)."""
    raw_path = args.config or os.environ.get("REMOTE_MCP_CONFIG") or DEFAULT_CONFIG_PATH
    cfg_path = expand_win_path(str(raw_path))
    if not cfg_path.is_file():
        print(f"[ERROR] Config not found: {cfg_path}", file=sys.stderr)
        return 1
    data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
    new_val = bool(args.unlock)
    data.setdefault("auth", {})["allow_dynamic_registration"] = new_val
    # Validate before writing back
    from remote_mcp.config import AppConfig

    AppConfig.model_validate(data)
    cfg_path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    state = "UNLOCKED (DCR enabled)" if new_val else "LOCKED (DCR disabled)"
    print(
        json.dumps(
            {
                "ok": True,
                "config": str(cfg_path),
                "registration_state": state,
                "restart_required": True,
                "note": "Restart the Remote MCP server (stop-remote.ps1 then start-remote.ps1) for this change to take effect.",
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def _cmd_migrate_secrets(args: argparse.Namespace) -> int:
    """Migrate plaintext auth.totp_secret from config.json into system keyring (or 0600 file fallback)."""
    raw_path = args.config or os.environ.get("REMOTE_MCP_CONFIG") or DEFAULT_CONFIG_PATH
    cfg_path = expand_win_path(str(raw_path))
    try:
        result = migrate_config_secrets(cfg_path, allow_file_fallback=not getattr(args, "no_file_fallback", False))
    except Exception as exc:
        print(f"[ERROR] Secret migration failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def _resolve_cli_config_path(raw: str | None) -> Path:
    return expand_win_path(str(raw or os.environ.get("REMOTE_MCP_CONFIG") or DEFAULT_CONFIG_PATH))


def _cmd_doctor(args: argparse.Namespace) -> int:
    cfg_path = _resolve_cli_config_path(args.config)
    report = run_doctor(cfg_path, check_public=not args.no_public)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_doctor_report(report))
    return 0 if report.get("ok") else 1


def _cmd_root(args: argparse.Namespace) -> int:
    cfg_path = _resolve_cli_config_path(args.config)
    try:
        if args.root_action == "list":
            items = manage_root_list(cfg_path)
            print(json.dumps({"roots": items}, ensure_ascii=False, indent=2))
            return 0
        if args.root_action == "add":
            res = manage_root_add(
                cfg_path,
                args.path,
                mode=args.mode,
                root_id=args.id or "",
                allow_code_write=args.allow_code_write,
                description=args.description or "",
            )
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        if args.root_action == "remove":
            res = manage_root_remove(cfg_path, args.target, allow_empty=args.force)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    return 1


def _cmd_backup(args: argparse.Namespace) -> int:
    cfg_path = _resolve_cli_config_path(args.config)
    try:
        if args.list:
            backups = [str(p) for p in list_config_backups(cfg_path)]
            print(json.dumps({"backups": backups}, ensure_ascii=False, indent=2))
            return 0
        dest = backup_config(cfg_path)
        print(json.dumps({"ok": True, "backup": str(dest)}, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


def _cmd_restore(args: argparse.Namespace) -> int:
    cfg_path = _resolve_cli_config_path(args.config)
    try:
        bak_path = Path(args.backup_file) if args.backup_file else None
        res = restore_config(cfg_path, backup_path=bak_path)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


def _cmd_apply_profile(args: argparse.Namespace) -> int:
    cfg_path = _resolve_cli_config_path(args.config)
    try:
        if not cfg_path.is_file():
            raise FileNotFoundError(f"Config not found: {cfg_path}")
        raw_data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
        ws_path = expand_win_path(args.workspace)
        scripts_path = expand_win_path(args.scripts_dir) if args.scripts_dir else None
        example_sys = Path(__file__).resolve().parents[2] / "examples" / "sys_status.py"
        updated, notes = apply_profile_to_config(
            raw_data,
            profile=args.profile,
            workspace_path=ws_path,
            scripts_path=scripts_path,
            confirm_advanced=args.confirm_advanced,
            python_exe=args.python_exe or sys.executable,
            example_sys_status=example_sys if example_sys.is_file() else None,
        )
        atomic_write_config(cfg_path, updated)
        print(
            json.dumps(
                {
                    "ok": True,
                    "profile": args.profile,
                    "config": str(cfg_path),
                    "notes": notes,
                    "confirm_phrase": ADVANCED_CONFIRM_PHRASE,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


def _cmd_quickstart(args: argparse.Namespace) -> int:
    cfg_path = _resolve_cli_config_path(args.config)
    module_root = Path(__file__).resolve().parents[2]
    try:
        res = run_quickstart_wizard(
            cfg_path,
            purpose=args.purpose or None,
            network=args.network or None,
            workspace=args.workspace or None,
            public_url=args.public_url or None,
            port=args.port,
            enable_totp=not args.no_totp,
            confirm_advanced=args.confirm_advanced,
            non_interactive=args.non_interactive,
            module_root=module_root,
        )
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


def _cmd_pair(args: argparse.Namespace) -> int:
    cfg_path = _resolve_cli_config_path(args.config)
    try:
        res = run_pair_wizard(
            cfg_path,
            timeout_seconds=args.timeout,
            open_browser=not args.no_open,
            use_clipboard=not args.no_clipboard,
            auto_lock=not args.no_auto_lock,
        )
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


def _cmd_ui(args: argparse.Namespace) -> int:
    cfg_path = _resolve_cli_config_path(args.config)
    try:
        return run_local_ui(cfg_path, port=args.port, open_browser=not args.no_open)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    # Ensure Chinese CLI messages & JSON output never crash on English CP1252 Windows consoles
    for _stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(_stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "--migrate-secrets":
        raw_argv = ["migrate-secrets", *raw_argv[1:]]

    parser = argparse.ArgumentParser(
        prog="remote-mcp",
        description="gemini-workmode-agent V2.0 Remote Streamable HTTP MCP Server",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start the local Streamable HTTP MCP server")
    p_serve.add_argument("--config", default=None, help="Path to config.json")
    p_serve.add_argument("--log-level", default="info", choices=("debug", "info", "warning", "error"))
    p_serve.add_argument("--log-file", default=None, help="Optional path for rotating server log file (10MB x 3)")
    p_serve.add_argument("--allow-non-loopback", action="store_true", help="Allow binding non-loopback address")
    p_serve.set_defaults(func=_cmd_serve)

    p_hash = sub.add_parser("hash-password", help="Generate scrypt hash for master password")
    p_hash.add_argument("--stdin", action="store_true", help="Read password from stdin (for automation scripts)")
    p_hash.set_defaults(func=_cmd_hash_password)

    p_totp = sub.add_parser("init-totp", help="Generate a new TOTP secret and otpauth URI")
    p_totp.add_argument("--account", default="owner", help="Account label for authenticator app")
    p_totp.set_defaults(func=_cmd_init_totp)

    p_check = sub.add_parser("check-config", help="Validate config.json and report local CLI capabilities")
    p_check.add_argument("--config", default=None, help="Path to config.json")
    p_check.set_defaults(func=_cmd_check_config)

    p_revoke = sub.add_parser("revoke-all", help="Immediately revoke all active OAuth tokens and codes")
    p_revoke.add_argument("--config", default=None, help="Path to config.json")
    p_revoke.set_defaults(func=_cmd_revoke_all)

    p_lock = sub.add_parser("lock-registration", help="Disable (or re-enable) dynamic OAuth client registration")
    p_lock.add_argument("--config", default=None, help="Path to config.json")
    p_lock.add_argument("--unlock", action="store_true", help="Re-enable dynamic client registration")
    p_lock.set_defaults(func=_cmd_lock_registration)

    p_mig = sub.add_parser(
        "migrate-secrets",
        help="Move plaintext totp_secret out of config.json into system keyring (alias: --migrate-secrets)",
    )
    p_mig.add_argument("--config", default=None, help="Path to config.json")
    p_mig.add_argument("--no-file-fallback", action="store_true", help="Fail if system keyring is unavailable")
    p_mig.set_defaults(func=_cmd_migrate_secrets)

    p_doc = sub.add_parser("doctor", help="Run actionable diagnostics and next-step hints")
    p_doc.add_argument("--config", default=None, help="Path to config.json")
    p_doc.add_argument("--no-public", action="store_true", help="Skip public HTTPS endpoint checks")
    p_doc.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p_doc.set_defaults(func=_cmd_doctor)

    p_root = sub.add_parser("root", help="Manage whitelisted root directories (list/add/remove)")
    root_sub = p_root.add_subparsers(dest="root_action", required=True)
    p_rl = root_sub.add_parser("list", help="List configured roots")
    p_rl.add_argument("--config", default=None, help="Path to config.json")
    p_rl.set_defaults(func=_cmd_root)

    p_ra = root_sub.add_parser("add", help="Add a whitelisted root directory")
    p_ra.add_argument("path", help="Directory path to authorize")
    p_ra.add_argument("--mode", default="ro", choices=("ro", "rw"))
    p_ra.add_argument("--id", default="", help="Optional custom root id")
    p_ra.add_argument("--allow-code-write", action="store_true")
    p_ra.add_argument("--description", default="")
    p_ra.add_argument("--config", default=None, help="Path to config.json")
    p_ra.set_defaults(func=_cmd_root)

    p_rr = root_sub.add_parser("remove", help="Remove a whitelisted root by id or path")
    p_rr.add_argument("target", help="Root id or directory path")
    p_rr.add_argument("--force", action="store_true", help="Allow removing the last root")
    p_rr.add_argument("--config", default=None, help="Path to config.json")
    p_rr.set_defaults(func=_cmd_root)

    p_bak = sub.add_parser("backup", help="Backup config.json into .backups/")
    p_bak.add_argument("--config", default=None, help="Path to config.json")
    p_bak.add_argument("--list", action="store_true", help="List existing backups")
    p_bak.set_defaults(func=_cmd_backup)

    p_res = sub.add_parser("restore", help="Restore config.json from latest (or given) backup")
    p_res.add_argument("--config", default=None, help="Path to config.json")
    p_res.add_argument("--backup-file", default=None, help="Specific backup config.json path")
    p_res.set_defaults(func=_cmd_restore)

    p_prof = sub.add_parser("apply-profile", help="Apply purpose profile (file / script / python-advanced) to config.json")
    p_prof.add_argument("--config", default=None, help="Path to config.json")
    p_prof.add_argument("--profile", required=True, choices=("file", "script", "python-advanced"))
    p_prof.add_argument("--workspace", required=True, help="Workspace root directory")
    p_prof.add_argument("--scripts-dir", default=None, help="Optional read-only scripts dir for 'script' profile")
    p_prof.add_argument("--python-exe", default=None, help="Python executable path for presets")
    p_prof.add_argument("--confirm-advanced", action="store_true", help="Required for python-advanced (1B)")
    p_prof.set_defaults(func=_cmd_apply_profile)

    p_qs = sub.add_parser("quickstart", help="Two-question Chinese onboarding wizard with tunnel auto-fill & TOTP QR")
    p_qs.add_argument("--config", default=None, help="Path to config.json")
    p_qs.add_argument("--purpose", default="", choices=("", "file", "script", "python-advanced"))
    p_qs.add_argument("--network", default="", choices=("", "tailscale", "cloudflare", "local"))
    p_qs.add_argument("--workspace", default="")
    p_qs.add_argument("--public-url", default="")
    p_qs.add_argument("--port", type=int, default=8787)
    p_qs.add_argument("--no-totp", action="store_true")
    p_qs.add_argument("--confirm-advanced", action="store_true")
    p_qs.add_argument("--non-interactive", action="store_true")
    p_qs.add_argument("--json", action="store_true")
    p_qs.set_defaults(func=_cmd_quickstart)

    p_pair = sub.add_parser("pair", help="Open Gemini connectors page, watch oauth.db, and auto-lock DCR on binding")
    p_pair.add_argument("--config", default=None, help="Path to config.json")
    p_pair.add_argument("--timeout", type=int, default=180)
    p_pair.add_argument("--no-open", action="store_true")
    p_pair.add_argument("--no-clipboard", action="store_true")
    p_pair.add_argument("--no-auto-lock", action="store_true")
    p_pair.add_argument("--json", action="store_true")
    p_pair.set_defaults(func=_cmd_pair)

    p_ui = sub.add_parser("ui", help="Open on-demand loopback-only local status dashboard (127.0.0.1)")
    p_ui.add_argument("--config", default=None, help="Path to config.json")
    p_ui.add_argument("--port", type=int, default=8788)
    p_ui.add_argument("--no-open", action="store_true")
    p_ui.set_defaults(func=_cmd_ui)

    parsed = parser.parse_args(raw_argv)
    return int(parsed.func(parsed))


if __name__ == "__main__":
    raise SystemExit(main())
