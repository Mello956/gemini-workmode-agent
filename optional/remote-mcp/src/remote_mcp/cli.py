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


def main(argv: list[str] | None = None) -> int:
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

    parsed = parser.parse_args(raw_argv)
    return int(parsed.func(parsed))


if __name__ == "__main__":
    raise SystemExit(main())
