"""Read-side secret content scanner and redactor.

Scans text content before returning it to remote MCP clients to prevent accidental
leakage of hardcoded private keys, cloud/API tokens, or credentials inside allowed
source code or text files.

Design principles:
- Never echo raw secret values in error messages or audit logs.
- Report exact file path, 1-indexed line number, and matched rule type.
- Provide actionable alternatives (move to .env/env vars, or use redact_secrets=True).
- Keep force-allow control strictly in the host owner's hands:
  1) Inline owner marker on harmless dummy lines: `secret-scan: ignore`
  2) Host-side config allowlist: `security.secret_scan_allowlist`
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Iterable

INLINE_IGNORE_MARKER = "secret-scan: ignore"

_PLACEHOLDER_MARKERS = (
    "example",
    "sample",
    "dummy",
    "placeholder",
    "changeme",
    "replace_me",
    "your_",
    "fake_",
    "test_",
    "xxxx",
    "****",
)


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    description: str
    pattern: re.Pattern[str]
    group: int = 0


@dataclass(frozen=True)
class SecretFinding:
    line: int
    rule: str
    description: str


SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="PEM_PRIVATE_KEY",
        description="PEM private key header",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
    ),
    SecretRule(
        rule_id="GITHUB_TOKEN",
        description="GitHub personal/OAuth/fine-grained access token",
        pattern=re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    SecretRule(
        rule_id="GOOGLE_API_KEY",
        description="Google API key (AIza...)",
        pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ),
    SecretRule(
        rule_id="ANTHROPIC_API_KEY",
        description="Anthropic API key (sk-ant-...)",
        pattern=re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
    ),
    SecretRule(
        rule_id="OPENAI_API_KEY",
        description="OpenAI-style API key (sk-...)",
        pattern=re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}\b"),
    ),
    SecretRule(
        rule_id="AWS_ACCESS_KEY_ID",
        description="AWS access key ID (AKIA/ASIA...)",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    SecretRule(
        rule_id="SLACK_TOKEN",
        description="Slack token (xox...)",
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
    ),
    SecretRule(
        rule_id="JWT_TOKEN",
        description="JSON Web Token (JWT)",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    SecretRule(
        rule_id="CONNECTION_URI_SECRET",
        description="Connection URI with embedded password",
        pattern=re.compile(r"""\b[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@'"]+:([^\s@/'"]{6,})@[^\s'"]+"""),
        group=1,
    ),
    SecretRule(
        rule_id="GENERIC_SECRET_ASSIGNMENT",
        description="Hardcoded secret/password/API key assignment",
        pattern=re.compile(
            r"""(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|bot[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret|webhook[_-]?secret|jwt[_-]?secret|(?:db|database|master|admin|root|user)?[_-]?password|passwd|pwd)\s*[:=]\s*["']([^\s"']{12,})["']"""
        ),
        group=1,
    ),
)


def _looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    if any(m in low for m in _PLACEHOLDER_MARKERS):
        return True
    if len(set(low)) <= 3:
        return True
    return False


def is_path_secret_scan_allowlisted(
    root_id: str,
    rel_posix: str,
    allowlist: Iterable[str],
) -> bool:
    """Return True if host owner explicitly allowlisted this relative path or root:path."""
    rel_norm = rel_posix.replace("\\", "/").lstrip("./").lower()
    qualified = f"{root_id.lower()}:{rel_norm}"
    for raw_pat in allowlist:
        pat = raw_pat.strip().replace("\\", "/").lstrip("./").lower()
        if not pat:
            continue
        if ":" in pat:
            if fnmatch.fnmatch(qualified, pat):
                return True
        else:
            if fnmatch.fnmatch(rel_norm, pat):
                return True
    return False


def scan_lines_for_secrets(
    lines: Iterable[tuple[int, str]],
    *,
    max_findings: int = 20,
) -> list[SecretFinding]:
    """Scan (1-indexed line_no, raw_line_text) pairs and return detected secret findings."""
    findings: list[SecretFinding] = []
    for line_no, text in lines:
        if INLINE_IGNORE_MARKER in text:
            continue
        for rule in SECRET_RULES:
            for m in rule.pattern.finditer(text):
                matched = m.group(rule.group)
                if rule.rule_id == "GENERIC_SECRET_ASSIGNMENT" and _looks_like_placeholder(matched):
                    continue
                findings.append(SecretFinding(line=line_no, rule=rule.rule_id, description=rule.description))
                break
            if len(findings) >= max_findings:
                return findings
    return findings


def redact_line_secrets(line_no: int, text: str) -> tuple[str, list[SecretFinding]]:
    """Redact any matched secret spans in a single line, returning (redacted_text, findings)."""
    if INLINE_IGNORE_MARKER in text:
        return text, []

    out = text
    findings: list[SecretFinding] = []
    for rule in SECRET_RULES:
        def _repl(match: re.Match[str], _rule: SecretRule = rule) -> str:
            val = match.group(_rule.group)
            if _rule.rule_id == "GENERIC_SECRET_ASSIGNMENT" and _looks_like_placeholder(val):
                return match.group(0)
            findings.append(SecretFinding(line=line_no, rule=_rule.rule_id, description=_rule.description))
            tag = f"[REDACTED:{_rule.rule_id}]"
            if _rule.group == 0:
                return tag
            full = match.group(0)
            start = match.start(_rule.group) - match.start(0)
            end = match.end(_rule.group) - match.start(0)
            return full[:start] + tag + full[end:]

        out = rule.pattern.sub(_repl, out)
    return out, findings


def mask_line_secrets_for_search(line_no: int, text: str) -> tuple[str, str, bool]:
    """Return (redacted_display_line, masked_null_line, had_findings) to prevent blind search oracles."""
    if INLINE_IGNORE_MARKER in text:
        return text, text, False

    redacted_out = text
    masked_out = text
    had_findings = False

    for rule in SECRET_RULES:
        def _make_repl(is_null: bool, _rule: SecretRule = rule):
            def _repl(match: re.Match[str]) -> str:
                nonlocal had_findings
                val = match.group(_rule.group)
                if _rule.rule_id == "GENERIC_SECRET_ASSIGNMENT" and _looks_like_placeholder(val):
                    return match.group(0)
                if not is_null:
                    had_findings = True
                token = "\x00" if is_null else f"[REDACTED:{_rule.rule_id}]"
                if _rule.group == 0:
                    return token
                full = match.group(0)
                start = match.start(_rule.group) - match.start(0)
                end = match.end(_rule.group) - match.start(0)
                return full[:start] + token + full[end:]
            return _repl

        redacted_out = rule.pattern.sub(_make_repl(False), redacted_out)
        masked_out = rule.pattern.sub(_make_repl(True), masked_out)

    return redacted_out, masked_out, had_findings


def build_secret_block_payload(
    root_id: str,
    rel_posix: str,
    findings: list[SecretFinding],
) -> dict[str, object]:
    """Build a structured, actionable block payload without ever leaking raw secret values."""
    locations = ", ".join(f"line {f.line} ({f.rule})" for f in findings[:5])
    if len(findings) > 5:
        locations += f", ... (+{len(findings) - 5} more)"

    return {
        "error": "SECRET_DETECTED",
        "root_id": root_id,
        "path": rel_posix,
        "message": (
            f"Blocked reading '{rel_posix}' because potential secret(s) were detected at: {locations}. "
            "Raw secret values are never echoed."
        ),
        "findings": [
            {"line": f.line, "rule": f.rule, "description": f.description}
            for f in findings
        ],
        "alternatives": [
            "Recommended: move real credentials out of source/text files into .env or environment variables.",
            "Safe redacted read: re-call read_file with redact_secrets=True to inspect the file with matched secrets replaced by [REDACTED:<RULE>].",
            f"False positive (single dummy/example line): host owner can append '# {INLINE_IGNORE_MARKER}' (or '// {INLINE_IGNORE_MARKER}') to that line.",
            f"Force-allow entire file (host owner only): add '{rel_posix}' (or '{root_id}:{rel_posix}') to security.secret_scan_allowlist in config.json.",
        ],
    }
