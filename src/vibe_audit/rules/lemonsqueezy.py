"""Rule 4: Deprecated Lemon Squeezy SDK/webhook/env references (March 31, 2027 shutdown)."""

from __future__ import annotations

import re
from pathlib import Path

from vibe_audit.models import Finding, Severity
from vibe_audit.rules.secrets import _mask_snippet, _redact_value

SCAN_EXTENSIONS = {
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".py",
    ".json",
    ".toml",
    ".txt",
    ".yaml",
    ".yml",
    ".env",
}

LS_PATTERNS: list[tuple[str, Severity, str, re.Pattern[str]]] = [
    (
        "LSQ001",
        Severity.HIGH,
        "Deprecated Lemon Squeezy SDK dependency/import detected (shutting down March 31, 2027).",
        re.compile(
            r"""(?i)(?:@lemonsqueezy/lemonsqueezy\.js|["']lemonsqueezy["']\s*:|^\s*lemonsqueezy\s*(?:>=|==|~=|!=)|^\s*import\s+lemonsqueezy\b|^\s*from\s+lemonsqueezy(?:\.\w+)?\s+import\b|\bfrom\s+['"]@?lemonsqueezy)"""
        ),
    ),
    (
        "LSQ002",
        Severity.HIGH,
        "Lemon Squeezy API endpoint detected (shutting down March 31, 2027).",
        re.compile(r"(?i)https?://api\.lemonsqueezy\.com"),
    ),
    (
        "LSQ003",
        Severity.MEDIUM,
        "Lemon Squeezy environment variable reference detected (shutting down March 31, 2027).",
        re.compile(r"\bLEMON_?SQUEEZY_[A-Z0-9_]+\b"),
    ),
]

REMEDIATION_MSG = (
    "Lemon Squeezy is shutting down on March 31, 2027. Migrate billing, checkout, and webhooks to Polar.sh "
    "(Merchant of Record) or Stripe Billing before the cutoff. See the Vibe-to-Prod Migration Guide for a drop-in adapter."
)


def _safe_snippet(line: str, is_env_file: bool) -> str:
    stripped = line.strip()
    if is_env_file and "=" in stripped and not stripped.startswith("#"):
        key, val = stripped.split("=", 1)
        raw_val = val.strip().strip("\"'")
        if raw_val and not raw_val.startswith("${"):
            return f"{key.strip()}={_redact_value(raw_val)}"[:120]
    return _mask_snippet(stripped)


def check_lemonsqueezy(root: Path, files: list[Path]) -> list[Finding]:
    """Flag deprecated Lemon Squeezy SDK, API, and env references."""
    findings: list[Finding] = []

    for path in files:
        name = path.name.lower()
        is_env_file = name == ".env" or name.startswith(".env.")
        if path.suffix.lower() not in SCAN_EXTENSIONS and not name.startswith(".env"):
            continue
        # Skip lockfiles to avoid huge noise
        if name in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "uv.lock"}:
            continue

        rel = path.relative_to(root).as_posix()
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        seen_rules_in_file: set[str] = set()
        for lineno, line in enumerate(content.splitlines(), start=1):
            for rule_id, severity, message, pattern in LS_PATTERNS:
                if rule_id in seen_rules_in_file:
                    continue
                if pattern.search(line):
                    seen_rules_in_file.add(rule_id)
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            category="lemonsqueezy_deprecation",
                            severity=severity,
                            file=rel,
                            line=lineno,
                            message=message,
                            remediation=REMEDIATION_MSG,
                            snippet=_safe_snippet(line, is_env_file=is_env_file),
                        )
                    )

    return findings
