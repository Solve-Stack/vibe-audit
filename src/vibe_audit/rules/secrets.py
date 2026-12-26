"""Rule 1: Hardcoded secrets, API keys, and unignored .env files."""

from __future__ import annotations

import fnmatch
import math
import re
from pathlib import Path

from vibe_audit.models import Finding, Severity

ENV_TEMPLATE_NAMES = {
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.schema",
}

PLACEHOLDER_TOKENS = (
    "your_",
    "your-",
    "example",
    "placeholder",
    "changeme",
    "replace_me",
    "replace-me",
    "insert_",
    "dummy",
    "fake",
    "test_key",
    "xxxxx",
    "000000",
    "123456",
    "<your",
    "${",
    "process.env",
    "os.environ",
    "os.getenv",
)

# Specific high-confidence secret patterns
SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "SEC001",
        "Hardcoded Stripe secret or restricted key",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    ),
    (
        "SEC002",
        "Hardcoded Stripe webhook signing secret",
        re.compile(r"\bwhsec_[A-Za-z0-9]{20,}\b"),
    ),
    (
        "SEC004",
        "Hardcoded Anthropic API key",
        re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{24,}\b"),
    ),
    (
        "SEC003",
        "Hardcoded OpenAI API key",
        re.compile(r"\bsk-(?:proj-|svcacct-|live-)?[A-Za-z0-9_-]{24,}\b"),
    ),
    (
        "SEC005",
        "Hardcoded AWS Access Key ID",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "SEC006",
        "Hardcoded GitHub personal access token",
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    ),
    (
        "SEC007",
        "Hardcoded Polar API access token or webhook secret",
        re.compile(r"\bpolar_(?:oat|whs)_[A-Za-z0-9_-]{20,}\b"),
    ),
    (
        "SEC008",
        "Hardcoded Supabase service_role key / JWT",
        re.compile(
            r"""(?:SUPABASE_SERVICE_ROLE_KEY|service_role_key|serviceRoleKey)\s*[:=]\s*['"]?(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})['"]?""",
            re.IGNORECASE,
        ),
    ),
    (
        "SEC009",
        "Hardcoded private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    ),
]

PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
REDACTED_MARKER = "...REDACTED..."
REDACTED_PRIVATE_KEY = "[REDACTED PRIVATE KEY]"

# Generic assignment pattern for high-entropy secrets
GENERIC_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|WEBHOOK_SECRET|CLIENT_SECRET|SIGNING_SECRET|DATABASE_URL))\s*[:=]\s*['"]([^'"\s]{20,})['"]"""
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _is_placeholder(value: str) -> bool:
    lower = value.lower()
    if any(tok in lower for tok in PLACEHOLDER_TOKENS):
        return True
    # Repeated single character or very low diversity
    if len(set(value)) <= 4:
        return True
    return False


def _redact_value(value: str) -> str:
    """Return a masked representation that never exposes the full secret value."""
    if not value or REDACTED_MARKER in value or value == "[REDACTED]":
        return value or "[REDACTED]"
    if len(value) < 12:
        return "[REDACTED]"
    if len(value) < 20:
        return f"{value[:4]}{REDACTED_MARKER}"
    prefix_len = 6 if len(value) >= 24 else 4
    return f"{value[:prefix_len]}{REDACTED_MARKER}{value[-4:]}"


def _redact_pattern_matches(text: str, pattern: re.Pattern[str]) -> str:
    def _replace(match: re.Match[str]) -> str:
        group_idx = match.lastindex or 0
        val = match.group(group_idx)
        if not val or REDACTED_MARKER in val or val == "[REDACTED]":
            return match.group(0)
        if group_idx == 0:
            return _redact_value(val)
        start, end = match.span(group_idx)
        base = match.start(0)
        return match.group(0)[: start - base] + _redact_value(val) + match.group(0)[end - base :]

    return pattern.sub(_replace, text)


def _mask_snippet(line: str, secret: str | None = None, *, is_private_key: bool = False) -> str:
    """Redact matched secrets, private keys, and any additional secret tokens on the same line."""
    trimmed = line.strip()
    if is_private_key or PRIVATE_KEY_HEADER_RE.search(trimmed):
        return REDACTED_PRIVATE_KEY

    masked = trimmed
    if secret and secret in masked:
        masked = masked.replace(secret, _redact_value(secret))

    for rule_id, _, pattern in SECRET_PATTERNS:
        if rule_id == "SEC009":
            continue
        masked = _redact_pattern_matches(masked, pattern)

    def _replace_generic(match: re.Match[str]) -> str:
        val = match.group(2)
        if REDACTED_MARKER in val or val == "[REDACTED]" or _is_placeholder(val):
            return match.group(0)
        start, end = match.span(2)
        base = match.start(0)
        return match.group(0)[: start - base] + _redact_value(val) + match.group(0)[end - base :]

    masked = GENERIC_ASSIGNMENT_RE.sub(_replace_generic, masked)

    if len(masked) > 120:
        masked = masked[:117] + "..."
    return masked


def _gitignore_matches(pattern: str, rel_path: str, filename: str) -> bool:
    """Check whether a single .gitignore pattern (without leading '!') matches a file."""
    pat = pattern.strip().replace("\\", "/")
    if not pat or pat.endswith("/"):
        return False
    while pat.startswith("./"):
        pat = pat[2:]
    if pat.startswith("**/"):
        sub = pat[3:]
        return fnmatch.fnmatchcase(filename, sub) or fnmatch.fnmatchcase(rel_path, pat)
    if pat.startswith("/"):
        return fnmatch.fnmatchcase(rel_path, pat[1:])
    if "/" in pat:
        return fnmatch.fnmatchcase(rel_path, pat)
    return fnmatch.fnmatchcase(filename, pat)


def _gitignore_ignores_env(root: Path, rel_path: str = ".env") -> bool:
    """Evaluate .gitignore with last-match-wins semantics (honoring '!' negation rules)."""
    gitignore = root / ".gitignore"
    if gitignore.is_symlink() or not gitignore.is_file():
        return False
    try:
        lines = gitignore.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return False
    norm_rel = rel_path.replace("\\", "/").lstrip("/")
    filename = Path(norm_rel).name
    ignored = False
    for raw in lines:
        entry = raw.strip()
        if not entry or entry.startswith("#"):
            continue
        is_negation = entry.startswith("!")
        pattern = entry[1:].strip() if is_negation else entry
        if not pattern:
            continue
        if _gitignore_matches(pattern, norm_rel, filename):
            ignored = not is_negation
    return ignored


def check_secrets(root: Path, files: list[Path]) -> list[Finding]:
    """Scan repository files for hardcoded secrets and unignored .env files."""
    findings: list[Finding] = []

    for path in files:
        rel = path.relative_to(root).as_posix()
        name = path.name.lower()

        # Check for committed / unignored .env files
        if (name == ".env" or name.startswith(".env.")) and name not in ENV_TEMPLATE_NAMES:
            env_ignored = _gitignore_ignores_env(root, rel)
            if not env_ignored:
                findings.append(
                    Finding(
                        rule_id="SEC010",
                        category="secrets",
                        severity=Severity.HIGH,
                        file=rel,
                        line=1,
                        message=f"Sensitive environment file '{rel}' is present and '{rel}' is not ignored in .gitignore.",
                        remediation="Add '.env' and '.env.*' (with '!.env.example') to .gitignore, remove tracked .env files with 'git rm --cached .env', and rotate exposed credentials.",
                        snippet=name,
                    )
                )
            # Do not double-report every key inside a local .env if it's already ignored
            if env_ignored:
                continue

        # Skip template env files from hardcoded-secret checks
        if name in ENV_TEMPLATE_NAMES:
            continue

        # Skip markdown/text docs from generic SEC011 checks to avoid example noise,
        # while still scanning all lines for concrete provider keys (SEC001-SEC009).
        is_doc = path.suffix.lower() in {".md", ".mdx", ".rst", ".txt"}

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        for lineno, line in enumerate(content.splitlines(), start=1):
            if not line.strip():
                continue

            matched_specific = False
            for rule_id, desc, pattern in SECRET_PATTERNS:
                for match in pattern.finditer(line):
                    matched_val = match.group(match.lastindex or 0)
                    if _is_placeholder(matched_val):
                        continue
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            category="secrets",
                            severity=Severity.HIGH,
                            file=rel,
                            line=lineno,
                            message=f"{desc} detected in source file.",
                            remediation="Move this credential to an environment variable, load it via process.env / os.environ, and rotate the exposed key immediately.",
                            snippet=_mask_snippet(
                                line,
                                secret=matched_val,
                                is_private_key=(rule_id == "SEC009"),
                            ),
                        )
                    )
                    matched_specific = True
                    break
                if matched_specific:
                    break

            if matched_specific or is_doc:
                continue

            # Generic high-entropy secret check
            gen_match = GENERIC_ASSIGNMENT_RE.search(line)
            if gen_match:
                var_name, val = gen_match.group(1), gen_match.group(2)
                if not _is_placeholder(val) and _shannon_entropy(val) >= 3.7:
                    findings.append(
                        Finding(
                            rule_id="SEC011",
                            category="secrets",
                            severity=Severity.HIGH,
                            file=rel,
                            line=lineno,
                            message=f"High-entropy secret hardcoded in '{var_name}'.",
                            remediation="Remove hardcoded secret values from source code; inject them at runtime via environment variables or a secret manager.",
                            snippet=_mask_snippet(line, secret=val),
                        )
                    )

    return findings
