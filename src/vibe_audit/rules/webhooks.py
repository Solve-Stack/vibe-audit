"""Rule 3: Unsafe payment webhook handlers missing signature verification."""

from __future__ import annotations

import re
from pathlib import Path

from vibe_audit.models import Finding, Severity

CODE_EXTENSIONS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"}

WEBHOOK_PATH_RE = re.compile(r"(?i)(?:^|/|\\)(?:webhooks?|stripe|polar|lemonsqueezy|billing)(?:/|\\|\.|_|-)")
WEBHOOK_ROUTE_CODE_RE = re.compile(
    r"""(?i)(?:['"/]webhooks?['"/]|stripe-signature|x-signature|webhook-signature|checkout\.session\.completed|customer\.subscription\.|order_created|subscription_created|validateEvent|constructEvent)"""
)

PROVIDER_SIGNATURES: dict[str, tuple[re.Pattern[str], re.Pattern[str], str]] = {
    "Stripe": (
        re.compile(r"(?i)\bstripe\b"),
        re.compile(
            r"(?i)(?:constructEvent|constructEventAsync|stripe-signature|verifyHeader|Webhook\.construct_event)"
        ),
        "Verify every Stripe webhook with stripe.webhooks.constructEvent(rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET) before parsing the payload.",
    ),
    "Polar": (
        re.compile(r"(?i)\bpolar\b"),
        re.compile(
            r"(?i)(?:validateEvent|WebhookVerificationError|standardwebhooks|webhook-signature|verify_webhook|verify\()"
        ),
        "Verify Polar webhooks using @polar-sh/sdk/webhooks validateEvent() (Standard Webhooks) or standardwebhooks HMAC verification on the raw request body.",
    ),
    "Lemon Squeezy": (
        re.compile(r"(?i)(?:lemonsqueezy|lemon_squeezy|lemon-squeezy)"),
        re.compile(r"(?i)(?:x-signature|createHmac|hmac\.new|timingSafeEqual|compare_digest)"),
        "Verify X-Signature with HMAC-SHA256 + timing-safe comparison on the raw body (and plan migration off Lemon Squeezy before March 31, 2027).",
    ),
}

GENERIC_VERIFICATION_RE = re.compile(
    r"(?i)(?:constructEvent|validateEvent|createHmac|hmac\.new|timingSafeEqual|compare_digest|standardwebhooks|verifySignature|verify_signature|stripe-signature|webhook-signature|x-signature)"
)

HANDLER_ENTRY_RE = re.compile(
    r"""(?i)(?:export\s+(?:async\s+)?function\s+POST|app\.post\s*\(|router\.post\s*\(|@app\.post|@router\.post|def\s+.*webhook|req\.json\s*\(|request\.json\s*\(|await\s+request\.body\s*\()"""
)


_JS_COMMENT_OR_STRING_RE = re.compile(
    r"""(?P<str>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)|(?P<cmt>//[^\n]*|/\*[\s\S]*?\*/)"""
)
_PY_COMMENT_OR_STRING_RE = re.compile(
    r'''(?P<str>"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(?P<cmt>#[^\n]*)'''
)


def _strip_comments(content: str, suffix: str) -> str:
    """Strip single-line (and JS/TS block) comments while preserving string literals."""
    pattern = _PY_COMMENT_OR_STRING_RE if suffix.lower() == ".py" else _JS_COMMENT_OR_STRING_RE
    return pattern.sub(lambda m: m.group("str") if m.group("str") is not None else "", content)


def _first_handler_line(lines: list[str]) -> tuple[int, str]:
    for idx, line in enumerate(lines, start=1):
        if HANDLER_ENTRY_RE.search(line):
            return idx, line.strip()
    return 1, lines[0].strip() if lines else ""


def check_webhooks(root: Path, files: list[Path]) -> list[Finding]:
    """Detect Stripe/Polar/Lemon Squeezy webhook handlers missing signature verification."""
    findings: list[Finding] = []

    for path in files:
        if path.suffix.lower() not in CODE_EXTENSIONS:
            continue

        rel_path = path.relative_to(root)
        rel = rel_path.as_posix()
        # Skip test files inside the scanned repository
        if any(part in {"tests", "test", "__tests__"} for part in rel_path.parts) or ".test." in path.name or ".spec." in path.name:
            continue

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        stripped_content = _strip_comments(content, path.suffix)

        is_webhook_file = bool(WEBHOOK_PATH_RE.search(rel)) or bool(WEBHOOK_ROUTE_CODE_RE.search(stripped_content))
        if not is_webhook_file:
            continue

        # Must look like an actual HTTP route/handler receiving POST/body
        if not HANDLER_ENTRY_RE.search(stripped_content):
            continue

        lines = content.splitlines()
        lineno, snippet = _first_handler_line(lines)

        matched_provider = False
        for provider, (provider_re, verify_re, remediation) in PROVIDER_SIGNATURES.items():
            if provider_re.search(rel) or provider_re.search(stripped_content):
                matched_provider = True
                if not verify_re.search(stripped_content):
                    findings.append(
                        Finding(
                            rule_id="WHK001",
                            category="webhooks",
                            severity=Severity.HIGH,
                            file=rel,
                            line=lineno,
                            message=f"{provider} webhook handler parses requests without signature verification.",
                            remediation=remediation,
                            snippet=snippet,
                        )
                    )
                break

        if not matched_provider and "webhook" in rel.lower():
            if not GENERIC_VERIFICATION_RE.search(stripped_content):
                findings.append(
                    Finding(
                        rule_id="WHK002",
                        category="webhooks",
                        severity=Severity.HIGH,
                        file=rel,
                        line=lineno,
                        message="Webhook handler does not appear to verify request signatures (HMAC / provider SDK).",
                        remediation="Verify the cryptographic webhook signature against the raw request body using timing-safe comparison before processing events.",
                        snippet=snippet,
                    )
                )

    return findings
