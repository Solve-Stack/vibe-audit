"""Output formatters (text, json, markdown) for vibe-audit."""

from __future__ import annotations

import json
import os
import re
import sys

from vibe_audit.models import ScanResult, Severity

ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"
ANSI_RED = "\033[31m"
ANSI_YELLOW = "\033[33m"
ANSI_CYAN = "\033[36m"
ANSI_GREEN = "\033[32m"

# ANSI / C1 escape sequences (OSC, DCS/SOS/PM/APC, CSI, and 2-char ESC codes)
_ANSI_ESCAPE_RE = re.compile(
    r"(?:"
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c)"
    r"|\x1b[PX^_][^\x1b]*\x1b\\"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
    r")"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
_WHITESPACE_CTRL_RE = re.compile(r"[\r\n\t]+")


def _sanitize_terminal(text: str) -> str:
    """Strip ANSI escape sequences, control chars, and line breaks from untrusted output."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = _WHITESPACE_CTRL_RE.sub(" ", cleaned)
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
    return cleaned


def _sanitize_markdown(text: str) -> str:
    """Neutralize control chars, newlines, pipes, backticks, and HTML angle brackets for GFM."""
    cleaned = _sanitize_terminal(text)
    cleaned = cleaned.replace("<", "&lt;").replace(">", "&gt;")
    cleaned = cleaned.replace("|", "\\|")
    cleaned = cleaned.replace("`", "'")
    return cleaned


def supports_color(no_color_flag: bool = False) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR"):
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _paint(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{code}{text}{ANSI_RESET}"


def _severity_badge(severity: Severity, use_color: bool) -> str:
    label = f"[{severity.value.upper():<6}]"
    if severity == Severity.HIGH:
        return _paint(label, ANSI_BOLD + ANSI_RED, use_color)
    if severity == Severity.MEDIUM:
        return _paint(label, ANSI_BOLD + ANSI_YELLOW, use_color)
    return _paint(label, ANSI_CYAN, use_color)


def format_text(result: ScanResult, use_color: bool = True) -> str:
    """Format scan results as a clean, colorized terminal report."""
    counts = result.counts
    lines: list[str] = []
    header = _paint("vibe-audit", ANSI_BOLD, use_color)
    target = _sanitize_terminal(result.target)
    lines.append(f"{header} — Pre-Ship Production Audit")
    lines.append(_paint(f"Target: {target} ({result.files_scanned} files scanned in {result.duration_ms:.1f}ms)", ANSI_DIM, use_color))
    lines.append("")

    if not result.findings:
        ok = _paint("PASS", ANSI_BOLD + ANSI_GREEN, use_color)
        lines.append(f"{ok} No production-blocking issues detected.")
        return "\n".join(lines)

    for finding in result.findings:
        badge = _severity_badge(finding.severity, use_color)
        safe_file = _sanitize_terminal(finding.file)
        safe_rule = _sanitize_terminal(finding.rule_id)
        safe_cat = _sanitize_terminal(finding.category)
        safe_msg = _sanitize_terminal(finding.message)
        safe_rem = _sanitize_terminal(finding.remediation)
        loc = _paint(f"{safe_file}:{finding.line}", ANSI_BOLD, use_color)
        rule = _paint(f"({safe_rule} / {safe_cat})", ANSI_DIM, use_color)
        lines.append(f"{badge} {loc} {rule}")
        lines.append(f"         {safe_msg}")
        if finding.snippet:
            safe_snippet = _sanitize_terminal(finding.snippet)
            lines.append(_paint(f"         > {safe_snippet}", ANSI_DIM, use_color))
        lines.append(f"         Fix: {safe_rem}")
        lines.append("")

    summary_line = (
        f"Summary: {counts['total']} finding(s) — "
        f"{counts['high']} high, {counts['medium']} medium, {counts['low']} low."
    )
    lines.append(_paint(summary_line, ANSI_BOLD, use_color))
    lines.append(
        _paint(
            "Tip: Prevent these before they hit git with ready-made CLAUDE.md/.cursor/rules, pre-commit hooks & Polar.sh adapters (Vibe-to-Prod Pro Kit).",
            ANSI_DIM,
            use_color,
        )
    )
    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    """Format scan results as indented JSON."""
    return json.dumps(result.to_dict(), indent=2)


def format_markdown(result: ScanResult) -> str:
    """Format scan results as GitHub-Flavored Markdown (ideal for PR comments / CI summaries)."""
    counts = result.counts
    target = _sanitize_markdown(result.target)
    lines: list[str] = [
        "# vibe-audit Report",
        "",
        f"- **Target:** `{target}`",
        f"- **Files scanned:** {result.files_scanned}",
        f"- **Duration:** {result.duration_ms:.1f}ms",
        f"- **Findings:** **{counts['total']}** ({counts['high']} high, {counts['medium']} medium, {counts['low']} low)",
        "",
    ]

    if not result.findings:
        lines.append("> **PASS:** No production-blocking issues detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Severity | Rule | Location | Issue |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for f in result.findings:
        sev = f"**{f.severity.value.upper()}**" if f.severity == Severity.HIGH else f.severity.value.upper()
        rule_id = _sanitize_markdown(f.rule_id)
        file_loc = _sanitize_markdown(f"{f.file}:{f.line}")
        msg = _sanitize_markdown(f.message)
        lines.append(f"| {sev} | `{rule_id}` | `{file_loc}` | {msg} |")

    lines.append("")
    lines.append("## Remediation Details")
    lines.append("")
    for f in result.findings:
        rule_id = _sanitize_markdown(f.rule_id)
        file_loc = _sanitize_markdown(f"{f.file}:{f.line}")
        msg = _sanitize_markdown(f.message)
        rem = _sanitize_markdown(f.remediation)
        lines.append(f"### `{rule_id}` — `{file_loc}` ({f.severity.value.upper()})")
        lines.append(f"- **Issue:** {msg}")
        if f.snippet:
            snippet = _sanitize_markdown(f.snippet)
            lines.append(f"- **Snippet:** `{snippet}`")
        lines.append(f"- **Fix:** {rem}")
        lines.append("")

    return "\n".join(lines).rstrip()
