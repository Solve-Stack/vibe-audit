"""Rule 5: Risky AI coding agent / repository hygiene gaps."""

from __future__ import annotations

import re
from pathlib import Path

from vibe_audit.models import Finding, Severity

SCRIPT_EXTENSIONS = {".sh", ".bash", ".zsh", ".ps1", ".yml", ".yaml", ".json"}
SCRIPT_NAMES = {"makefile", "justfile", "package.json"}

DANGEROUS_COMMAND_PATTERNS: list[tuple[str, Severity, str, str, re.Pattern[str]]] = [
    (
        "HYG001",
        Severity.HIGH,
        "Dangerous recursive delete command ('rm -rf') targeting root, home, or unquoted variable.",
        "Avoid 'rm -rf /', 'rm -rf ~', or unquoted variable paths in scripts; use safe, explicit project-relative cleanup.",
        re.compile(r"""rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/(?:\s|$|\*|["'])|~|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?/?(?:\s|$|["']))"""),
    ),
    (
        "HYG002",
        Severity.MEDIUM,
        "Git hook bypass ('--no-verify') found in script or config.",
        "Remove '--no-verify' so pre-commit and pre-push security guardrails cannot be silently skipped by humans or AI agents.",
        re.compile(r"\bgit\s+(?:commit|push)\b[^\n]*--no-verify\b"),
    ),
    (
        "HYG003",
        Severity.MEDIUM,
        "Force-push to main/master branch detected in script or workflow.",
        "Use '--force-with-lease' on feature branches only and protect main/master from force pushes.",
        re.compile(r"\bgit\s+push\b[^\n]*(?:--force|-f)\b[^\n]*\b(?:main|master)\b"),
    ),
]


def _has_ai_guardrails(root: Path) -> bool:
    candidates = [
        root / "CLAUDE.md",
        root / "AGENTS.md",
        root / ".cursorrules",
        root / ".cursor" / "rules",
        root / ".github" / "copilot-instructions.md",
    ]
    for c in candidates:
        if c.is_symlink():
            continue
        if c.is_file():
            return True
        if c.is_dir() and any(c.iterdir()):
            return True
    return False


def check_hygiene(root: Path, files: list[Path]) -> list[Finding]:
    """Check .gitignore coverage, dangerous scripts, and AI agent guardrail presence."""
    findings: list[Finding] = []

    # 1. Check .gitignore presence and critical entries
    gitignore = root / ".gitignore"
    has_js = (root / "package.json").is_file()
    has_py = (root / "pyproject.toml").is_file() or (root / "requirements.txt").is_file()

    if gitignore.is_symlink() or not gitignore.is_file():
        findings.append(
            Finding(
                rule_id="HYG004",
                category="hygiene",
                severity=Severity.MEDIUM,
                file=".gitignore",
                line=1,
                message="Repository is missing a .gitignore file.",
                remediation="Add a .gitignore ignoring '.env', '.env.*', dependency folders (node_modules/, .venv/), and build artifacts.",
                snippet="",
            )
        )
    else:
        try:
            gi_entries = {
                line.strip()
                for line in gitignore.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line.strip() and not line.strip().startswith("#")
            }
        except OSError:
            gi_entries = set()

        missing: list[str] = []
        if not any(e in gi_entries for e in {".env", ".env*", ".env.*", "*.env", "/.env"}):
            missing.append(".env")
        if has_js and not any(e in gi_entries for e in {"node_modules", "node_modules/", "/node_modules", "/node_modules/"}):
            missing.append("node_modules/")
        if has_py and not any(e in gi_entries for e in {".venv", ".venv/", "venv", "venv/", "__pycache__", "__pycache__/"}):
            missing.append(".venv/ & __pycache__/")

        if missing:
            findings.append(
                Finding(
                    rule_id="HYG005",
                    category="hygiene",
                    severity=Severity.MEDIUM,
                    file=".gitignore",
                    line=1,
                    message=f".gitignore is missing critical entries: {', '.join(missing)}.",
                    remediation=f"Add {', '.join(missing)} to .gitignore to prevent leaking secrets or committing bloated artifacts.",
                    snippet="",
                )
            )

    # 2. Check for dangerous scripts (--no-verify, rm -rf, force push)
    for path in files:
        name = path.name.lower()
        if path.suffix.lower() not in SCRIPT_EXTENSIONS and name not in SCRIPT_NAMES:
            continue
        if name in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}:
            continue

        rel = path.relative_to(root).as_posix()
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        for lineno, line in enumerate(content.splitlines(), start=1):
            for rule_id, severity, message, remediation, pattern in DANGEROUS_COMMAND_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            category="hygiene",
                            severity=severity,
                            file=rel,
                            line=lineno,
                            message=message,
                            remediation=remediation,
                            snippet=line.strip()[:120],
                        )
                    )

    # 3. Check for AI coding agent guardrail files (CLAUDE.md / AGENTS.md / .cursor/rules)
    if not _has_ai_guardrails(root):
        findings.append(
            Finding(
                rule_id="HYG006",
                category="hygiene",
                severity=Severity.LOW,
                file=".",
                line=1,
                message="No AI coding agent guardrails found (missing CLAUDE.md, AGENTS.md, or .cursor/rules/).",
                remediation="Add a CLAUDE.md or .cursor/rules/production-guardrails.mdc defining security invariants (RLS, webhook verification, secret hygiene, no destructive shell commands).",
                snippet="",
            )
        )

    return findings
