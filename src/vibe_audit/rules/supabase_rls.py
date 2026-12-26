"""Rule 2: Supabase SQL migrations missing Row Level Security (RLS) or policies."""

from __future__ import annotations

import re
from pathlib import Path

from vibe_audit.models import Finding, Severity

CREATE_TABLE_RE = re.compile(
    r"""(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?)\.)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?"""
)

ENABLE_RLS_RE = re.compile(
    r"""(?i)\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?)\.)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b"""
)

CREATE_POLICY_RE = re.compile(
    r"""(?i)\bCREATE\s+POLICY\s+(?:"[^"]+"|\S+)\s+ON\s+(?:(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?)\.)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?"""
)

PERMISSIVE_ALL_POLICY_RE = re.compile(
    r"""(?is)\bCREATE\s+POLICY\s+(?:"([^"]+)"|(\S+))\s+ON\s+(?:(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?)\.)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?[^;]*\bFOR\s+ALL\b[^;]*\bUSING\s*\(\s*true\s*\)"""
)

INTERNAL_SCHEMAS = {"auth", "storage", "realtime", "extensions", "pg_catalog", "information_schema"}


def _normalize_table(schema: str | None, table: str) -> str:
    sch = (schema or "public").lower()
    return f"{sch}.{table.lower()}"


def check_supabase_rls(root: Path, files: list[Path]) -> list[Finding]:
    """Verify that SQL migrations creating tables enable RLS and define policies."""
    sql_files = [p for p in files if p.suffix.lower() == ".sql"]
    if not sql_files:
        return []

    created_tables: dict[str, tuple[str, int, str]] = {}
    rls_enabled: set[str] = set()
    policies_defined: set[str] = set()
    findings: list[Finding] = []

    for path in sql_files:
        rel = path.relative_to(root).as_posix()
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        # Strip single-line SQL comments for reliable pattern scanning while keeping line numbers
        lines = content.splitlines()
        cleaned_lines = [re.sub(r"--.*$", "", ln) for ln in lines]
        cleaned = "\n".join(cleaned_lines)

        for lineno, line in enumerate(cleaned_lines, start=1):
            # Ignore CREATE TEMP / TEMPORARY TABLE
            if re.search(r"(?i)\bCREATE\s+(?:TEMP|TEMPORARY)\s+TABLE\b", line):
                continue
            for m in CREATE_TABLE_RE.finditer(line):
                schema, table = m.group(1), m.group(2)
                if schema and schema.lower() in INTERNAL_SCHEMAS:
                    continue
                fq = _normalize_table(schema, table)
                if fq not in created_tables:
                    created_tables[fq] = (rel, lineno, lines[lineno - 1].strip())

        for m in ENABLE_RLS_RE.finditer(cleaned):
            rls_enabled.add(_normalize_table(m.group(1), m.group(2)))

        for m in CREATE_POLICY_RE.finditer(cleaned):
            policies_defined.add(_normalize_table(m.group(1), m.group(2)))

        for m in PERMISSIVE_ALL_POLICY_RE.finditer(cleaned):
            policy_name = m.group(1) or m.group(2) or "unnamed"
            fq = _normalize_table(m.group(3), m.group(4))
            lineno = cleaned[: m.start()].count("\n") + 1
            findings.append(
                Finding(
                    rule_id="RLS003",
                    category="supabase_rls",
                    severity=Severity.HIGH,
                    file=rel,
                    line=lineno,
                    message=f"Overly permissive RLS policy '{policy_name}' on '{fq}' uses FOR ALL with USING (true).",
                    remediation=f"Restrict policy '{policy_name}' on '{fq}' to authenticated owners (e.g. USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id)).",
                    snippet=lines[lineno - 1].strip() if lineno <= len(lines) else "",
                )
            )

    for fq, (rel, lineno, snippet) in created_tables.items():
        if fq not in rls_enabled:
            findings.append(
                Finding(
                    rule_id="RLS001",
                    category="supabase_rls",
                    severity=Severity.HIGH,
                    file=rel,
                    line=lineno,
                    message=f"Table '{fq}' is created without 'ALTER TABLE {fq} ENABLE ROW LEVEL SECURITY;'.",
                    remediation=f"Enable RLS on '{fq}' immediately in the migration and add explicit SELECT/INSERT/UPDATE/DELETE policies scoped to auth.uid().",
                    snippet=snippet,
                )
            )
        elif fq not in policies_defined:
            findings.append(
                Finding(
                    rule_id="RLS002",
                    category="supabase_rls",
                    severity=Severity.MEDIUM,
                    file=rel,
                    line=lineno,
                    message=f"Table '{fq}' enables RLS but has no CREATE POLICY statements in migrations.",
                    remediation=f"Add explicit RLS policies for '{fq}' so client access rules are version-controlled and intentional (default-deny blocks all anon/authenticated queries).",
                    snippet=snippet,
                )
            )

    return findings
