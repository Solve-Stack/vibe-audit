# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

Only the latest release on the `main` branch receives security fixes.

---

## Reporting a Vulnerability

**Please do not open a public GitHub issue for live vulnerabilities or unpatched security flaws.**

Report security issues privately through either channel:

1. **GitHub Private Vulnerability Reporting** via the repository's **Security** tab (`https://github.com/Solve-Stack/vibe-audit/security/advisories/new`).
2. **Email:** `hello@solvestack.dev` with `[vibe-audit security]` in the subject line.

Include:
- Affected version and OS / Python version.
- Minimal reproduction steps or synthetic test fixture (never send real credentials).
- Potential impact (e.g., secret leakage in reports, symlink escape, output injection, bypass of a security rule).

We aim to acknowledge reports within **72 hours** and share a remediation plan or fix timeline as quickly as possible.

---

## Security Guarantees

`vibe-audit` is intentionally minimal so it can be audited easily:

- **Offline-first & zero telemetry:** No network requests are made at runtime; your source code never leaves your machine.
- **Zero runtime dependencies:** Uses only the Python 3.10+ standard library (smaller supply-chain surface).
- **Automatic secret redaction:**
  - `SEC001`–`SEC008` and `SEC011` mask matched secret tokens using a short prefix/suffix around `...REDACTED...` (or `[REDACTED]` for short values) and also redact additional secret tokens on the same line.
  - `SEC009` always emits `[REDACTED PRIVATE KEY]` without echoing PEM headers or key bodies.
  - `LSQ003` masks assigned values on `.env` / `.env.*` lines and runs secret masking on other matches.
- **Filesystem safety:**
  - Walks repositories with `followlinks=False`, skips file and directory symlinks, and checks resolved paths stay within the target root.
  - Ignores symlinked `.gitignore` and AI guardrail files.
  - Drops `--exclude` entries containing `..` traversal segments.
  - Caps individual scanned files at 1 MiB and skips common binary extensions and dependency/cache directories.
- **Output injection hardening:**
  - `format_text()` strips ANSI/C1 escape sequences, bidi overrides, newlines/tabs, and ASCII control characters from untrusted fields (`target`, `file`, `rule_id`, `category`, `message`, `remediation`, `snippet`).
  - `format_markdown()` additionally escapes `<`, `>`, `|`, and backticks so malicious filenames, SQL policy names, or code snippets cannot break GFM tables or inject HTML into `$GITHUB_STEP_SUMMARY` or PR comments.
  - `format_json()` serializes cleanly through Python's `json.dumps()`.

---

## Threat Model & Known Limitations

`vibe-audit` is a fast **static regex and heuristic pre-ship scanner**. Understand what it does and does not replace:

- **Not a substitute for secret rotation or history rewriting:** If a real secret is detected (or was ever committed), rotate/revoke it immediately and purge git history separately.
- **Heuristic coverage (false negatives & false positives):**
  - Secret detection relies on provider prefix patterns and entropy heuristics; custom unquoted secrets, encoded/split tokens, or secrets in binary files and files > 1 MiB may not be detected.
  - Generic high-entropy assignments (`SEC011`) are skipped in documentation files (`.md`, `.mdx`, `.rst`, `.txt`) to reduce example noise, though concrete provider patterns (`SEC001`–`SEC009`) are still checked on every line.
  - Supabase RLS checks operate on `.sql` migrations statically; runtime database grants, views, RPC `SECURITY DEFINER` functions, and dashboard-only policies are not inspected.
  - Webhook comment stripping handles standard JS/TS (`//`, `/* ... */`) and Python (`#`) comments outside quoted strings, but is not a full AST parser. Unconventional code constructs or dynamic middleware verification may need manual review.
- **Symlinks & OS behavior:** On Windows environments without symlink privileges or with unusual reparse points, containment checks provide defense-in-depth, though scanning untrusted third-party archives should always happen inside an isolated environment/container.
- **Not a penetration test:** Always complement static checks with dependency auditing, SAST/DAST, authz testing, and manual security review.

---

## CI Hardening Checklist

When integrating `vibe-audit` into GitHub Actions or other CI runners:

- [ ] Set explicit least-privilege permissions (`permissions: contents: read`) at the workflow level.
- [ ] Pin third-party actions (`actions/checkout`, `actions/setup-python`) to immutable full commit SHAs in production pipelines.
- [ ] Install `vibe-audit` from a pinned tag or commit SHA rather than a floating branch when strict reproducibility is required.
- [ ] Prefer `--format markdown --fail-on medium` (or `high`) to fail vulnerable pull requests early while keeping reports redacted.
- [ ] Never upload `.env` files, raw CI secrets, or unredacted build artifacts alongside audit reports.
- [ ] Run `vibe-audit` as a **read-only** step; do not grant write tokens to the audit job unless strictly required for commenting.
