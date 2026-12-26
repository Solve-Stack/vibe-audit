# vibe-audit (by SolveStack)

**Ship AI-generated ("vibe-coded") apps without shipping leaked keys, wide-open Supabase tables, unverified webhooks, or dead billing SDKs.**

Built by [SolveStack](https://solve-stack.github.io) · Source: [`github.com/Solve-Stack/vibe-audit`](https://github.com/Solve-Stack/vibe-audit) · Security Policy: [SECURITY.md](./SECURITY.md)

`vibe-audit` is a fast, zero-dependency, offline-first CLI that scans any local repository in milliseconds and flags the exact production blockers that Cursor, Claude Code, Bolt, Lovable, and v0 routinely leave behind.

- **Zero runtime dependencies** (pure Python 3.10+ stdlib)
- **Offline & private** (scans local files only, zero telemetry, never uploads your code)
- **Secret-safe reports** (automatically redacts matched tokens, private keys, and `.env` values across `text`, `json`, and `markdown` outputs)
- **CI-hardened** (skips symlinks, ignores `..` path-traversal excludes, neutralizes ANSI/control sequences in terminal output, and escapes Markdown/HTML injection in PR comments & `$GITHUB_STEP_SUMMARY`)
- **MIT Licensed**

---

## Quickstart

Run instantly with [`uv`](https://docs.astral.sh/uv/) (no permanent install required):

```bash
uvx vibe-audit .
```

Or install directly from GitHub (`uv tool` / `pip`):

```bash
uv tool install git+https://github.com/Solve-Stack/vibe-audit.git
vibe-audit ./my-saas-app
```

Or run from a local clone without installing:

```bash
PYTHONPATH=src python -m vibe_audit .
```

---

## CLI Reference

```text
vibe-audit [path] [--format {text,json,markdown}] [--fail-on {high,medium,low,none}]
                  [--exclude PATH ...] [--no-color] [--version] [--help]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `path` | `.` | Local directory to scan recursively (non-directories exit with code `2`). |
| `--format` | `text` | Output format: `text`, `json`, or `markdown` (GitHub-Flavored Markdown). |
| `--fail-on` | `high` | Exit with code `1` if any finding meets or exceeds this severity (`high`, `medium`, `low`, or `none`). |
| `--exclude` | *(none)* | Relative file or directory path to skip (repeatable, e.g. `--exclude tests --exclude scripts`). Entries containing `..` traversal segments are ignored. |
| `--no-color` | `false` | Disable ANSI color codes in `text` output (also honored when `NO_COLOR` env var is set). |
| `--version` | — | Print `vibe-audit` version and exit. |
| `--help` | — | Show CLI help and exit. |

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Scan passed (no findings at or above `--fail-on` severity). |
| `1` | One or more findings met or exceeded `--fail-on` severity. |
| `2` | Invalid target path or unexpected runtime error. |

---

## Security & Secret Redaction Guarantee

`vibe-audit` is designed to be safe to run in local terminals, CI logs, and public pull-request comments:

1. **Offline-first, zero telemetry:** No network calls are made and no external packages are executed at runtime.
2. **Automatic secret redaction:** Matched secret tokens (`SEC001`–`SEC008`, `SEC011`) and `.env` assignment values (`LSQ003`) are masked (showing only a short prefix/suffix around `...REDACTED...` or `[REDACTED]`). Private key blocks (`SEC009`) always render as `[REDACTED PRIVATE KEY]`. Additional secrets on the same line are redacted too.
3. **Symlink & traversal protection:** File and directory symlinks are skipped (`followlinks=False` plus containment checks inside the target root), `.gitignore` and AI guardrail symlinks are ignored, and `--exclude` entries containing `..` segments are dropped.
4. **Output injection defenses:** `format_text()` strips ANSI/C1 escape sequences, bidi overrides, and ASCII control characters from untrusted values. `format_markdown()` escapes `|`, backticks, `<`/`>`, and newlines so malicious filenames, SQL identifiers, or code snippets cannot spoof Markdown tables or inject HTML into `$GITHUB_STEP_SUMMARY`.

> Redaction prevents accidental log re-exposure, **not** compromise. Always rotate any key that was written to disk or committed to git history. See [SECURITY.md](./SECURITY.md) for the full threat model.

---

## Rules Reference

### Secrets & Environment Files (`SEC001`–`SEC011`)

| Rule | Severity | Detection |
| :--- | :--- | :--- |
| `SEC001` | High | Hardcoded Stripe secret or restricted key (`sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`). |
| `SEC002` | High | Hardcoded Stripe webhook signing secret (`whsec_`). |
| `SEC003` | High | Hardcoded OpenAI API key (`sk-...`). |
| `SEC004` | High | Hardcoded Anthropic API key (`sk-ant-...`). |
| `SEC005` | High | Hardcoded AWS Access Key ID (`AKIA...`, `ASIA...`). |
| `SEC006` | High | Hardcoded GitHub personal access token (`ghp_...`, `github_pat_...`). |
| `SEC007` | High | Hardcoded Polar API access token (`polar_oat_...`) or webhook secret (`polar_whs_...`). |
| `SEC008` | High | Hardcoded Supabase `service_role` key / JWT assignment. |
| `SEC009` | High | Hardcoded private key block (`RSA`, `EC`, `DSA`, `OPENSSH`, `ENCRYPTED`, or generic PEM header). |
| `SEC010` | High | Sensitive `.env` / `.env.*` file present and not ignored by `.gitignore` (last-match-wins, honoring `!` negation such as `!.env`). |
| `SEC011` | High | Generic high-entropy hardcoded secret assignment (Shannon entropy ≥ 3.7; skipped in `.md`/`.mdx`/`.rst`/`.txt`, while `SEC001`–`SEC009` are still checked in docs). |

### Supabase Row Level Security (`RLS001`–`RLS003`)

| Rule | Severity | Detection |
| :--- | :--- | :--- |
| `RLS001` | High | `CREATE TABLE` in SQL migrations without `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`. |
| `RLS002` | Medium | Table enables RLS but has no `CREATE POLICY` statements in migrations. |
| `RLS003` | High | Overly permissive RLS policy using `FOR ALL` with `USING (true)`. |

### Payment Webhook Verification (`WHK001`–`WHK002`)

Single-line (`//`, `#`) and JS/TS block (`/* ... */`) comments are stripped outside string literals before checking signature verification so commented-out checks cannot falsely pass.

| Rule | Severity | Detection |
| :--- | :--- | :--- |
| `WHK001` | High | Stripe, Polar, or Lemon Squeezy webhook handler parses requests without provider signature verification. |
| `WHK002` | High | Generic webhook route handler without apparent cryptographic signature verification (HMAC / timing-safe compare). |

### Lemon Squeezy Deprecation (`LSQ001`–`LSQ003`)

| Rule | Severity | Detection |
| :--- | :--- | :--- |
| `LSQ001` | High | Deprecated Lemon Squeezy SDK dependency or import (shutting down **March 31, 2027**). |
| `LSQ002` | High | Lemon Squeezy API endpoint (`https://api.lemonsqueezy.com`). |
| `LSQ003` | Medium | Lemon Squeezy environment variable reference (`LEMONSQUEEZY_*` / `LEMON_SQUEEZY_*`). |

### AI Agent & Repository Hygiene (`HYG001`–`HYG006`)

| Rule | Severity | Detection |
| :--- | :--- | :--- |
| `HYG001` | High | Dangerous recursive delete (`rm -rf` targeting `/`, `~`, or unquoted variable). |
| `HYG002` | Medium | Git hook bypass (`--no-verify`) in scripts or configs. |
| `HYG003` | Medium | Force-push (`--force` / `-f`) to `main` or `master`. |
| `HYG004` | Medium | Repository is missing a `.gitignore` file. |
| `HYG005` | Medium | `.gitignore` is missing critical entries (`.env`, `node_modules/`, `.venv/` / `__pycache__/`). |
| `HYG006` | Low | Missing AI coding agent guardrail file (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/`, or `.github/copilot-instructions.md`). |

---

## GitHub Actions CI Integration

Add a least-privilege workflow that posts a redacted Markdown summary to `$GITHUB_STEP_SUMMARY` and fails PRs on `high` or `medium` findings:

```yaml
name: Vibe Audit

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4 # Pin to a full commit SHA in production workflows

      - uses: actions/setup-python@v5 # Pin to a full commit SHA in production workflows
        with:
          python-version: "3.12"

      - name: Install vibe-audit
        run: pip install git+https://github.com/Solve-Stack/vibe-audit.git

      - name: Run pre-ship audit
        run: |
          vibe-audit . --format markdown --fail-on medium >> "$GITHUB_STEP_SUMMARY"
```

Export structured JSON for custom pipelines:

```bash
vibe-audit . --format json --fail-on high > audit-report.json
```

---

## Sample Output

```text
vibe-audit — Pre-Ship Production Audit
Target: /repos/my-vibe-saas (14 files scanned in 8.4ms)

[HIGH  ] .env:1 (SEC010 / secrets)
         Sensitive environment file '.env' is present and '.env' is not ignored in .gitignore.
         > .env
         Fix: Add '.env' and '.env.*' (with '!.env.example') to .gitignore, remove tracked .env files with 'git rm --cached .env', and rotate exposed credentials.

[HIGH  ] app/api/webhooks/stripe/route.ts:4 (SEC001 / secrets)
         Hardcoded Stripe secret or restricted key detected in source file.
         > const stripe = new Stripe("sk_liv...REDACTED...cdef");
         Fix: Move this credential to an environment variable, load it via process.env / os.environ, and rotate the exposed key immediately.

[HIGH  ] supabase/migrations/001_init.sql:2 (RLS001 / supabase_rls)
         Table 'public.invoices' is created without 'ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;'.
         Fix: Enable RLS on 'public.invoices' immediately in the migration and add explicit SELECT/INSERT/UPDATE/DELETE policies scoped to auth.uid().

Summary: 3 finding(s) — 3 high, 0 medium, 0 low.
```

---

## Resumo em Português (PT-BR)

O **`vibe-audit`** (da [SolveStack](https://solve-stack.github.io)) é uma CLI gratuita (MIT), 100% offline e **sem dependências externas** (Python 3.10+) para auditar rapidamente projetos criados com IA (Cursor, Claude Code, Bolt, Lovable, v0) antes do deploy:

- **Segredos e `.env` (`SEC001`–`SEC011`):** detecta chaves hardcoded (Stripe, OpenAI, Anthropic, AWS, GitHub, Polar `polar_oat_`/`polar_whs_`, Supabase `service_role`, chaves privadas) e `.env` não ignorados (respeitando regras de negação como `!.env`). **Redige automaticamente** todos os segredos antes de exibir no terminal, JSON ou Markdown.
- **Supabase RLS (`RLS001`–`RLS003`):** alerta tabelas sem `ENABLE ROW LEVEL SECURITY`, sem `CREATE POLICY` ou com políticas abertas `FOR ALL USING (true)`.
- **Webhooks de pagamento (`WHK001`–`WHK002`):** detecta handlers sem verificação criptográfica de assinatura (ignorando verificações comentadas com `//`, `#` ou `/* */`).
- **Descontinuação do Lemon Squeezy (`LSQ001`–`LSQ003`):** aponta SDK, API e variáveis de ambiente com alerta para o encerramento em **31 de março de 2027**.
- **Higiene e guardrails de IA (`HYG001`–`HYG006`):** verifica `.gitignore`, comandos perigosos (`rm -rf`, `--no-verify`, force-push) e presença de `CLAUDE.md` / `AGENTS.md` / `.cursor/rules/`.

Veja [SECURITY.md](./SECURITY.md) para detalhes do modelo de ameaças e reporte responsável de vulnerabilidades.

---

## Want to Prevent These Before They Happen?

`vibe-audit` catches production issues *after* your AI coding agent writes them.

If you want to stop Cursor, Claude Code, and Codex from introducing these bugs in the first place — and migrate off Lemon Squeezy in an afternoon — check out the [**"Vibe-to-Prod" AI Coding Guardrails & Pre-Ship Audit Kit by SolveStack**](https://otavioprado.gumroad.com/l/sibtzs) ($39 Solo / $69 Team):

- **Battle-tested `CLAUDE.md`, `AGENTS.md`, and `.cursor/rules/production-guardrails.mdc`** templates for Next.js/TS, Python/FastAPI, and Supabase.
- **Drop-in Git pre-commit & AI shell-safety hooks** that physically block `.env` commits, `DROP TABLE`, `git push --force`, and `rm -rf /`.
- **Complete Lemon Squeezy → Polar.sh Migration Kit**: checklist + production TypeScript (Next.js) and Python (FastAPI) webhook adapters with Standard Webhooks verification.

---

## License

MIT — see [LICENSE](./LICENSE).
