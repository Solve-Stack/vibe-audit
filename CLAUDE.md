# CLAUDE.md — vibe-audit Development Guardrails (SolveStack)

- Keep `vibe-audit` zero-dependency (Python 3.10+ stdlib only for runtime).
- Never commit real credentials or unignored `.env` files; test fixtures must use synthetic placeholders only.
- Run `python -m unittest discover -s tests -v` and `python -m vibe_audit . --exclude tests --fail-on low` before committing.
