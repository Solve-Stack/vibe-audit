"""Allow running vibe-audit via `python -m vibe_audit`."""

from vibe_audit.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
