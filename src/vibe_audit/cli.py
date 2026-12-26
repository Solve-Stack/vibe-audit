"""Command-line entrypoint for vibe-audit."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from vibe_audit import __version__
from vibe_audit.formatters import format_json, format_markdown, format_text, supports_color
from vibe_audit.scanner import scan_repository


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vibe-audit",
        description="Fast, zero-dependency pre-ship security & production audit CLI for AI-coded apps.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Path to the repository directory to scan (default: current directory).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("high", "medium", "low", "none"),
        default="high",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Relative directory or file path to exclude (repeatable, e.g. --exclude tests).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color output in text mode.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        result = scan_repository(args.path, exclude=tuple(args.exclude))
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # pragma: no cover - defensive fallback
        print(f"Unexpected error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        output = format_json(result)
    elif args.format == "markdown":
        output = format_markdown(result)
    else:
        output = format_text(result, use_color=supports_color(args.no_color))

    print(output)
    return 1 if result.should_fail(args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
