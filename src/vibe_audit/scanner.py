"""Repository file walker and audit orchestrator."""

from __future__ import annotations

import os
import time
from pathlib import Path

from vibe_audit.models import Finding, ScanResult
from vibe_audit.rules import (
    check_hygiene,
    check_lemonsqueezy,
    check_secrets,
    check_supabase_rls,
    check_webhooks,
)

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "dist",
    "build",
    "out",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".turbo",
    "coverage",
    "target",
    ".idea",
    ".vscode",
}

BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".svg",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".mp3",
    ".wav",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".pyc",
    ".pyo",
    ".db",
    ".sqlite",
    ".sqlite3",
}

MAX_FILE_BYTES = 1_048_576  # 1 MiB


def _normalize_excludes(exclude: tuple[str, ...]) -> tuple[str, ...]:
    """Normalize relative exclude paths and drop empty or '..' traversal entries."""
    norm: list[str] = []
    for raw in exclude:
        cleaned = raw.replace("\\", "/").strip("/")
        if not cleaned:
            continue
        parts = [p for p in cleaned.split("/") if p and p != "."]
        if not parts or any(p == ".." for p in parts):
            continue
        norm.append("/".join(parts))
    return tuple(norm)


def _is_within_root(path: Path, resolved_root: Path) -> bool:
    try:
        return path.resolve(strict=False).is_relative_to(resolved_root)
    except OSError:
        return False


def collect_files(root: Path, exclude: tuple[str, ...] = ()) -> list[Path]:
    """Walk root and collect scannable text files while skipping noisy/binary/excluded/symlink paths."""
    resolved_root = root.resolve()
    norm_excludes = _normalize_excludes(exclude)
    collected: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        base = Path(dirpath)
        rel_dir = base.relative_to(resolved_root).as_posix()
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                continue
            dpath = base / d
            if dpath.is_symlink() or not _is_within_root(dpath, resolved_root):
                continue
            cand = d if rel_dir == "." else f"{rel_dir}/{d}"
            if any(cand == ex or cand.startswith(f"{ex}/") for ex in norm_excludes):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fname in sorted(filenames):
            fpath = base / fname
            if fpath.is_symlink() or not _is_within_root(fpath, resolved_root):
                continue
            rel_file = fpath.relative_to(resolved_root).as_posix()
            if any(rel_file == ex or rel_file.startswith(f"{ex}/") for ex in norm_excludes):
                continue
            if fpath.suffix.lower() in BINARY_EXTENSIONS:
                continue
            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            collected.append(fpath)
    return collected


def scan_repository(target: str | Path, exclude: tuple[str, ...] = ()) -> ScanResult:
    """Run all vibe-audit checks against a local directory."""
    start = time.perf_counter()
    root = Path(target).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Target directory does not exist: {target}")

    files = collect_files(root, exclude=exclude)

    findings: list[Finding] = []
    findings.extend(check_secrets(root, files))
    findings.extend(check_supabase_rls(root, files))
    findings.extend(check_webhooks(root, files))
    findings.extend(check_lemonsqueezy(root, files))
    findings.extend(check_hygiene(root, files))

    # Deduplicate and sort deterministically: highest severity first, then file & line
    unique_findings = list(dict.fromkeys(findings))
    unique_findings.sort(key=lambda f: (-f.severity.rank, f.file, f.line, f.rule_id))

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return ScanResult(
        target=str(root),
        files_scanned=len(files),
        duration_ms=elapsed_ms,
        findings=unique_findings,
    )
