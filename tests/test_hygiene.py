"""Tests for Rule 5: AI agent & repository hygiene checks."""

import tempfile
import unittest
from pathlib import Path

from vibe_audit.scanner import scan_repository


class TestHygieneRule(unittest.TestCase):
    def test_flags_missing_gitignore_dangerous_scripts_and_missing_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "deploy.sh").write_text(
                """#!/usr/bin/env bash
                rm -rf /
                git commit -am "hotfix" --no-verify
                git push --force origin main
                """,
                encoding="utf-8",
            )

            result = scan_repository(tmp_path)
            hyg_ids = {f.rule_id for f in result.findings if f.category == "hygiene"}

            self.assertIn("HYG001", hyg_ids)  # rm -rf /
            self.assertIn("HYG002", hyg_ids)  # --no-verify
            self.assertIn("HYG003", hyg_ids)  # git push --force origin main
            self.assertIn("HYG004", hyg_ids)  # missing .gitignore
            self.assertIn("HYG006", hyg_ids)  # missing CLAUDE.md / .cursor/rules

    def test_passes_clean_hygiene_with_cursor_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / ".gitignore").write_text(".env\n.venv/\n__pycache__/\n", encoding="utf-8")
            (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\n', encoding="utf-8")
            rules_dir = tmp_path / ".cursor" / "rules"
            rules_dir.mkdir(parents=True)
            (rules_dir / "production-guardrails.mdc").write_text("# Guardrails\n", encoding="utf-8")

            result = scan_repository(tmp_path)
            hyg = [f for f in result.findings if f.category == "hygiene"]
            self.assertEqual(hyg, [])
