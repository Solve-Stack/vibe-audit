"""End-to-end CLI and fixture integration tests."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from vibe_audit.cli import main
from vibe_audit.formatters import format_markdown, format_text
from vibe_audit.models import Finding, ScanResult, Severity
from vibe_audit.scanner import collect_files, scan_repository

FIXTURES = Path(__file__).parent / "fixtures"


class TestCliIntegration(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_vulnerable_fixture_fails_and_emits_json(self) -> None:
        exit_code, stdout, _ = self._run_cli(
            [str(FIXTURES / "vulnerable_app"), "--format", "json", "--fail-on", "high"]
        )
        self.assertEqual(exit_code, 1)
        payload = json.loads(stdout)
        self.assertGreaterEqual(payload["summary"]["high"], 6)
        categories = {f["category"] for f in payload["findings"]}
        self.assertEqual(
            categories,
            {
                "secrets",
                "supabase_rls",
                "webhooks",
                "lemonsqueezy_deprecation",
                "hygiene",
            },
        )
        rule_ids = {f["rule_id"] for f in payload["findings"]}
        self.assertIn("WHK001", rule_ids)
        self.assertIn("HYG001", rule_ids)

    def test_cli_clean_fixture_passes_all_formats(self) -> None:
        for fmt in ("text", "json", "markdown"):
            exit_code, stdout, _ = self._run_cli(
                [str(FIXTURES / "clean_app"), "--format", fmt, "--fail-on", "low", "--no-color"]
            )
            self.assertEqual(exit_code, 0)
            if fmt == "json":
                payload = json.loads(stdout)
                self.assertEqual(payload["summary"]["total"], 0)
            elif fmt == "markdown":
                self.assertIn("# vibe-audit Report", stdout)
                self.assertIn("PASS", stdout)
            else:
                self.assertIn("PASS", stdout)

    def test_cli_fail_on_none_returns_zero(self) -> None:
        exit_code, stdout, _ = self._run_cli(
            [str(FIXTURES / "vulnerable_app"), "--format", "markdown", "--fail-on", "none"]
        )
        self.assertEqual(exit_code, 0)
        self.assertIn("| Severity | Rule | Location | Issue |", stdout)

    def test_cli_invalid_path_returns_two(self) -> None:
        exit_code, _, stderr = self._run_cli([str(FIXTURES / "does_not_exist")])
        self.assertEqual(exit_code, 2)
        self.assertIn("Error:", stderr)

    def test_cli_file_path_returns_two(self) -> None:
        exit_code, _, stderr = self._run_cli([str(FIXTURES / "clean_app" / "package.json")])
        self.assertEqual(exit_code, 2)
        self.assertIn("Error:", stderr)

    def test_vulnerable_fixture_redacts_secrets_in_all_formats(self) -> None:
        raw_secrets = (
            "sk_" + "live_" + "51FakeTestKeyForAuditFixture9988776655",
            "lsq_fake_key_value_1234567890",
            "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "eyJyb2xlIjoic2VydmljZV9yb2xlIn0." + "FakeSigValue1234567890abcdef",
            "sk_" + "test_" + "51SyntheticKeyValue9876543210abcdef",
        )
        for fmt in ("text", "json", "markdown"):
            exit_code, stdout, _ = self._run_cli(
                [str(FIXTURES / "vulnerable_app"), "--format", fmt, "--fail-on", "high", "--no-color"]
            )
            self.assertEqual(exit_code, 1)
            for secret in raw_secrets:
                self.assertNotIn(secret, stdout, msg=f"Raw secret leaked in {fmt} output")
            self.assertIn("...REDACTED...", stdout)

    def test_format_text_strips_ansi_and_control_chars(self) -> None:
        result = ScanResult(
            target="/repo\x1b[31m\n[PASS] spoofed\x07",
            files_scanned=1,
            duration_ms=1.2,
            findings=[
                Finding(
                    rule_id="SEC001",
                    category="secrets",
                    severity=Severity.HIGH,
                    file="evil\x1b]8;;https://example.invalid\x07name.ts",
                    line=1,
                    message="bad\x1b[2J\r\nline\x00msg",
                    remediation="fix\x1b[32m\tnow\x7f",
                    snippet="code\x1b[?25l\n\u202espoof",
                )
            ],
        )
        out = format_text(result, use_color=False)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        self.assertNotIn("\x00", out)
        self.assertNotIn("\x7f", out)
        self.assertNotIn("\u202e", out)
        self.assertNotIn("\n[PASS] spoofed", out)
        self.assertNotIn("\r", out)

    def test_format_markdown_escapes_pipes_backticks_html_and_newlines(self) -> None:
        result = ScanResult(
            target="/repo|<script>alert(1)</script>`\n## injected",
            files_scanned=1,
            duration_ms=1.0,
            findings=[
                Finding(
                    rule_id="SEC001",
                    category="secrets",
                    severity=Severity.HIGH,
                    file="a|b`<img src=x>.ts",
                    line=1,
                    message="bad|msg\n<script>x</script>`code`",
                    remediation="fix|<b>bold</b>\n`cmd`",
                    snippet="const x = `y` | <svg/onload=1>\nnext",
                )
            ],
        )
        out = format_markdown(result)
        self.assertNotIn("<script>", out)
        self.assertNotIn("<img", out)
        self.assertNotIn("<b>", out)
        self.assertNotIn("<svg", out)
        self.assertNotIn("\n## injected", out)
        self.assertIn("&lt;script&gt;", out)
        self.assertIn("a\\|b'&lt;img src=x&gt;.ts:1", out)
        self.assertIn("bad\\|msg &lt;script&gt;x&lt;/script&gt;'code'", out)
        self.assertIn("const x = 'y' \\| &lt;svg/onload=1&gt; next", out)

    def test_collect_files_ignores_traversal_excludes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            keep = tmp_path / "app.py"
            keep.write_text("print('ok')\n", encoding="utf-8")
            skip_dir = tmp_path / "ignored"
            skip_dir.mkdir()
            (skip_dir / "skip.py").write_text("print('skip')\n", encoding="utf-8")

            files = collect_files(tmp_path, exclude=("../outside", "ignored/../app.py", "ignored"))
            rels = [p.relative_to(tmp_path).as_posix() for p in files]
            self.assertEqual(rels, ["app.py"])

    def test_scanner_skips_symlinks_outside_root(self) -> None:
        with tempfile.TemporaryDirectory() as outside_tmp, tempfile.TemporaryDirectory() as repo_tmp:
            outside_secret = Path(outside_tmp) / "secret.py"
            outside_secret.write_text('OPENAI_KEY = "' + "sk-" + "proj-" + 'OutsideSymlinkSecret1234567890abcd"\n', encoding="utf-8")
            outside_dir = Path(outside_tmp) / "ext_dir"
            outside_dir.mkdir()
            (outside_dir / "ext.py").write_text('AWS_KEY = "' + "AK" + "IA" + '9K2M4P7V8Q3N6R5T"\n', encoding="utf-8")

            repo = Path(repo_tmp)
            (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
            (repo / "CLAUDE.md").write_text("# Guardrails\n", encoding="utf-8")
            (repo / "ok.py").write_text("x = 1\n", encoding="utf-8")

            try:
                os.symlink(outside_secret, repo / "linked_secret.py")
                os.symlink(outside_dir, repo / "linked_dir", target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"OS does not permit creating symlinks: {exc}")

            result = scan_repository(repo)
            scanned_files = [p.relative_to(repo).as_posix() for p in collect_files(repo)]
            self.assertNotIn("linked_secret.py", scanned_files)
            self.assertFalse(any(p.startswith("linked_dir/") for p in scanned_files))
            self.assertEqual(result.findings, [])
