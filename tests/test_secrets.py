"""Tests for Rule 1: Hardcoded secrets and unignored .env files."""

import tempfile
import unittest
from pathlib import Path

from vibe_audit.formatters import format_json, format_markdown, format_text
from vibe_audit.scanner import scan_repository


class TestSecretsRule(unittest.TestCase):
    def test_detects_hardcoded_provider_keys_and_unignored_env(self) -> None:
        openai_key = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz987654"
        anthropic_key = "sk-" + "ant-" + "api03-AbCdEfGhIjKlMnOpQrStUvWxYz987654"
        aws_key = "AK" + "IA" + "9K2M4P7V8Q3N6R5T"
        polar_whs = "polar_" + "whs_" + "AbCdEfGhIjKlMnOpQrStUvWxYz9876"
        supa_jwt = "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJyb2xlIjoic2VydmljZV9yb2xlIn0." + "AbCdEf9876543210xyz"
        custom_secret = "9xK2mP7vQ4nR8tW1yB5cF0jH3lZ6dG"
        priv_header = "-----" + "BEGIN RSA PRIVATE KEY-----"
        priv_body = "MIIEpAIBAAKCAQEA1234567890SecretBodyMaterial"

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / ".env").write_text("SECRET=123\n", encoding="utf-8")
            (tmp_path / "app.py").write_text(
                "\n".join(
                    [
                        f'OPENAI_KEY = "{openai_key}"',
                        f'ANTHROPIC_KEY = "{anthropic_key}"',
                        f'AWS_KEY = "{aws_key}"',
                        f'POLAR_WEBHOOK_SECRET = "{polar_whs}"',
                        f'SUPABASE_SERVICE_ROLE_KEY = "{supa_jwt}"',
                        f'CUSTOM_API_KEY = "{custom_secret}"',
                        f'KEY_PEM = "{priv_header}"',
                        priv_body,
                    ]
                ),
                encoding="utf-8",
            )

            result = scan_repository(tmp_path)
            rule_ids = {f.rule_id for f in result.findings}

            self.assertIn("SEC003", rule_ids)  # OpenAI
            self.assertIn("SEC004", rule_ids)  # Anthropic
            self.assertIn("SEC005", rule_ids)  # AWS
            self.assertIn("SEC007", rule_ids)  # Polar webhook secret
            self.assertIn("SEC008", rule_ids)  # Supabase service_role
            self.assertIn("SEC009", rule_ids)  # Private key block
            self.assertIn("SEC010", rule_ids)  # Unignored .env
            self.assertIn("SEC011", rule_ids)  # Generic high-entropy

            # Verify no raw secret or private key header/body leaks in any formatter output
            outputs = [
                format_text(result, use_color=False),
                format_json(result),
                format_markdown(result),
            ]
            for rendered in outputs:
                for raw_secret in (
                    openai_key,
                    anthropic_key,
                    aws_key,
                    polar_whs,
                    supa_jwt,
                    custom_secret,
                    priv_header,
                    priv_body,
                ):
                    self.assertNotIn(raw_secret, rendered)
                self.assertIn("...REDACTED...", rendered)
                self.assertIn("[REDACTED PRIVATE KEY]", rendered)

    def test_redacts_multiple_secrets_on_same_line(self) -> None:
        stripe_key = "sk_" + "live_" + "51MultipleFirstKeyValue9876543210"
        wh_secret = "wh" + "sec_" + "MultipleSecondKeyValue1234567890"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "multi.ts").write_text(
                f'const cfg = {{ a: "{stripe_key}", b: "{wh_secret}" }};\n',
                encoding="utf-8",
            )
            result = scan_repository(tmp_path)
            sec_findings = [f for f in result.findings if f.category == "secrets"]
            self.assertTrue(sec_findings)
            for output in (format_text(result, use_color=False), format_json(result), format_markdown(result)):
                self.assertNotIn(stripe_key, output)
                self.assertNotIn(wh_secret, output)

    def test_detects_polar_whs_secret(self) -> None:
        polar_whs = "polar_" + "whs_" + "ZzYyXxWwVvUuTtSsRrQqPpOoNnMm1234"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "billing.py").write_text(f'SECRET = "{polar_whs}"\n', encoding="utf-8")
            result = scan_repository(tmp_path)
            sec007 = [f for f in result.findings if f.rule_id == "SEC007"]
            self.assertEqual(len(sec007), 1)
            self.assertNotIn(polar_whs, sec007[0].snippet)
            self.assertIn("...REDACTED...", sec007[0].snippet)

    def test_gitignore_negation_triggers_sec010(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / ".gitignore").write_text(".env\n!.env\n", encoding="utf-8")
            (tmp_path / ".env").write_text("APP_ENV=dev\n", encoding="utf-8")

            result = scan_repository(tmp_path)
            sec010 = [f for f in result.findings if f.rule_id == "SEC010"]
            self.assertEqual(len(sec010), 1)
            self.assertEqual(sec010[0].file, ".env")

    def test_gitignore_example_negation_keeps_env_ignored_and_local_negation_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / ".gitignore").write_text(".env\n.env.*\n!.env.example\n!.env.local\n", encoding="utf-8")
            (tmp_path / ".env").write_text("APP_ENV=dev\n", encoding="utf-8")
            (tmp_path / ".env.local").write_text("APP_ENV=local\n", encoding="utf-8")
            (tmp_path / ".env.example").write_text("APP_ENV=example\n", encoding="utf-8")

            result = scan_repository(tmp_path)
            sec010_files = {f.file for f in result.findings if f.rule_id == "SEC010"}
            self.assertEqual(sec010_files, {".env.local"})

    def test_markdown_checks_concrete_keys_skips_placeholders_and_generic(self) -> None:
        real_key = "sk-" + "proj-" + "RealDocLeakAbCdEfGhIjKlMnOpQrSt1234"
        placeholder_stripe = "sk_" + "live_" + "your_example_placeholder_123456"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "README.md").write_text(
                "\n".join(
                    [
                        "# Setup",
                        f"# export OPENAI_API_KEY={real_key}",
                        f'export STRIPE_KEY="{placeholder_stripe}"',
                        'CUSTOM_API_KEY = "9xK2mP7vQ4nR8tW1yB5cF0jH3lZ6dG"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            result = scan_repository(tmp_path)
            sec_findings = [f for f in result.findings if f.category == "secrets"]
            self.assertEqual([f.rule_id for f in sec_findings], ["SEC003"])
            self.assertNotIn(real_key, sec_findings[0].snippet)
            self.assertIn("...REDACTED...", sec_findings[0].snippet)

    def test_ignores_env_example_and_placeholders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / ".gitignore").write_text(".env\n", encoding="utf-8")
            (tmp_path / ".env").write_text("STRIPE_SECRET_KEY=" + "sk_" + "live_" + "51LocalIgnoredOnly12345678\n", encoding="utf-8")
            (tmp_path / ".env.example").write_text("STRIPE_SECRET_KEY=" + "sk_" + "live_" + "your_key_placeholder_here\n", encoding="utf-8")
            (tmp_path / "CLAUDE.md").write_text("# Guardrails\n", encoding="utf-8")
            (tmp_path / "config.ts").write_text(
                'export const API_KEY = process.env.API_KEY ?? "your_api_key_placeholder_value";\n',
                encoding="utf-8",
            )

            result = scan_repository(tmp_path)
            secret_findings = [f for f in result.findings if f.category == "secrets"]
            self.assertEqual(secret_findings, [])
