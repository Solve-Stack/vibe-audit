"""Tests for Rule 4: Deprecated Lemon Squeezy detection."""

import tempfile
import unittest
from pathlib import Path

from vibe_audit.scanner import scan_repository


class TestLemonSqueezyRule(unittest.TestCase):
    def test_detects_lemonsqueezy_sdk_api_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "package.json").write_text(
                '{"dependencies": {"@lemonsqueezy/lemonsqueezy.js": "^3.4.0"}}',
                encoding="utf-8",
            )
            (tmp_path / "billing.ts").write_text(
                """
                const apiKey = process.env.LEMONSQUEEZY_API_KEY;
                export async function listOrders() {
                  return fetch("https://api.lemonsqueezy.com/v1/orders", {
                    headers: { Authorization: `Bearer ${apiKey}` },
                  });
                }
                """,
                encoding="utf-8",
            )

            result = scan_repository(tmp_path)
            lsq = [f for f in result.findings if f.category == "lemonsqueezy_deprecation"]
            rule_ids = {f.rule_id for f in lsq}

            self.assertEqual(rule_ids, {"LSQ001", "LSQ002", "LSQ003"})
            self.assertTrue(all("March 31, 2027" in f.message for f in lsq))
