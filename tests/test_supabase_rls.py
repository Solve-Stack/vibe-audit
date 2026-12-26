"""Tests for Rule 2: Supabase RLS & policy enforcement."""

import tempfile
import unittest
from pathlib import Path

from vibe_audit.scanner import scan_repository


class TestSupabaseRlsRule(unittest.TestCase):
    def test_flags_missing_rls_and_permissive_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mig = tmp_path / "supabase" / "migrations"
            mig.mkdir(parents=True)
            (mig / "001_tables.sql").write_text(
                """
                CREATE TABLE public.orders (id uuid primary key);
                CREATE TABLE public.profiles (id uuid primary key);
                ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

                CREATE TABLE public.notes (id uuid primary key);
                ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
                CREATE POLICY "wide_open" ON public.notes FOR ALL USING (true);
                """,
                encoding="utf-8",
            )

            result = scan_repository(tmp_path)
            rls_findings = [f for f in result.findings if f.category == "supabase_rls"]
            rule_ids = {f.rule_id for f in rls_findings}

            self.assertIn("RLS001", rule_ids)  # public.orders missing ENABLE RLS
            self.assertIn("RLS002", rule_ids)  # public.profiles missing CREATE POLICY
            self.assertIn("RLS003", rule_ids)  # public.notes FOR ALL USING (true)

    def test_passes_when_rls_and_policy_defined_across_migrations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mig = tmp_path / "supabase" / "migrations"
            mig.mkdir(parents=True)
            (mig / "001_create.sql").write_text("CREATE TABLE projects (id uuid primary key, user_id uuid);\n", encoding="utf-8")
            (mig / "002_rls.sql").write_text(
                """
                ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
                CREATE POLICY "owner_select" ON public.projects FOR SELECT USING (auth.uid() = user_id);
                """,
                encoding="utf-8",
            )

            result = scan_repository(tmp_path)
            rls_findings = [f for f in result.findings if f.category == "supabase_rls"]
            self.assertEqual(rls_findings, [])
