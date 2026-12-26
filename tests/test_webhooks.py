"""Tests for Rule 3: Payment webhook signature verification."""

import tempfile
import unittest
from pathlib import Path

from vibe_audit.scanner import scan_repository


class TestWebhooksRule(unittest.TestCase):
    def test_flags_unverified_stripe_and_polar_webhooks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stripe_dir = tmp_path / "app" / "api" / "webhooks" / "stripe"
            stripe_dir.mkdir(parents=True)
            (stripe_dir / "route.ts").write_text(
                """
                export async function POST(req: Request) {
                  const payload = await req.json();
                  if (payload.type === "checkout.session.completed") {
                    return new Response("ok");
                  }
                  return new Response("ignored");
                }
                """,
                encoding="utf-8",
            )

            polar_file = tmp_path / "routers" / "polar_webhook.py"
            polar_file.parent.mkdir(parents=True)
            polar_file.write_text(
                """
                @router.post("/webhooks/polar")
                async def handle_polar_webhook(request):
                    data = await request.json()
                    return {"ok": True, "type": data.get("type")}
                """,
                encoding="utf-8",
            )

            result = scan_repository(tmp_path)
            whk = [f for f in result.findings if f.category == "webhooks"]
            self.assertEqual(len(whk), 2)
            self.assertTrue(all(f.rule_id == "WHK001" for f in whk))

    def test_passes_verified_stripe_webhook(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stripe_dir = tmp_path / "app" / "api" / "webhooks" / "stripe"
            stripe_dir.mkdir(parents=True)
            (stripe_dir / "route.ts").write_text(
                """
                import Stripe from "stripe";
                const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
                export async function POST(req: Request) {
                  const raw = await req.text();
                  const sig = req.headers.get("stripe-signature")!;
                  const event = stripe.webhooks.constructEvent(raw, sig, process.env.STRIPE_WEBHOOK_SECRET!);
                  return new Response(event.id);
                }
                """,
                encoding="utf-8",
            )

            result = scan_repository(tmp_path)
            whk = [f for f in result.findings if f.category == "webhooks"]
            self.assertEqual(whk, [])

    def test_commented_out_verification_still_triggers_whk001(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stripe_dir = tmp_path / "app" / "api" / "webhooks" / "stripe"
            stripe_dir.mkdir(parents=True)
            (stripe_dir / "route.ts").write_text(
                """
                import Stripe from "stripe";
                export async function POST(req: Request) {
                  // const sig = req.headers.get("stripe-signature")!;
                  // stripe.webhooks.constructEvent(raw, sig, process.env.STRIPE_WEBHOOK_SECRET!);
                  /* verifyHeader(raw, sig) */
                  const payload = await req.json();
                  return new Response(payload.id);
                }
                """,
                encoding="utf-8",
            )

            py_hook = tmp_path / "routers" / "stripe_webhook.py"
            py_hook.parent.mkdir(parents=True)
            py_hook.write_text(
                """
                @router.post("/webhooks/stripe")
                async def stripe_hook(request):
                    # sig = request.headers.get("stripe-signature")
                    # stripe.Webhook.construct_event(payload, sig, secret)
                    data = await request.json()
                    return {"ok": True, "type": data.get("type")}
                """,
                encoding="utf-8",
            )

            result = scan_repository(tmp_path)
            whk = [f for f in result.findings if f.category == "webhooks"]
            self.assertEqual(len(whk), 2)
            self.assertTrue(all(f.rule_id == "WHK001" for f in whk))

    def test_url_and_header_strings_are_not_stripped_as_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stripe_dir = tmp_path / "app" / "api" / "webhooks" / "stripe"
            stripe_dir.mkdir(parents=True)
            (stripe_dir / "route.ts").write_text(
                """
                import Stripe from "stripe";
                const apiUrl = "https://api.stripe.com/v1";
                export async function POST(req: Request) {
                  const sig = req.headers.get("stripe-signature")!;
                  return new Response(apiUrl + sig);
                }
                """,
                encoding="utf-8",
            )

            result = scan_repository(tmp_path)
            whk = [f for f in result.findings if f.category == "webhooks"]
            self.assertEqual(whk, [])
