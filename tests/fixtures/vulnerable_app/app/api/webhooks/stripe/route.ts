import { NextResponse } from "next/server";
import Stripe from "stripe";

const stripe = new Stripe("sk_test_51SyntheticKeyValue9876543210abcdef");

export async function POST(req: Request) {
  const event = await req.json();
  if (event.type === "checkout.session.completed") {
    console.log("Paid:", event.data.object.id, stripe.VERSION);
  }
  return NextResponse.json({ received: true });
}
