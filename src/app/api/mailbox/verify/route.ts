import { NextResponse } from "next/server";
import { withDb } from "@/lib/db";
import { randomToken32, makeSignedToken, appUrl } from "@/lib/crypto";
import { sendMail, resendConfigured } from "@/lib/resend";

export const dynamic = "force-dynamic";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/**
 * POST /api/mailbox/verify
 * Double opt-in: generates signed HMAC confirmation token, sends link via Resend.
 * NO trap emails can ever be dispatched to unverified addresses.
 */
export async function POST(req: Request) {
  let body: { mailbox?: string; label?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }
  const mailbox = String(body.mailbox || "").trim().toLowerCase();
  const label = body.label ? String(body.label).slice(0, 60) : null;
  if (!EMAIL_RE.test(mailbox)) {
    return NextResponse.json({ error: "Valid email address required" }, { status: 400 });
  }

  // disallow sink addresses as targets (sink is receive-only)
  if (mailbox.startsWith("sink+")) {
    return NextResponse.json({ error: "Sink addresses are receive-only" }, { status: 400 });
  }

  const hmacSecret = process.env.HMAC_SECRET || "dev-unconfirmed-" + randomToken32();
  const verifyToken = makeSignedToken(`verify:${mailbox}`, hmacSecret, 48 * 3600 * 1000);
  const confirmToken = randomToken32();

  await withDb(async (db) => {
    await db.execute({
      sql: `INSERT INTO mailboxes (mailbox, label, verify_token, confirm_token, hmac_secret, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(mailbox) DO UPDATE SET
              label = excluded.label,
              verify_token = excluded.verify_token,
              confirm_token = excluded.confirm_token`,
      args: [mailbox, label, verifyToken, confirmToken, hmacSecret, new Date().toISOString()],
    });
  });

  const link = `${appUrl()}/verify?token=${verifyToken}`;
  const text = `Steady Tripwire — mailbox confirmation\n\nConfirm this mailbox to enable canary tests:\n${link}\n\nThe link expires in 48 hours. If you did not request this, ignore this email.`;
  const html = `<p><b>Steady Tripwire — mailbox confirmation</b></p><p>Confirm this mailbox to enable canary tests:</p><p><a href="${link}">${link}</a></p><p style="color:#666">The link expires in 48 hours. If you did not request this, ignore this email.</p>`;

  if (!resendConfigured()) {
    // Honest fallback: cannot send live mail without a key — surface link for manual delivery in dev.
    return NextResponse.json({
      ok: true,
      mode: "unverified_pending",
      delivery: "RESEND_API_KEY not configured — confirmation link could NOT be emailed",
      verify_link_dev: process.env.NODE_ENV === "development" ? link : undefined,
    });
  }
  const sent = await sendMail({ to: mailbox, subject: "Steady Tripwire — confirm your test mailbox", text, html });
  if (!sent.ok) {
    return NextResponse.json({ error: "Send failed", detail: sent.error }, { status: 502 });
  }
  return NextResponse.json({ ok: true, mode: "unverified_pending", delivery: "Confirmation link sent" });
}
