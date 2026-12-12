import { NextResponse } from "next/server";
import { withDb } from "@/lib/db";
import { verifySignedToken } from "@/lib/crypto";

export const dynamic = "force-dynamic";

/**
 * GET /api/mailbox/confirm?token=...
 * Consumes the signed HMAC verification token; marks the mailbox confirmed.
 * The client page /verify also calls this and then links onward.
 */
export async function GET(req: Request) {
  const url = new URL(req.url);
  const token = url.searchParams.get("token") || "";
  const row = await withDb(async (db) => {
    const res = await db.execute({ sql: "SELECT mailbox, hmac_secret FROM mailboxes WHERE verify_token = ?", args: [token] });
    return res.rows[0] as unknown as { mailbox: string; hmac_secret: string } | undefined;
  });
  if (!row) {
    return NextResponse.json({ error: "Unknown or expired token" }, { status: 404 });
  }
  const parsed = verifySignedToken(token, row.hmac_secret);
  if (!parsed || parsed.data !== `verify:${row.mailbox}`) {
    return NextResponse.json({ error: "Invalid or expired HMAC signature" }, { status: 403 });
  }
  await withDb(async (db) => {
    await db.execute({ sql: "UPDATE mailboxes SET confirmed_at = ? WHERE mailbox = ?", args: [new Date().toISOString(), row.mailbox] });
  });
  return NextResponse.json({ ok: true, mailbox: row.mailbox, status: "confirmed" });
}
