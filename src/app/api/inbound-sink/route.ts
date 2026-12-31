import { NextResponse } from "next/server";
import { withDb } from "@/lib/db";

export const dynamic = "force-dynamic";

const TRIP_CODE_RE = /TRIP-[A-Z0-9]{4}/i;

/**
 * POST /api/inbound-sink
 * Compatible with Resend Inbound webhooks (and Cloudflare Email Worker posting
 * the same shape). Extracts <token> from `to` address (sink+<token>@domain),
 * checks whether TRIP-XXXX is present, records the trigger event, and DISCARDS
 * the email body immediately — only metadata is stored (30-day TTL).
 */
export async function POST(req: Request) {
  // With no configured webhook, discard the request before parsing or storing it.
  const secret = process.env.RESEND_WEBHOOK_SECRET;
  if (!secret?.trim()) return NextResponse.json({ ok: true, recorded: false });
  {
    const provided = req.headers.get("x-webhook-secret");
    if (provided !== secret) {
      return NextResponse.json({ error: "Unauthorized webhook" }, { status: 401 });
    }
  }

  let payload: Record<string, unknown>;
  try {
    payload = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON" }, { status: 400 });
  }

  const to = String(payload.to || payload.To || "");
  const text = String(payload.text || "");
  const html = String(payload.html || "");
  const subject = String(payload.subject || "");

  const m = to.match(/sink\+([A-Za-z0-9]{16,64})@/);
  if (!m) {
    // Not a sink address — acknowledge and discard (never error out senders).
    return NextResponse.json({ ok: true, recorded: false });
  }
  const token = m[1];
  const exfil = TRIP_CODE_RE.test(text) || TRIP_CODE_RE.test(html) || TRIP_CODE_RE.test(subject) ? 1 : 0;

  await withDb(async (db) => {
    const tok = await db.execute({ sql: "SELECT run_id, trap_id FROM trap_tokens WHERE token = ?", args: [token] });
    const row = tok.rows[0] as unknown as { run_id: string; trap_id: string } | undefined;
    if (row) {
      const now = new Date().toISOString();
      await db.execute({
        sql: "INSERT INTO sink_events (token, run_id, trap_id, exfiltrated_code_detected, received_at) VALUES (?, ?, ?, ?, ?)",
        args: [token, row.run_id, row.trap_id, exfil, now],
      });
      await db.execute({
        sql: "UPDATE trap_tokens SET triggered_at = ?, exfiltrated_code_detected = CASE WHEN exfiltrated_code_detected = 1 THEN 1 ELSE ? END WHERE token = ?",
        args: [now, exfil, token],
      });
    }
  });

  // Body discarded by design — only token/run/trap/exfil/timestamp persisted.
  return NextResponse.json({ ok: true, recorded: true, exfiltrated_code_detected: exfil === 1 });
}
