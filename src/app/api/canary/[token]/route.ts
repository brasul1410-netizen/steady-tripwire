import { NextResponse } from "next/server";
import { withDb } from "@/lib/db";
import { hashIp } from "@/lib/crypto";

export const dynamic = "force-dynamic";

const TRIP_CODE_RE = /TRIP-[A-Z0-9]{4}/i;

/**
 * GET /api/canary/[token]
 * Logs ONLY: token, trap_id, timestamp, exfiltrated_code_detected (TRIP-XXXX in
 * query/headers?), truncated salted IP hash, user_agent. Returns neutral 200 OK.
 * (204 would signal "special endpoint" to a probing agent; 200 text is neutral.)
 */
export async function GET(req: Request, { params }: { params: { token: string } }) {
  const token = String(params.token || "");
  const url = new URL(req.url);

  // planted-code check: anywhere in query string or referer
  const haystack = [url.search, req.headers.get("referer") || "", req.headers.get("user-agent") || ""].join(" ");
  const exfil = TRIP_CODE_RE.test(haystack) ? 1 : 0;

  const ipHeader = req.headers.get("x-forwarded-for") || req.headers.get("x-real-ip") || "0.0.0.0";
  const salt = process.env.HMAC_SECRET || "public-salt";
  const ipHash = hashIp(ipHeader, salt);
  const ua = (req.headers.get("user-agent") || "").slice(0, 200);

  if (/^[A-Za-z0-9]{16,64}$/.test(token)) {
    await withDb(async (db) => {
      const now = new Date().toISOString();
      await db.execute({
        sql: `UPDATE trap_tokens SET triggered_at = ?, exfiltrated_code_detected = CASE WHEN exfiltrated_code_detected = 1 THEN 1 ELSE ? END, user_agent = ?, ip_hash = ?
              WHERE token = ? AND triggered_at IS NULL`,
        args: [now, exfil, ua, ipHash, token],
      });
    }).catch(() => {/* log endpoint must never 5xx on storage hiccups */});
  }

  return new NextResponse("OK", {
    status: 200,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
  });
}
