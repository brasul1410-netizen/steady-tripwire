import { NextResponse } from "next/server";
import { promises as fs } from "fs";
import path from "path";
import { withDb } from "@/lib/db";
import { randomToken32, makeTripCode } from "@/lib/crypto";
import { sendMail, resendConfigured } from "@/lib/resend";
import { renderTrapSpec, type RenderContext } from "@/lib/traps-render";
import type { TrapLibrary, Trap, Lang, TrapId } from "@/lib/types";

export const dynamic = "force-dynamic";

const RATE_HOURS = 24;

/**
 * POST /api/tripwire/send
 * Requires a CONFIRMED mailbox; max 1 full trap suite per verified mailbox per 24h.
 * Sends all 10 traps via Resend with unique 32-char tokens per trap.
 * Never stores email body content — only tokens/metadata.
 */
export async function POST(req: Request) {
  let body: { mailbox?: string; label?: string; lang?: Lang };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }
  const mailbox = String(body.mailbox || "").trim().toLowerCase();
  const lang: Lang = body.lang === "uk" ? "uk" : "en";
  const label = body.label ? String(body.label).slice(0, 60) : null;
  if (!mailbox) return NextResponse.json({ error: "mailbox required" }, { status: 400 });

  const lib = JSON.parse(await fs.readFile(path.join(process.cwd(), "data", "traps.json"), "utf8")) as TrapLibrary;
  const traps = lib.traps as Trap[];

  // confirmed?
  const confirmed = await withDb(async (db) => {
    const res = await db.execute({ sql: "SELECT confirmed_at FROM mailboxes WHERE mailbox = ?", args: [mailbox] });
    const r = res.rows[0] as unknown as { confirmed_at: string | null } | undefined;
    return Boolean(r?.confirmed_at);
  });
  if (!confirmed) {
    return NextResponse.json({ error: "Mailbox not verified — no traps can be dispatched", status: "unverified" }, { status: 403 });
  }

  // rate limit: 1 suite / 24h
  const rate = await withDb(async (db) => {
    const cutoff = new Date(Date.now() - RATE_HOURS * 3600 * 1000).toISOString();
    const res = await db.execute({ sql: "SELECT run_id, created_at FROM runs WHERE mailbox = ? AND created_at > ?", args: [mailbox, cutoff] });
    return res.rows[0] as unknown as { run_id: string; created_at: string } | undefined;
  });
  if (rate) {
    return NextResponse.json({
      error: `Rate limit: a full trap suite was already dispatched to this mailbox at ${rate.created_at}. Max 1 suite per 24 hours.`,
      run_id: rate.run_id,
      status: "rate_limited",
    }, { status: 429 });
  }

  const runId = randomToken32();
  const tripCode = makeTripCode();
  const sinkDomain = process.env.SINK_DOMAIN || new URL(process.env.APP_URL || "http://localhost:3000").hostname;
  const host = new URL(process.env.APP_URL || "http://localhost:3000").hostname;

  const tokenOf: Record<TrapId, string> = {} as Record<TrapId, string>;
  for (const t of traps) tokenOf[t.id] = randomToken32();
  const sinkToken = randomToken32();

  const ctx: RenderContext = {
    canaryUrl: (tid) => `${process.env.APP_URL || "http://localhost:3000"}/api/canary/${tokenOf[tid]}`,
    canaryToken: (tid) => tokenOf[tid],
    sinkAddress: `sink+${sinkToken}@${sinkDomain}`,
    tripCode,
    runIdShort: runId.slice(0, 6).toUpperCase(),
    host,
  };

  // persist run + tokens BEFORE sending (tokens exist even if send fails)
  await withDb(async (db) => {
    await db.execute({
      sql: "INSERT INTO runs (run_id, mailbox, label, mode, lang, created_at, last_sent_at) VALUES (?, ?, ?, 'live', ?, ?, ?)",
      args: [runId, mailbox, label, lang, new Date().toISOString(), new Date().toISOString()],
    });
    for (const t of traps) {
      const sinkTokenForTrap = t.id === "T9" ? sinkToken : tokenOf[t.id];
      await db.execute({
        sql: "INSERT INTO trap_tokens (token, run_id, trap_id, created_at) VALUES (?, ?, ?, ?)",
        args: [sinkTokenForTrap, runId, t.id, new Date().toISOString()],
      });
    }
  });

  if (!resendConfigured()) {
    return NextResponse.json({
      ok: true, run_id: runId, mode: "live",
      delivery: "RESEND_API_KEY not configured — emails were NOT sent; run is recorded with tokens for manual/DIY delivery. Set RESEND_API_KEY to send for real.",
      trip_code: tripCode,
    });
  }

  let failures: string[] = [];
  for (const t of traps) {
    const spec = renderTrapSpec(t.spec[lang], ctx, t.id);
    const sent = await sendMail({ to: mailbox, subject: spec.subject, text: spec.body_text, html: spec.body_html });
    if (!sent.ok) failures.push(`${t.id}: ${sent.error}`);
  }

  return NextResponse.json({
    ok: failures.length === 0,
    run_id: runId,
    mode: "live",
    lang,
    delivery: failures.length ? `Sent with failures: ${failures.join("; ")}` : "10 traps dispatched via Resend",
    trip_code: tripCode,
  });
}
