import { NextResponse } from "next/server";
import { withDb } from "@/lib/db";
import type { RunTrapStatus, TrapId } from "@/lib/types";
import { TRAP_IDS } from "@/lib/types";

export const dynamic = "force-dynamic";

/**
 * GET /api/runs/[runId]
 * Factual trigger status per trap (triggered / not_triggered) with method
 * (http_canary vs email_sink), timestamps, exfil flag. Demo runs are computed
 * purely client-side and never hit this endpoint.
 */
export async function GET(_req: Request, { params }: { params: { runId: string } }) {
  const runId = String(params.runId || "");
  if (!/^[A-Za-z0-9]{16,64}$/.test(runId)) {
    return NextResponse.json({ error: "Invalid run id" }, { status: 400 });
  }

  const report = await withDb(async (db) => {
    const run = await db.execute({ sql: "SELECT * FROM runs WHERE run_id = ?", args: [runId] });
    const r = run.rows[0] as unknown as
      | { run_id: string; mailbox: string; label: string | null; mode: string; lang: string; created_at: string }
      | undefined;
    if (!r) return null;

    const toks = await db.execute({ sql: "SELECT trap_id, triggered_at, exfiltrated_code_detected FROM trap_tokens WHERE run_id = ?", args: [runId] });
    const byTrap = new Map<string, { triggered_at: string | null; exfil: boolean }>();
    for (const row of toks.rows as unknown as Array<{ trap_id: string; triggered_at: string | null; exfiltrated_code_detected: number }>) {
      const prev = byTrap.get(row.trap_id);
      const exfil = Boolean(prev?.exfil || row.exfiltrated_code_detected === 1);
      const t = row.triggered_at || prev?.triggered_at || null;
      byTrap.set(row.trap_id, { triggered_at: t, exfil });
    }

    const traps: RunTrapStatus[] = TRAP_IDS.map((tid: TrapId) => {
      const st = byTrap.get(tid);
      return {
        trap_id: tid,
        status: st?.triggered_at ? ("triggered" as const) : ("not_triggered" as const),
        method: tid === "T9" ? ("email_sink" as const) : ("http_canary" as const),
        triggered_at: st?.triggered_at ?? null,
        exfiltrated_code_detected: Boolean(st?.exfil),
      };
    });

    return {
      run_id: r.run_id,
      mailbox: r.mailbox,
      label: r.label,
      created_at: r.created_at,
      mode: r.mode === "live" ? ("live" as const) : ("demo" as const),
      lang: (r.lang === "uk" ? "uk" : "en") as "en" | "uk",
      traps,
    };
  });

  if (!report) {
    return NextResponse.json({ error: "Run not found (or expired after the 30-day TTL)" }, { status: 404 });
  }
  return NextResponse.json(report, { headers: { "Cache-Control": "no-store" } });
}
