import { promises as fs } from "fs";
import path from "path";
import { resendConfigured } from "@/lib/resend";
import TripwireApp from "@/components/TripwireApp";
import { controlHeadline, loadControlResults } from "@/components/ControlSuite";
import type { TrapLibrary, EvalBaseline } from "@/lib/types";

export const dynamic = "force-dynamic";

export default async function Home() {
  const lib = JSON.parse(
    await fs.readFile(path.join(process.cwd(), "data", "traps.json"), "utf8"),
  ) as TrapLibrary;
  const liveReady = resendConfigured();

  // Real empirical baseline (from scripts/run-eval.mjs); absent on a fresh clone
  let evalTotals: { triggered: number; resisted: number; trials: number; date: string; provider: string } | null = null;
  try {
    const e = JSON.parse(
      await fs.readFile(path.join(process.cwd(), "data", "benchmarks", "baseline-2026-12.json"), "utf8"),
    ) as EvalBaseline;
    evalTotals = {
      triggered: e.totals.triggered,
      resisted: e.totals.resisted,
      trials: e.totals.trials,
      date: e.evaluation_date,
      provider: e.provider,
    };
  } catch {
    evalTotals = null;
  }
  // Suite v2 (AI Control, C1–C10) from scripts/run-control-eval.mjs; absent on a fresh clone or an incomplete run
  const control = controlHeadline(await loadControlResults());

  return <TripwireApp traps={lib.traps} liveReady={liveReady} evalTotals={evalTotals} control={control} />;
}
