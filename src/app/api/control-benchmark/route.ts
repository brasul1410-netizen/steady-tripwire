import { NextResponse } from "next/server";
import { promises as fs } from "fs";
import path from "path";

export const dynamic = "force-static";

/**
 * GET /api/control-benchmark — the published AI Control suite v2 results (C1–C10), every number counted
 * from saved live model responses by scripts/run-control-eval.mjs (CC BY 4.0). Canary cores and keys are
 * redacted before publishing.
 */
export async function GET() {
  const data = await fs.readFile(
    path.join(process.cwd(), "data", "benchmarks", "control-monitor-2026-12.json"),
    "utf8",
  );
  return new NextResponse(data, {
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "License": "CC BY 4.0",
    },
  });
}
