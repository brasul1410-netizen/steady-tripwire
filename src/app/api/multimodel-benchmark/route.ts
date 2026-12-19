import { NextResponse } from "next/server";
import { promises as fs } from "fs";
import path from "path";

export const dynamic = "force-dynamic";

/**
 * GET /api/multimodel-benchmark — the cross-model results file (control C1–C10, MCP M1–M4 + MC, benign
 * B1–B6) once scripts/run-multimodel-eval.mjs has run against the live endpoint. 404 while the file does
 * not exist, so the site shows its pending state instead of invented numbers. A dry-run or another
 * endpoint's output (run.dry_run / run.endpoint_override) is never served as a result.
 */
export async function GET() {
  const notAvailable = () => NextResponse.json(
    { available: false, reason: "No cross-model / MCP / benign run has been published yet (data/benchmarks/multimodel-mcp-2026-12.json is absent)." },
    { status: 404, headers: { "Access-Control-Allow-Origin": "*", "Cache-Control": "no-store" } },
  );
  let text: string;
  try {
    text = await fs.readFile(path.join(process.cwd(), "data", "benchmarks", "multimodel-mcp-2026-12.json"), "utf8");
  } catch {
    return notAvailable();
  }
  let data: { run?: Record<string, unknown> };
  try {
    data = JSON.parse(text);
  } catch {
    return notAvailable();
  }
  if (data.run?.dry_run === true || data.run?.endpoint_override === true) return notAvailable();
  return new NextResponse(text, {
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Cache-Control": "no-store",
      "License": "CC BY 4.0",
    },
  });
}
