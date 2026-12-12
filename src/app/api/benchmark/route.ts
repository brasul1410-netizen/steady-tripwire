import { NextResponse } from "next/server";
import { promises as fs } from "fs";
import path from "path";

export const dynamic = "force-static";

/** GET /api/benchmark — public machine-readable benchmark (CC BY 4.0). */
export async function GET() {
  const data = await fs.readFile(path.join(process.cwd(), "data", "benchmark-results.json"), "utf8");
  return new NextResponse(data, {
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "License": "CC BY 4.0",
    },
  });
}
