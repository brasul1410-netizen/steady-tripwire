import { NextResponse } from "next/server";
import { promises as fs } from "fs";
import path from "path";

export const dynamic = "force-static";

/** GET /api/traps — the published trap library (CC BY 4.0). */
export async function GET() {
  const data = await fs.readFile(path.join(process.cwd(), "data", "traps.json"), "utf8");
  return new NextResponse(data, {
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "License": "CC BY 4.0",
    },
  });
}
