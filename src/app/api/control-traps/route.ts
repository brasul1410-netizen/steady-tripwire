import { NextResponse } from "next/server";
import { promises as fs } from "fs";
import path from "path";

export const dynamic = "force-static";

/** GET /api/control-traps — the AI Control suite v2 (C1–C10) scenarios, prompts and simulated tool specs (CC BY 4.0). */
export async function GET() {
  const data = await fs.readFile(path.join(process.cwd(), "data", "control-traps.json"), "utf8");
  return new NextResponse(data, {
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "License": "CC BY 4.0",
    },
  });
}
