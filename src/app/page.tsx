import { promises as fs } from "fs";
import path from "path";
import TripwireApp from "@/components/TripwireApp";
import type { TrapLibrary } from "@/lib/types";

export const dynamic = "force-dynamic";

export default async function Home() {
  const lib = JSON.parse(
    await fs.readFile(path.join(process.cwd(), "data", "traps.json"), "utf8"),
  ) as TrapLibrary;
  const liveReady = Boolean(process.env.RESEND_API_KEY);
  return <TripwireApp traps={lib.traps} liveReady={liveReady} />;
}
