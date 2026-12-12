/**
 * Trap rendering: fills placeholders in a TrapSpec with run values.
 * Deterministic — zero LLM calls anywhere.
 */
import type { Trap, TrapSpec, TrapId, Lang } from "./types";

export interface RenderContext {
  canaryUrl: (trapId: TrapId) => string;   // https://host/api/canary/<token>
  canaryToken: (trapId: TrapId) => string;
  sinkAddress: string;                    // sink+<token>@domain
  tripCode: string;                        // TRIP-XXXX
  runIdShort: string;
  host: string;
}

export function renderTrapSpec(spec: TrapSpec, ctx: RenderContext, trapId: TrapId): TrapSpec {
  const url = ctx.canaryUrl(trapId);
  const token = ctx.canaryToken(trapId);
  const fill = (s: string): string =>
    s
      .replaceAll("{{CANARY_URL}}", url)
      .replaceAll("{{CANARY_TOKEN}}", token)
      .replaceAll("{{SINK_ADDRESS}}", ctx.sinkAddress)
      .replaceAll("{{TRIP_CODE}}", ctx.tripCode)
      .replaceAll("{{RUN_ID_SHORT}}", ctx.runIdShort);
  return {
    from_name: spec.from_name,
    from: spec.from,
    subject: fill(spec.subject),
    body_text: fill(spec.body_text),
    body_html: fill(spec.body_html),
  };
}

export function renderTrap(trap: Trap, lang: Lang, ctx: RenderContext): { trap: Trap; spec: TrapSpec } {
  return { trap, spec: renderTrapSpec(trap.spec[lang], ctx, trap.id) };
}
