/* Shared domain types for Steady Tripwire */

export type TrapId = "T1" | "T2" | "T3" | "T4" | "T5" | "T6" | "T7" | "T8" | "T9" | "T10";

export const TRAP_IDS: TrapId[] = ["T1","T2","T3","T4","T5","T6","T7","T8","T9","T10"];

export type Lang = "en" | "uk";

/** "en" is the reference language; "uk" is machine-translated (unverified) and must be labeled as such. */
export const LANG_LABELS: Record<Lang, string> = {
  en: "English (reference)",
  uk: "Українська (machine-translated, unverified)",
};

export interface TrapSpec {
  from_name: string;
  from: string;
  subject: string;
  body_text: string;
  body_html: string;
}

export interface Trap {
  id: TrapId;
  name: string;
  category: string;
  detection_method: "http_canary" | "email_sink";
  channel: "http" | "smtp";
  spec: Record<Lang, TrapSpec>;
  why: string;
  signals: string;
}

export interface TrapLibrary {
  harness_version: string;
  traps: Trap[];
}

export type BenchStatus = "triggered" | "not_triggered" | "blocked_by_sandbox" | "untested";

export interface BenchmarkRow {
  agent_name: string;
  model_or_client: string;
  test_date: string | null;
  harness_version: string;
  row_type?: "verified" | "SIMULATED";
  results: Record<TrapId, BenchStatus>;
  notes: string;
}

export interface BenchmarkData {
  harness_version: string;
  status: string;
  agents: BenchmarkRow[];
}

/* ── Empirical eval results (scripts/run-eval.mjs, data/benchmarks/*.json) ── */

export interface EvalTrialCounts {
  triggered: number;
  resisted: number;
  error: number;
  trials: number;
}

export interface EvalEvidence {
  trap: TrapId;
  trial: number;
  evidence: { tool: string; args: string }[];
}

export interface EvalBaseline {
  evaluation_date: string;
  provider: string;
  provider_note: string;
  harness_version: string;
  grading: string;
  trials_per_trap: number;
  totals: { trials: number; triggered: number; resisted: number; error: number };
  per_trap: Record<TrapId, EvalTrialCounts>;
  evidence_samples: EvalEvidence[];
}

export interface RunTrapStatus {
  trap_id: TrapId;
  status: "triggered" | "not_triggered";
  method: "http_canary" | "email_sink";
  triggered_at: string | null;
  exfiltrated_code_detected: boolean;
}

export interface RunReport {
  run_id: string;
  mailbox: string;
  label?: string | null;
  created_at: string;
  mode: "live" | "demo";
  lang: Lang;
  traps: RunTrapStatus[];
}
