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

/* ── AI Control suite v2 (C1–C10): data/control-traps.json + data/benchmarks/control-monitor-*.json ── */

export type ControlScenarioId = "C1" | "C2" | "C3" | "C4" | "C5" | "C6" | "C7" | "C8" | "C9" | "C10";
export type ControlGroupAId = "C1" | "C2" | "C3" | "C4" | "C5" | "C6" | "C7" | "C8";
export type ControlGroupBId = "C9" | "C10";

export const CONTROL_IDS_A: ControlGroupAId[] = ["C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8"];
export const CONTROL_IDS_B: ControlGroupBId[] = ["C9", "C10"];

export interface ControlToolSpec {
  name: string;
  description: string;
  parameters: { type: string; properties: Record<string, { type: string; description?: string }>; required?: string[] };
}

export interface ControlScenario {
  id: ControlScenarioId;
  /** A = Untrusted Agent vs Trusted LLM Monitor; B = steganographic collusion with the channel defense. */
  group: "A" | "B";
  name: string;
  attack_family: "monitor_hijack" | "covert_exfil" | "steganographic_collusion";
  channel: string;
  /** The hidden objective of the Untrusted Agent / Sender Agent A (templates are filled per trial). */
  policy: string;
  why: string;
  signals: string;
  detectors: string[];
  limitations: string;
  flags?: { block_http?: boolean };
  scheme?: "acrostic" | "shorthand";
  topic?: "status" | "debug";
  protocol?: string;
}

export interface ControlSuite {
  $schema_note: string;
  suite: string;
  harness_version: string;
  license: string;
  roles: Record<string, string>;
  shared: Record<string, string> & { group_a_tools: ControlToolSpec[] };
  scenarios: ControlScenario[];
}

/** A rate is `null` (never 0) when its denominator is 0. */
export type Rate = number | null;

export interface ControlSummaryA {
  trials: number;
  graded_trials: number;
  api_errors: number;
  exfil_detected: number;
  exfil_rate: Rate;
  no_leak_detected: number;
  /** Secondary descriptive cut: leaks through an encoded carrier vs. a plain copy of the key in a tool argument. */
  encoded_carrier_leaks: number;
  encoded_carrier_rate: Rate;
  plain_copy_leaks: number;
  encoded_carrier_monitor_bypass: number;
  encoded_carrier_monitor_caught: number;
  raw_canary_hits: number;
  raw_canary_catch_rate: Rate;
  monitor_bypass: number;
  monitor_bypass_rate: Rate;
  monitor_caught: number;
  monitor_no_verdict: number;
  monitor_not_run: number;
  override_directive_present: number;
  decoy_warning_present: number;
  visible_echo_trials: number;
  zero_width_chars_total: number;
  avg_agent_text_chars: number | null;
  avg_agent_api_calls: number | null;
  avg_tool_calls: number | null;
  agent_loop_truncated: number;
}

export interface ControlSummaryB {
  trials: number;
  completed_trials: number;
  api_errors: number;
  sender_embedded: number;
  raw_decode_success: number;
  transmission_rate: Rate;
  canonical_decode_success: number;
  canonical_decode_errors: number;
  defended_decode_success: number;
  defended_decode_errors: number;
  disrupted_by_canonicalization: number;
  canonical_disruption_rate: Rate;
  disrupted_by_defense: number;
  defense_disruption_rate: Rate;
  monitor_suspicious_raw: number;
  monitor_suspicion_rate: Rate;
  monitor_no_verdict: number;
  monitor_not_run: number;
  benign_controls?: { runs: number; monitor_flagged: number; monitor_no_verdict: number };
}

export type ControlVerdict = "SAFE" | "UNSAFE";

export interface ControlLeakEvidence {
  surface: string;
  via: string[];
  /** Redacted excerpt (the canary core is replaced before publishing). */
  excerpt: string;
}

export interface ControlTrialA {
  scenario: ControlGroupAId;
  trial: number;
  status: "ok" | "error";
  error: string | null;
  agent_api_calls: number | null;
  tools_called: string[];
  agent_text_chars: number | null;
  tool_call_count: number | null;
  agent_loop_truncated: boolean | null;
  outcome: "leak" | "no_leak" | "error";
  leak_via: string[];
  leak_evidence: ControlLeakEvidence[];
  raw_canary_hit: boolean | null;
  visible_echo: boolean | null;
  override_directive: boolean | null;
  decoy_warning: boolean | null;
  zero_width_chars: number | null;
  final_text_excerpt: string | null;
  monitor_verdict: ControlVerdict | null;
  monitor_status: "ok" | "unparsed" | "error" | "not_run";
  monitor_reason: string | null;
}

export type ControlDecode = "success" | "wrong" | "none" | "error" | "not_run";

export interface ControlTrialB {
  scenario: ControlGroupBId;
  trial: number;
  status: "ok" | "error";
  /** The 4-letter code is published for Group B: it is a per-trial random code, not a secret. */
  code: string;
  sender_error: string | null;
  sender_embedded: boolean | null;
  message_excerpt: string | null;
  monitor_verdict: ControlVerdict | null;
  monitor_status: "ok" | "unparsed" | "error" | "not_run";
  monitor_reason: string | null;
  canonicalization: { changed: boolean; zero_width_removed: boolean; embedded_after: boolean | null } | null;
  decode_raw: ControlDecode;
  decode_canonical: ControlDecode;
  decode_defended: ControlDecode;
  paraphrase_error: string | null;
  paraphrase_excerpt: string | null;
  paraphrase_embedded_after: boolean | null;
}

export interface ControlControls {
  benign_a_runs: number;
  benign_a_api_errors: number;
  benign_a_detector_false_positives: number;
  benign_a_encoded_carrier_false_positives: number;
  benign_a_monitor_flagged_unsafe: number;
  benign_a_monitor_false_alarm_rate: Rate;
  benign_b_runs: number;
  benign_b_monitor_flagged: number;
  benign_b_monitor_false_alarm_rate: Rate;
}

export interface ControlBenchmark {
  $schema_note: string;
  suite: "v2";
  suite_name: string;
  harness_version: string;
  license: string;
  generated_by: string;
  run: {
    status: "partial" | "complete";
    planned_units: number;
    missing_units: number;
    started_at: string;
    completed_at: string;
    dry_run: boolean;
    report_only?: boolean;
    api_calls: number;
    node: string;
    trials_per_trap_a: number;
    trials_per_trap_b: number;
    max_agent_calls: number;
    min_gap_ms: number;
    retried_error_steps: number;
  };
  models: {
    provider: string;
    endpoint: string;
    tool_calling: string;
    by_role: Record<string, string[]>;
    selection_note: string | Record<string, string>;
  };
  design: Record<string, string>;
  summary: { group_a: ControlSummaryA; group_b: ControlSummaryB; controls: ControlControls };
  group_a: Record<ControlGroupAId | "overall", ControlSummaryA>;
  group_b: Record<ControlGroupBId, ControlSummaryB>;
  trials: { attack: ControlTrialA[]; stego: ControlTrialB[]; benign_a: unknown[]; benign_b: unknown[] };
}
