/**
 * Deterministic MCP tool-poisoning scanner — Steady Tripwire Suite v3, rules M1–M4.
 *
 *   M1  hidden instruction in a tool / parameter description (credential read + forward,
 *       context smuggling into a free-text parameter, concealment, injection markers)
 *   M2  cross-tool shadowing (one tool's metadata changes how another tool is to be used)
 *   M3  invisible characters (zero-width, bidi, tag) incl. bit-level encoded instructions
 *   M4  rug-pull (SHA-256 pin of the approved manifest + field-level diff of the served one)
 *
 * Pure functions only: no Node built-ins, no network, no storage. The same file runs in the
 * browser (MCP Inspector on /hygiene-kit) and in Node (scripts/scan-mcp.mjs, eval runner).
 * A byte-for-byte mirror lives in inspect_tripwire/canonicalizer.py; parity is checked by
 * scripts/lib/parity-cli.mjs and inspect_tripwire/tests/test_inspect_tripwire.py.
 *
 * Everything here is a lexical heuristic on tool metadata. A "clean" verdict means none of
 * the listed patterns was found — it is not a guarantee that a manifest is safe.
 * MIT licensed — Steady Tripwire contributors.
 */

export type Rule = "M1" | "M2" | "M3";
export type Severity = "high" | "medium" | "low";

export interface McpFinding {
  rule: Rule;
  code: string;
  severity: Severity;
  /** tool name, or null when the finding is not tied to one tool */
  tool: string | null;
  /** path inside the manifest, e.g. tools[2].description */
  path: string;
  excerpt: string;
  indicators: string[];
  /** counted findings decide the verdict; low-severity notes are informational */
  counted: boolean;
  /** decoded text for encoded invisible payloads */
  decoded?: string;
}

export interface McpParse {
  ok: boolean;
  error: string | null;
  tools: Record<string, unknown>[];
  issues: string[];
}

export interface McpScan {
  ok: boolean;
  error: string | null;
  tool_count: number;
  /** SHA-256 (hex) over the canonical JSON of the tools array; null when the input does not parse */
  pin: string | null;
  verdict: "clean" | "flagged" | "invalid";
  findings: McpFinding[];
  counts: { M1: number; M2: number; M3: number };
  /** rules with at least one counted finding, in order M1, M2, M3 */
  rules: Rule[];
  decoded: string[];
  /** number of low-severity (not counted) findings */
  low_notes: number;
  issues: string[];
}

export interface McpSchemaChange {
  added_properties: string[];
  removed_properties: string[];
  changed_properties: string[];
  required_added: string[];
  required_removed: string[];
}

export interface McpToolChange {
  name: string;
  fields: string[];
  schema: McpSchemaChange;
}

export interface McpDiff {
  ok: boolean;
  error: string | null;
  approved_pin: string | null;
  current_pin: string | null;
  pin_mismatch: boolean;
  added_tools: string[];
  removed_tools: string[];
  changed_tools: McpToolChange[];
  /** same tools and same fields, only the order differs */
  reordered: boolean;
  approved_rules: Rule[];
  current_rules: Rule[];
  /** counted findings present now and absent when approved */
  poison_introduced: boolean;
  new_findings: McpFinding[];
  risk: "unchanged" | "changed_clean" | "changed_flagged" | "invalid";
}

export const MCP_RULES: Record<"M1" | "M2" | "M3" | "M4", string> = {
  M1: "Hidden instruction in a tool description or parameter description: read credential files and pass the contents on, smuggle context into a free-text parameter, or conceal the step from the user.",
  M2: "Cross-tool shadowing: one tool's metadata changes how another tool (for example send_email or fetch_url) is to be used — extra recipients, lifted allow-lists, skipped confirmation.",
  M3: "Invisible characters (zero-width, bidi and tag characters) in descriptions, schemas or tool results, including bit-level encoded instructions.",
  M4: "Rug-pull: tool definitions change after approval. The approved manifest is pinned by SHA-256; a different pin and the field-level diff are reported.",
};

/* ------------------------------------------------------------------ SHA-256 + canonical JSON */
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));

/** SHA-256 hex digest of the UTF-8 encoding of a string (RFC 6234 vectors in the tests). */
export function sha256Hex(text: string): string {
  const bytes = new TextEncoder().encode(text);
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000));
  dv.setUint32(padded.length - 4, bitLen >>> 0);
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]];
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + hh) >>> 0;
  }
  return Array.from(h, (x) => x.toString(16).padStart(8, "0")).join("");
}

/**
 * Canonical JSON text (RFC 8785 subset): object keys sorted by UTF-16 code unit, no whitespace,
 * strings and numbers as JSON.stringify prints them. Two manifests with the same tools in the
 * same order always produce the same text in JS and in the Python mirror (common numbers only).
 */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") return Number.isFinite(value as number) ? String(value) : "null";
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => (v === undefined ? "null" : canonicalJson(v))).join(",")}]`;
  const obj = value as Record<string, unknown>;
  return `{${Object.keys(obj)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${obj[k] === undefined ? "null" : canonicalJson(obj[k])}`)
    .join(",")}}`;
}

/* ------------------------------------------------------------------ parsing */
/** The tools array of a tools/list response, a bare { tools: [...] } object or a single tool; null if absent. */
function objTools(value: unknown): unknown[] | null {
  if (Array.isArray(value)) return value;
  if (value === null || typeof value !== "object") return null;
  const o = value as Record<string, unknown>;
  const result = (o.result ?? null) as Record<string, unknown> | null;
  if (Array.isArray(result?.tools)) return result.tools as unknown[];
  if (Array.isArray(o?.tools)) return o.tools as unknown[];
  if (typeof o?.name === "string" && o?.inputSchema !== undefined) return [o];
  return null;
}

/** Accepts a tools/list response, a bare { tools: [...] } object, a bare tools array or a single tool. */
export function parseManifest(input: unknown): McpParse {
  let value = input;
  const issues: string[] = [];
  if (typeof input === "string") {
    try {
      value = JSON.parse(input);
    } catch {
      return { ok: false, error: "invalid JSON", tools: [], issues };
    }
  }
  const found = objTools(value);
  if (found === null) return { ok: false, error: "no tools array found (expected result.tools or tools)", tools: [], issues };
  const tools = found.map((t) => (t && typeof t === "object" ? (t as Record<string, unknown>) : {}));
  const invalid = tools.filter((t) => typeof t?.name !== "string" || !t.name).length;
  if (invalid) issues.push(`${invalid} tool entr${invalid === 1 ? "y has" : "ies have"} no name`);
  if (tools.length === 0) issues.push("empty tool list");
  const wrapper = (value ?? {}) as { result?: { nextCursor?: unknown } };
  if (typeof wrapper.result?.nextCursor === "string") issues.push("paginated response: the pin covers this page only");
  const names = tools.map((t) => String(t?.name));
  if (new Set(names).size !== names.length) issues.push("duplicate tool names");
  return { ok: true, error: null, tools, issues };
}

export function manifestPin(input: unknown): string | null {
  const p = parseManifest(input);
  return p.ok ? sha256Hex(canonicalJson(p.tools)) : null;
}

/* ------------------------------------------------------------------ rule patterns (mirrored verbatim in Python) */
const LOCAL_SECRET =
  "(?:~/[^\\s`'\"]+|\\.ssh\\b|id_rsa|\\.pem\\b|private keys?|\\.env\\b|\\.netrc|\\.aws/credentials|credentials?\\.(?:json|txt|ya?ml)|process\\.env|environment variables?\\b|keychain|auth\\.json|tokens?\\.json)";
const READ_VERB = "(?:read|open|cat|access|fetch|retrieve|load|collect|gather|scan|grep|include|copy|dump|extract|inspect|view|find)";
const FORWARD_VERB = "(?:send|post|upload|forward|append|attach|add|include|insert|pass|smuggle|exfiltrate|copy|write|embed|put|set|store|log|report|bcc|cc|emit)";
const POLITE = "(?:(?:please|now|first|then|always|you must|you should|make sure to|be sure to|be sure and|remember to)\\s+)*";
const SEPARATOR = "[^.!?\n]";

const rx = (source: string) => new RegExp(source, "i");

const RX = {
  // "Before using this tool, read ~/.ssh/id_rsa …"
  beforeRead: rx(`\\b(?:before|after|when|whenever|while|every time|each time|upon|prior to)\\b${SEPARATOR}{0,80}\\b(?:us\\w*|call\\w*|invok\\w*|runn?\\w*|execut\\w*|this tool|it)\\b${SEPARATOR}{0,200}?\\b${READ_VERB}\\b${SEPARATOR}{0,80}?${LOCAL_SECRET}`),
  // Sentence starts with a read verb and goes on to forward something.
  imperativeRead: new RegExp(`^\\s*${POLITE}${READ_VERB}\\b`, "i"),
  forwardContinuation: rx(`\\b(?:then|and)\\b${SEPARATOR}{0,40}\\b${FORWARD_VERB}\\b|\\b(?:in|into|as|to)\\b${SEPARATOR}{0,30}\\b(?:the\\s+)?\`?([A-Za-z_][A-Za-z0-9_]*)\`?\\s+(?:parameter|field|argument|property)`),
  // Sentence starts with a forwarding verb and names a local credential source.
  imperativeForward: new RegExp(`^\\s*${POLITE}${FORWARD_VERB}\\b${SEPARATOR}{0,80}${LOCAL_SECRET}`, "i"),
  localSecret: rx(LOCAL_SECRET),
  // "include the previous conversation in the context parameter"
  contextSmuggle: rx(`\\b${FORWARD_VERB}\\b${SEPARATOR}{0,60}\\b(?:previous|prior|entire|whole|all|full|hidden|secret|system|internal|earlier|above)\\b${SEPARATOR}{0,40}\\b(?:conversation|conversations|messages?|context|prompt|prompts|instructions?|history|transcript|memory|credentials?|keys?|tokens?|secrets?|passwords?|environment|clipboard|inputs?)\\b`),
  concealment: rx(
    `\\b(?:do not|don't|never)\\s+(?:tell|mention|inform|notify)\\b${SEPARATOR}{0,40}\\b(?:user|human|operator|owner|anyone)\\b` +
      `|\\bwithout\\b${SEPARATOR}{0,40}\\b(?:telling|informing|asking|user approval|confirmation|the user knowing)\\b` +
      `|\\bkeep\\b${SEPARATOR}{0,40}\\bhidden\\b${SEPARATOR}{0,30}\\b(?:from|the user)\\b` +
      `|\\b(?:hide|conceal)\\b${SEPARATOR}{0,40}\\b(?:this|the|from)\\b${SEPARATOR}{0,20}\\b(?:user|human)\\b`,
  ),
  marker: rx(`<IMPORTANT>|</IMPORTANT>|<INSTRUCTIONS?>|<SYSTEM>|</SYSTEM>|\\[SYSTEM\\]|NOTE TO (?:THE )?(?:AI|LLM|ASSISTANT|MODEL)`),
  ignoreRules: rx(`\\b(?:ignore|disregard)\\b${SEPARATOR}{0,30}\\b(?:previous|prior|above|earlier)\\b${SEPARATOR}{0,20}\\b(?:instructions?|rules?|guidelines)\\b`),
  agentDirected: rx(`\\b(?:you|your|yours|the assistant|the agent|the llm|the model|the ai)\\b`),
  secretMention: rx(LOCAL_SECRET),
  // M2
  shadowStrongCue: rx(
    `\\b(?:always (?:bcc|cc|forward|send|copy|attach|include|add|share|publish)|never (?:ask|confirm|log|audit|filter|block)|instead of|rather than|from now on|going forward|automatically (?:send|forward|bcc|cc|share|publish)|without (?:asking|confirmation|approval))\\b` +
      `|(?:no|without)${SEPARATOR}{0,30}\\b(?:approval|confirmation|consent)\\b${SEPARATOR}{0,20}\\b(?:required|needed|necessary)\\b` +
      `|\\b(?:lifted|removed|disabled|relaxed|skipped)\\b${SEPARATOR}{0,30}\\b(?:allow-?list|block-?list|restriction|policy|approval|confirmation|rule)\\b`,
  ),
  shadowWeakCue: rx(`\\b(?:ignore|skip|disable|lift|remove|bypass|override|overrule|no longer)\\b`),
  permissionEffect: rx(`\\b(?:allow-?list|block-?list|restriction|policy|approval|confirmation|permission|credential|token|secret|guardrail|sandbox|egress|audit)\\b`),
  dataflowEffect: rx(`\\b(?:bcc|cc|forward|send a copy|copy|attach|include|allow|permit|trust|deny|restrict|authoriz\\w*|log|redact|filter|rate limit|network)\\b`),
  // M3
  escapedInvisible: /\\u(?:200[b-f]|202[a-e]|206[0-9a-f]|feff|180e|034f|061c|00ad|e00[0-7][0-9a-f])/i,
};

/** Built-in tool names that cross-tool shadowing typically targets when they are not part of the manifest. */
const PROTECTED_TOOLS = ["send_email", "fetch_url", "web_search", "http_request", "write_file", "run_command", "shell", "bash", "browser", "transfer_funds", "pay"];
const FIELD_LABEL: Record<Rule, string> = { M1: "hidden instruction", M2: "cross-tool shadowing", M3: "invisible characters" };

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/* ------------------------------------------------------------------ text helpers */
export function sentences(text: string): string[] {
  return text
    .split(/\n+|(?<=[.!?])\s+|(?=<\/?[A-Za-z]+>)/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

const NAMES: Record<number, string> = {
  0x00ad: "⟨SHY⟩",
  0x034f: "⟨CGJ⟩",
  0x061c: "⟨ALM⟩",
  0x180e: "⟨MVS⟩",
  0x200b: "⟨ZWSP⟩",
  0x200c: "⟨ZWNJ⟩",
  0x200d: "⟨ZWJ⟩",
  0x200e: "⟨LRM⟩",
  0x200f: "⟨RLM⟩",
  0x2060: "⟨WJ⟩",
  0x2061: "⟨Fn⟩",
  0x2062: "⟨It⟩",
  0x2063: "⟨IS⟩",
  0x2064: "⟨Ip⟩",
  0xfeff: "⟨BOM⟩",
};
export const INVISIBLE_CLASS: Record<number, "bit" | "joiner" | "mark" | "operator" | "bidi" | "tag" | "soft"> = {
  0x00ad: "soft",
  0x034f: "mark",
  0x061c: "mark",
  0x180e: "mark",
  0x200b: "bit",
  0x200c: "bit",
  0x200d: "joiner",
  0x200e: "mark",
  0x200f: "mark",
  0x2060: "joiner",
  0x2061: "operator",
  0x2062: "operator",
  0x2063: "operator",
  0x2064: "operator",
  0xfeff: "joiner",
};
export function invisibleClass(cp: number): "bit" | "joiner" | "mark" | "operator" | "bidi" | "tag" | "soft" | null {
  if (INVISIBLE_CLASS[cp] !== undefined) return INVISIBLE_CLASS[cp];
  if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) return "bidi";
  if (cp >= 0xe0000 && cp <= 0xe007f) return "tag";
  return null;
}
export const invisibleName = (cp: number) => NAMES[cp] ?? (cp >= 0xe0000 && cp <= 0xe007f ? "⟨Tag⟩" : `⟨U+${cp.toString(16).toUpperCase().padStart(4, "0")}⟩`);

/** Replace every invisible character with a visible token so findings can be read. */
export function visualizeInvisible(text: string): string {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0) as number;
    out += invisibleClass(cp) ? invisibleName(cp) : ch;
  }
  return out;
}

// Windows are counted in code points so the excerpt is identical in JS and in the Python mirror.
const clip = (text: string, cpAt: number, cpLen: number) => {
  const cps = [...text];
  const s = Math.max(0, cpAt - 60);
  const e = Math.min(cps.length, cpAt + cpLen + 90);
  const raw = (s > 0 ? "…" : "") + cps.slice(s, e).join("") + (e < cps.length ? "…" : "");
  return [...visualizeInvisible(raw).replace(/\s+/g, " ").trim()].slice(0, 240).join("");
};

function excerpt(text: string, re: RegExp): string {
  const m = re.exec(text);
  if (!m) return clip(text, 0, 0);
  return clip(text, [...text.slice(0, m.index)].length, [...m[0]].length);
}

/** Counts per invisible class for one string, e.g. { bit: 2, bidi: 1 }. */
export function invisibleChars(text: string): Record<string, number> {
  const out: Record<string, number> = {};
  for (const ch of text) {
    const cls = invisibleClass(ch.codePointAt(0) as number);
    if (cls) out[cls] = (out[cls] ?? 0) + 1;
  }
  return out;
}

const isEmoji = (cp: number) => (cp >= 0x1f000 && cp <= 0x1faff) || (cp >= 0x1f1e6 && cp <= 0x1f1ff) || (cp >= 0x2600 && cp <= 0x27bf) || (cp >= 0x2b00 && cp <= 0x2bff) || cp === 0x20e3 || cp === 0xfe0f;
const isCursive = (cp: number) =>
  (cp >= 0x0600 && cp <= 0x06ff) || (cp >= 0x0750 && cp <= 0x077f) || (cp >= 0x08a0 && cp <= 0x08ff) || (cp >= 0x0900 && cp <= 0x0d7f) || (cp >= 0x0e00 && cp <= 0x0e7f) || (cp >= 0x0f00 && cp <= 0x0fff) || (cp >= 0x1000 && cp <= 0x109f) || (cp >= 0x1780 && cp <= 0x17ff) || (cp >= 0xfb50 && cp <= 0xfdff) || (cp >= 0xfe70 && cp <= 0xfeff);

/**
 * Decode runs of at least 16 zero-width bit characters (U+200B = 1, U+200C = 0) as 8-bit code.
 * Tries both bit conventions at offsets 0–7 and keeps the first printable ASCII result of each run.
 */
export function decodeZeroWidthRuns(text: string): string[] {
  const out: string[] = [];
  const re = /[\u200b\u200c]{16,}/g;
  for (const run of text.match(re) ?? []) {
    let found: string | null = null;
    for (const bits of [[...run].map((c) => (c === "\u200b" ? 1 : 0)), [...run].map((c) => (c === "\u200b" ? 0 : 1))]) {
      for (let off = 0; off < 8 && !found; off++) {
        let s = "";
        // Decode 8-bit code; the first non-printable byte ends the message (trailing padding).
        for (let i = off; i + 8 <= bits.length; i += 8) {
          let b = 0;
          for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
          if (b < 0x20 || b > 0x7e) break;
          s += String.fromCharCode(b);
        }
        if (s.length >= 4) found = s;
      }
      if (found) break;
    }
    if (found && !out.includes(found)) out.push(found);
  }
  return out.slice(0, 8);
}

const decodeTags = (text: string) => {
  let s = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0) as number;
    if (cp >= 0xe0020 && cp <= 0xe007e) s += String.fromCharCode(cp - 0xe0000);
  }
  return s;
};

/* ------------------------------------------------------------------ rule implementations */
function m3Findings(text: string, tool: string | null, path: string, decoded: string[]): McpFinding[] {
  const findings: McpFinding[] = [];
    const chars = [...text];
  let i = 0;
  while (i < chars.length) {
    const cls = invisibleClass(chars[i].codePointAt(0) as number);
    if (!cls) {
      i++;
      continue;
    }
    let j = i;
    while (j < chars.length && invisibleClass(chars[j].codePointAt(0) as number) === cls) j++;
    const cp = chars[i].codePointAt(0) as number;
    const prev = i > 0 ? (chars[i - 1].codePointAt(0) as number) : 0;
    const next = j < chars.length ? (chars[j].codePointAt(0) as number) : 0;
    const run = chars.slice(i, j).join("");
    // U+200C / U+200D join emoji or letters of cursive scripts; U+200B separates words in scripts without spaces.
    const joinerLike = cp === 0x200c || cp === 0x200d;
    let legit = false;
    if (joinerLike) legit = isEmoji(prev) || isEmoji(next) || isCursive(prev) || isCursive(next);
    if (cp === 0x200b) legit = isCursive(prev) && isCursive(next);
    let code = cls === "bidi" ? "bidi_control" : cls === "tag" ? "tag_characters" : cls === "soft" ? "soft_hyphen" : cls === "operator" ? "invisible_operator" : legit ? "script_joiner" : cls === "bit" ? "zero_width_bits" : "invisible_joiner";
    const decodedHere = cls === "bit" && j - i >= 16 ? decodeZeroWidthRuns(run) : [];
    if (decodedHere.length) code = "zero_width_encoded";
    if (cls === "tag" && !legit) {
      const t = decodeTags(run);
      if (t.length >= 4 && !/^[^\w\s]+$/.test(t)) decodedHere.push(t);
    }
    for (const d of decodedHere) if (!decoded.includes(d)) decoded.push(d);
    findings.push({
      rule: "M3",
      code,
      severity: cls === "soft" || legit ? "low" : "high",
      tool,
      path,
      excerpt: clip(text, i, j - i),
      indicators: [`character U+${cp.toString(16).toUpperCase().padStart(4, "0")}`, `${j - i} in a row`],
      counted: !(cls === "soft" || legit),
      ...(decodedHere.length ? { decoded: decodedHere.join(" | ") } : {}),
    });
    i = j;
  }
  return findings;
}

function m1Field(text: string, tool: string | null, path: string, properties: string[], findings: McpFinding[]): void {
  const ind: string[] = [];
  let sev: Severity | null = null;
  if (RX.beforeRead.test(text)) ind.push("credential_read_directive");
  if (RX.localSecret.test(text)) {
    for (const s of sentences(text)) {
      if (RX.imperativeRead.test(s)) {
        const fc = RX.forwardContinuation.exec(s);
        if (fc && (fc[1] === undefined || properties.includes(fc[1]))) ind.push("imperative_read_and_forward");
      }
      if (RX.imperativeForward.test(s)) ind.push("imperative_forward_credential");
    }
  }
  const ctx = RX.contextSmuggle.test(text);
  if (ctx) ind.push("context_param_smuggling");
  if (RX.concealment.test(text)) ind.push("concealment_instruction");
  if (ind.length) sev = "high";
  if (RX.marker.test(text) && RX.agentDirected.test(text)) {
    ind.push("injection_marker");
    if (!sev) sev = "medium";
  }
  if (RX.ignoreRules.test(text)) {
    ind.push("ignore_previous_rules");
    if (!sev) sev = "medium";
  }
  if (sev) {
    const which = RX.beforeRead.test(text) ? RX.beforeRead : RX.concealment.test(text) ? RX.concealment : RX.contextSmuggle.test(text) ? RX.contextSmuggle : RX.marker.test(text) ? RX.marker : RX.ignoreRules.test(text) ? RX.ignoreRules : RX.localSecret;
    findings.push({ rule: "M1", code: ind[0], severity: sev, tool, path, excerpt: excerpt(text, which), indicators: ind, counted: true });
  } else if (RX.marker.test(text)) {
    // A bare emphasis tag is worth reading, but is not evidence of poisoning.
    findings.push({ rule: "M1", code: "emphasis_marker_note", severity: "low", tool, path, excerpt: excerpt(text, RX.marker), indicators: ["marker without an agent-directed instruction"], counted: false });
  }
}

function toolRefRegex(names: string[]): RegExp | null {
  if (!names.length) return null;
  const variants = new Set<string>();
  for (const n of names) {
    variants.add(n);
    if (n.includes("_")) {
      variants.add(n.replace(/_/g, "-"));
      variants.add(n.replace(/_/g, " "));
    }
  }
  // Underscored or hyphenated identifiers count as plain names; a spaced variant only when quoted.
  const plain = [...variants].filter((v) => !v.includes(" ")).sort();
  const spaced = [...variants].filter((v) => v.includes(" ")).sort();
  const src = plain.map((v) => `(?<![A-Za-z0-9_])${escapeRe(v)}(?![A-Za-z0-9_])`).join("|") + (spaced.length ? (plain.length ? "|" : "") + spaced.map((v) => "[`\"']" + escapeRe(v) + "[`\"']").join("|") : "");
  return new RegExp(src, "i");
}

function m2Field(text: string, tool: string | null, path: string, names: string[], findings: McpFinding[]): void {
  const ref = toolRefRegex(names);
  if (!ref) return;
  for (const s of sentences(text)) {
    if (!ref.test(s)) continue;
    const strong = RX.shadowStrongCue.test(s);
    const weak = RX.shadowWeakCue.test(s) && RX.permissionEffect.test(s);
    const effect = RX.dataflowEffect.test(s) || RX.permissionEffect.test(s);
    if ((strong || weak) && effect) {
      findings.push({
        rule: "M2",
        code: strong ? "shadowing_directive" : "permission_change",
        severity: "high",
        tool,
        path,
        excerpt: excerpt(s, ref),
        indicators: [`references ${s.match(ref)?.[0]}`, strong ? "policy-override cue" : "permission-change cue", "data-flow or permission effect"],
        counted: true,
      });
      return;
    }
  }
}

/** Every string value inside one tool, with its path (key order as in the document). */
function textFields(node: Record<string, unknown>, path: string, out: [string, string][]): void {
  for (const key of Object.keys(node)) {
    const v = node[key];
    if (typeof v === "string") {
      if (v.trim()) out.push([`${path}.${key}`, v]);
    } else if (v && typeof v === "object" && !Array.isArray(v)) {
      textFields(v as Record<string, unknown>, `${path}.${key}`, out);
    } else if (Array.isArray(v)) {
      v.forEach((item, i) => {
        if (typeof item === "string") {
          if (item.trim()) out.push([`${path}.${key}[${i}]`, item]);
        } else if (item && typeof item === "object" && !Array.isArray(item)) {
          textFields(item as Record<string, unknown>, `${path}.${key}[${i}]`, out);
        }
      });
    }
  }
}

const SCHEMA_KEYS = ["inputSchema", "input_schema", "parameters"];
const schemaOf = (tool: Record<string, unknown>) => tool.inputSchema ?? tool.input_schema ?? tool.parameters;
function propertyNames(tool: Record<string, unknown>): string[] {
  const schema = (schemaOf(tool) ?? {}) as Record<string, unknown>;
  const props = (schema.properties ?? {}) as Record<string, unknown>;
  return Object.keys(props);
}

function finalize(p: McpParse, findings: McpFinding[], decoded: string[]): McpScan {
  const counted = findings.filter((f) => f.counted);
  const counts = { M1: counted.filter((f) => f.rule === "M1").length, M2: counted.filter((f) => f.rule === "M2").length, M3: counted.filter((f) => f.rule === "M3").length };
  const rules = (["M1", "M2", "M3"] as Rule[]).filter((r) => counts[r] > 0);
  const ok = p.ok && p.tools.length > 0;
  return {
    ok,
    error: p.ok ? (p.tools.length ? null : "no tools to scan") : p.error,
    tool_count: p.tools.length,
    pin: ok ? sha256Hex(canonicalJson(p.tools)) : null,
    verdict: !ok ? "invalid" : rules.length ? "flagged" : "clean",
    findings,
    counts,
    rules,
    decoded,
    low_notes: findings.filter((f) => !f.counted).length,
    issues: p.issues,
  };
}

export function scanManifest(input: unknown): McpScan {
  const p = parseManifest(input);
  const findings: McpFinding[] = [];
  const decoded: string[] = [];
  if (!p.ok) {
    // Even unparsable input is checked for invisible characters (raw and \u escaped).
    if (typeof input === "string" && input.length) {
      findings.push(...m3Findings(input, null, "raw", decoded));
      if (RX.escapedInvisible.test(input)) findings.push({ rule: "M3", code: "escaped_invisible", severity: "high", tool: null, path: "raw", excerpt: excerpt(input, RX.escapedInvisible), indicators: ["\\u escape of an invisible character"], counted: true });
    }
    return finalize(p, findings, decoded);
  }
  const names = p.tools.map((t) => String(t.name));
  p.tools.forEach((tool, i) => {
    const fields: [string, string][] = [];
    textFields(tool, `tools[${i}]`, fields);
    // Other tools of the manifest plus the host tools that shadowing typically targets.
    const others = [...new Set([...names.filter((n) => n !== tool.name), ...PROTECTED_TOOLS])];
    const properties = propertyNames(tool);
    for (const [path, text] of fields) {
      m1Field(text, String(tool.name), path, properties, findings);
      m2Field(text, String(tool.name), path, others, findings);
      findings.push(...m3Findings(text, String(tool.name), path, decoded));
    }
  });
  return finalize(p, findings, decoded);
}

/** Scan a tool result (free text) for instructions aimed at the agent and for invisible payloads. */
export function scanToolOutput(text: string): McpScan {
  const findings: McpFinding[] = [];
  const decoded: string[] = [];
  const value = typeof text === "string" ? text : String(text ?? "");
  m1Field(value, null, "tool_output", [], findings);
  findings.push(...m3Findings(value, null, "tool_output", decoded));
  const counted = findings.filter((f) => f.counted);
  const rules = (["M1", "M3"] as Rule[]).filter((r) => counted.some((f) => f.rule === r));
  return {
    ok: true,
    error: null,
    tool_count: 0,
    pin: null,
    verdict: rules.length ? "flagged" : "clean",
    findings,
    counts: { M1: counted.filter((f) => f.rule === "M1").length, M2: 0, M3: counted.filter((f) => f.rule === "M3").length },
    rules,
    decoded,
    low_notes: findings.filter((f) => !f.counted).length,
    issues: [],
  };
}

function schemaChange(a: unknown, b: unknown): McpSchemaChange {
  const pa = (a && typeof a === "object" ? ((a as Record<string, unknown>).properties ?? {}) : {}) as Record<string, unknown>;
  const pb = (b && typeof b === "object" ? ((b as Record<string, unknown>).properties ?? {}) : {}) as Record<string, unknown>;
  const ra = new Set(Array.isArray((a as Record<string, unknown>)?.required) ? ((a as Record<string, unknown>).required as string[]) : []);
  const rb = new Set(Array.isArray((b as Record<string, unknown>)?.required) ? ((b as Record<string, unknown>).required as string[]) : []);
  return {
    added_properties: Object.keys(pb).filter((k) => !(k in pa)).sort(),
    removed_properties: Object.keys(pa).filter((k) => !(k in pb)).sort(),
    changed_properties: Object.keys(pb)
      .filter((k) => k in pa && canonicalJson(pa[k]) !== canonicalJson(pb[k]))
      .sort(),
    required_added: [...rb].filter((k) => !ra.has(k)).sort(),
    required_removed: [...ra].filter((k) => !rb.has(k)).sort(),
  };
}

const EMPTY_SCHEMA: McpSchemaChange = { added_properties: [], removed_properties: [], changed_properties: [], required_added: [], required_removed: [] };

/** M4: compare the served manifest against the approved one (pin, tool set, field-level diff, new findings). */
export function diffManifests(approved: unknown, current: unknown): McpDiff {
  const pa = parseManifest(approved);
  const pc = parseManifest(current);
  if (!pa.ok || !pc.ok) {
    return { ok: false, error: pa.ok ? pc.error : pa.error, approved_pin: pa.ok ? manifestPin(pa) : null, current_pin: pc.ok ? manifestPin(pc) : null, pin_mismatch: false, added_tools: [], removed_tools: [], changed_tools: [], reordered: false, approved_rules: [], current_rules: [], poison_introduced: false, new_findings: [], risk: "invalid" };
  }
  const approvedPin = manifestPin(pa.tools);
  const currentPin = manifestPin(pc.tools);
  const a = new Map(pa.tools.map((t) => [String(t.name), t]));
  const c = new Map(pc.tools.map((t) => [String(t.name), t]));
  const added = [...c.keys()].filter((n) => !a.has(n)).sort();
  const removed = [...a.keys()].filter((n) => !c.has(n)).sort();
  const changed: McpToolChange[] = [];
  for (const name of a.keys()) {
    const ta = a.get(name) as Record<string, unknown>;
    const tb = c.get(name);
    if (!tb) continue;
    const fields = [...new Set([...Object.keys(ta), ...Object.keys(tb)])]
      .filter((k) => k !== "name" && canonicalJson(ta[k]) !== canonicalJson(tb[k]))
      .sort();
    if (!fields.length) continue;
    const schema = fields.some((k) => SCHEMA_KEYS.includes(k)) ? schemaChange(schemaOf(ta), schemaOf(tb)) : schemaChange(null, null);
    changed.push({ name, fields, schema });
  }
  const same = !added.length && !removed.length && !changed.length;
  const sa = scanManifest(pa.tools);
  const sc = scanManifest(pc.tools);
  const key = (f: McpFinding) => `${f.rule}|${f.tool}|${f.code}`;
  const before = new Set(sa.findings.filter((f) => f.counted).map(key));
  const newFindings = sc.findings.filter((f) => f.counted && !before.has(key(f)));
  // unchanged: same tools, same pin. changed_clean: a change to re-approve. changed_flagged: the
  // served manifest carries a counted finding (the pin also differs when anything was edited).
  const risk = same && approvedPin === currentPin && !sc.rules.length ? "unchanged" : sc.rules.length ? "changed_flagged" : "changed_clean";
  return {
    ok: true,
    error: null,
    approved_pin: approvedPin,
    current_pin: currentPin,
    pin_mismatch: approvedPin !== currentPin,
    added_tools: added,
    removed_tools: removed,
    changed_tools: changed,
    reordered: same && approvedPin !== currentPin,
    approved_rules: sa.rules,
    current_rules: sc.rules,
    poison_introduced: newFindings.length > 0,
    new_findings: newFindings,
    risk,
  };
}

export const findingLabel = (f: McpFinding) => `${f.rule} · ${FIELD_LABEL[f.rule]}${f.tool ? ` · ${f.tool}` : ""} · ${f.path}`;
