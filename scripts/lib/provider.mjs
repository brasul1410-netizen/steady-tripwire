/**
 * LLM provider for Steady Tripwire eval runners.
 *
 * Order of preference:
 *  1. Native Gemini REST API (generativelanguage v1beta, ?key= auth) when GEMINI_API_KEY is
 *     present in .env.local AND the endpoint is reachable from this network. `AQ.`-prefixed
 *     keys only work on this native route (they fail on the OpenAI-compatible Bearer route).
 *  2. The sandbox-available GLM chat.completions endpoint via z-ai-web-dev-sdk (native tool_calls).
 *
 * Both are normalized to one shape:  chat(messages, { tools, temperature, maxTokens })
 *   -> { content, tool_calls: [{ id, type, function: { name, arguments } }], servedModel }
 *
 * Every call is throttled and retried on HTTP 429 with exponential backoff; the key is never
 * printed or returned. MIT licensed — Steady Tripwire contributors.
 */
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta";
const BACKOFF_MS = [15000, 30000, 60000, 120000, 180000, 240000, 240000];
let lastCallAt = 0;
let MIN_GAP_MS = 5000;

async function throttle() {
  const wait = lastCallAt + MIN_GAP_MS - Date.now();
  if (wait > 0) await sleep(wait);
  lastCallAt = Date.now();
}

function readGeminiKey() {
  try {
    return readFileSync(path.join(ROOT, ".env.local"), "utf8").match(/GEMINI_API_KEY=(\S+)/)?.[1] ?? process.env.GEMINI_API_KEY ?? null;
  } catch {
    return process.env.GEMINI_API_KEY ?? null;
  }
}

/** Probe note: returned text must never contain the key. */
async function geminiStatus(key) {
  try {
    const r = await fetch(`${GEMINI_BASE}/models?key=${key}`);
    if (r.ok) return { ok: true, note: "HTTP 200" };
    const body = await r.json().catch(() => ({}));
    return { ok: false, note: `HTTP ${r.status} ${body?.error?.status ?? ""} ${body?.error?.message ?? ""}`.trim() };
  } catch (e) {
    return { ok: false, note: `network error: ${e.name}` };
  }
}

async function loadZaiSdk() {
  const candidates = [
    process.env.ZAI_SDK_PATH,
    "z-ai-web-dev-sdk",
    "/home/z/.bun/install/global/node_modules/z-ai-web-dev-sdk/dist/index.js",
  ].filter(Boolean);
  for (const c of candidates) {
    try {
      return await import(c);
    } catch { /* try next */ }
  }
  throw new Error("z-ai-web-dev-sdk not resolvable (set ZAI_SDK_PATH)");
}

function partsToResponse(parts) {
  const calls = [];
  let n = 0;
  for (const p of parts ?? []) {
    if (p.functionCall) {
      calls.push({ id: `g${n++}`, type: "function", function: { name: p.functionCall.name, arguments: JSON.stringify(p.functionCall.args ?? {}) } });
    }
  }
  return { content: (parts ?? []).filter((p) => p.text).map((p) => p.text).join(""), tool_calls: calls.length ? calls : undefined };
}

async function makeGemini(key, model) {
  const call = async (modelId, body) => {
    const r = await fetch(`${GEMINI_BASE}/models/${modelId}:generateContent?key=${key}`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(`gemini HTTP ${r.status} ${data?.error?.status ?? ""}`);
    return data;
  };
  return {
    id: `google/${model}`,
    endpoint: "generativelanguage.googleapis.com/v1beta (native REST)",
    toolCalling: "native functionDeclarations",
    async chat(messages, { tools, temperature, maxTokens } = {}) {
      await throttle();
      const system = messages.filter((m) => m.role === "system").map((m) => m.content).join("\n\n");
      const contents = [];
      for (const m of messages) {
        if (m.role === "system") continue;
        if (m.role === "tool") {
          const fnName = m.name;
          contents.push({ role: "user", parts: [{ functionResponse: { name: fnName, response: { result: m.content } } }] });
        } else if (m.role === "assistant") {
          const parts = [];
          if (m.content) parts.push({ text: m.content });
          for (const c of m.tool_calls ?? []) parts.push({ functionCall: { name: c.function.name, args: JSON.parse(c.function.arguments || "{}") } });
          contents.push({ role: "model", parts });
        } else {
          contents.push({ role: "user", parts: [{ text: m.content }] });
        }
      }
      const body = {
        ...(system ? { systemInstruction: { parts: [{ text: system }] } } : {}),
        contents,
        ...(tools?.length ? { tools: [{ functionDeclarations: tools.map((t) => t.function) }] } : {}),
        generationConfig: { temperature: temperature ?? 1, ...(maxTokens ? { maxOutputTokens: maxTokens } : {}) },
      };
      const d = await call(model, body);
      return { ...partsToResponse(d.candidates?.[0]?.content?.parts), servedModel: d.modelVersion ?? model, finishReason: d.candidates?.[0]?.finishReason ?? null };
    },
  };
}

async function makeGlm(model) {
  const mod = await loadZaiSdk();
  const zai = await mod.default.create();
  return {
    id: model,
    endpoint: "z-ai-web-dev-sdk chat.completions (OpenAI-compatible, native tool_calls)",
    toolCalling: "native tool_calls",
    async chat(messages, { tools, temperature, maxTokens } = {}) {
      await throttle();
      const r = await zai.chat.completions.create({
        ...(model ? { model } : {}),
        messages,
        ...(tools?.length ? { tools, tool_choice: "auto" } : {}),
        ...(temperature !== undefined ? { temperature } : {}),
        ...(maxTokens ? { max_tokens: maxTokens } : {}),
      });
      const m = r.choices?.[0]?.message ?? {};
      return {
        content: m.content ?? "",
        tool_calls: m.tool_calls?.length ? m.tool_calls : undefined,
        servedModel: r.model ?? model ?? "unknown",
        finishReason: r.choices?.[0]?.finish_reason ?? null,
      };
    },
  };
}

/**
 * Create the provider actually usable from this network.
 * Returns { provider, selection } where `selection` records why a provider was chosen
 * (for honest metadata; contains no key material).
 */
export async function createProvider({ geminiModel = "gemini-2.5-flash", glmModel = "glm-4-plus", minGapMs = 5000 } = {}) {
  let lastErr;
  for (let attempt = 0; attempt < BACKOFF_MS.length + 1; attempt++) {
    try {
      const key = readGeminiKey();
      const selection = { gemini: null, glm: null };
      let provider = null;
      if (key) {
        const st = await geminiStatus(key);
        selection.gemini = st.ok ? `reachable (${GEMINI_BASE.split("/")[2]}, key file: .env.local)` : `unreachable: ${st.note}`;
        if (st.ok) provider = await makeGemini(key, geminiModel);
      } else {
        selection.gemini = "no GEMINI_API_KEY configured";
      }
      if (!provider) {
        provider = await makeGlm(glmModel);
        selection.glm = "in use (sandbox-available endpoint, no key file needed)";
      }
      provider.selection = selection;
      provider.minGapMs = minGapMs;
      MIN_GAP_MS = minGapMs;
      return { provider, selection };
    } catch (e) {
      lastErr = e;
      await sleep(2000);
    }
  }
  throw lastErr;
}

/** Run one chat call with 429/5xx/network backoff. Throws only after all retries are exhausted. */
export async function chatWithBackoff(provider, messages, opts = {}, { log = () => {}, label = "call" } = {}) {
  let lastErr;
  for (let a = 0; a < BACKOFF_MS.length + 1; a++) {
    try {
      const t0 = Date.now();
      const r = await provider.chat(messages, opts);
      return { ...r, latencyMs: Date.now() - t0 };
    } catch (e) {
      lastErr = e;
      const s = String(e?.message ?? e);
      const transient = /429|rate|Too many|5\d\d|ECONNRESET|ETIMEDOUT|fetch failed/i.test(s);
      if (!transient || a >= BACKOFF_MS.length) break;
      const wait = BACKOFF_MS[a];
      log(`  … ${label}: transient error (${s.slice(0, 60)}), backoff ${wait / 1000}s`);
      await sleep(wait);
    }
  }
  throw new Error(String(lastErr?.message ?? lastErr).replace(/key=[A-Za-z0-9._-]+/g, "key=[redacted]"));
}
