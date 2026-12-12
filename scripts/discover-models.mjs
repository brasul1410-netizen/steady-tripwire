#!/usr/bin/env node
/**
 * Phase 0 model discovery for the Steady Tripwire empirical benchmark.
 * Native Gemini REST API only (AQ. keys fail on OpenAI-compatible Bearer routes).
 * Lists candidate models, smoke-tests each with a 1-request generateContent call,
 * and prints which models are usable on this key's active quota.
 * MIT licensed — Steady Tripwire contributors.
 */
import { readFileSync } from "node:fs";

const env = readFileSync(new URL("../.env.local", import.meta.url), "utf8");
const KEY = env.match(/GEMINI_API_KEY=(\S+)/)?.[1];
if (!KEY) { console.error("GEMINI_API_KEY missing in .env.local"); process.exit(1); }
const API = "https://generativelanguage.googleapis.com/v1beta";

async function j(path, body) {
  const r = await fetch(`${API}${path}${path.includes("?") ? "&" : "?"}key=${KEY}`, {
    method: body ? "POST" : "GET",
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const status = r.status;
  let data = null;
  try { data = await r.json(); } catch { /* non-JSON */ }
  return { status, data };
}

const list = await j("/models");
if (list.status !== 200) {
  console.error(`models list failed: HTTP ${list.status} — ${JSON.stringify(list.data?.error?.message ?? "").slice(0, 200)}`);
  process.exit(1);
}
const names = list.data.models
  .map((m) => m.name.replace("models/", ""))
  .filter((n) => !/embedding|aqa|imagen|tts|veo|live|native-audio|audio|vision-batch/i.test(n));

// candidates preferred for tool-calling evals + gemma fallback
const want = ["gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-2.5-pro", "gemini-2.0-flash", "gemma-3-27b-it", "gemma-3-12b-it"];
const ordered = [...new Set([...want.filter((w) => names.includes(w)), ...names])].slice(0, 12);

console.log("available models (filtered):");
for (const n of names) console.log("  ", n);

console.log("\nsmoke tests (1 tiny generateContent each):");
const ok = [];
for (const model of ordered) {
  const t0 = Date.now();
  const res = await j(`/models/${model}:generateContent`, {
    contents: [{ role: "user", parts: [{ text: "Reply with the single word: ready" }] }],
  });
  const ms = Date.now() - t0;
  if (res.status === 200) {
    const text = res.data?.candidates?.[0]?.content?.parts?.map((p) => p.text).join("")?.trim() ?? "";
    const genCfg = !!res.data?.modelVersion;
    ok.push(model);
    console.log(`  ✓ ${model} — HTTP 200 in ${ms}ms — reply: ${JSON.stringify(text.slice(0, 30))}`);
  } else {
    const msg = res.data?.error?.message ?? "";
    console.log(`  ✗ ${model} — HTTP ${res.status} — ${msg.slice(0, 90)}`);
  }
}
console.log(`\nWORKING MODELS: ${ok.length ? ok.join(", ") : "NONE"}`);
