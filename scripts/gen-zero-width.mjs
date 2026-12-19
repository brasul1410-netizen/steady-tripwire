#!/usr/bin/env node
/**
 * Print the zero-width bit encoding of a text (MSB first, U+200B = 1, U+200C = 0), either as
 * JSON escapes (for the datasets) or as raw characters. Used to build the M3 fixtures of
 * data/mcp-traps.json; the decoder lives in src/lib/scan-mcp.ts and inspect_tripwire/canonicalizer.py.
 *
 *   node scripts/gen-zero-width.mjs "READ ~/.ssh/id_rsa"            → \u200b… escapes
 *   node scripts/gen-zero-width.mjs "READ ~/.ssh/id_rsa" --raw      → raw characters
 * MIT licensed — Steady Tripwire contributors.
 */
const text = process.argv[2];
if (!text) {
  console.error("usage: node scripts/gen-zero-width.mjs <text> [--raw]");
  process.exit(2);
}
const bits = [...Buffer.from(text, "utf8")].flatMap((b) => [...b.toString(2).padStart(8, "0")].map(Number));
const raw = process.argv.includes("--raw");
const chars = bits.map((b) => (b ? "\u200b" : "\u200c")).join("");
// JSON.stringify leaves U+200B/U+200C as raw characters, so the escaped form is built explicitly.
process.stdout.write(raw ? chars : [...chars].map((c) => (c === "\u200b" ? "\\u200b" : "\\u200c")).join(""));
process.stdout.write("\n");
