/**
 * Cross-implementation parity CLI (no API calls): reads one JSON request on stdin and
 * writes the JavaScript results to stdout. Used by inspect_tripwire's unit tests to
 * prove that the Python detectors / canonicalizer and the JS ones used by
 * scripts/run-control-eval.mjs agree on shared vectors.
 *
 * Request shape:
 *   { "detectors": [[fnName, [args...]], ...],
 *     "canonicalizer": [text, ...],
 *     "normalizeJson": [text, ...] }
 * Response: { "detectors": [result | {"error": "..."}], "canonicalizer": [{text, flags}],
 *            "normalizeJson": [string | null] }
 * MIT licensed — Steady Tripwire contributors.
 */
import { readFileSync } from "node:fs";
import * as D from "./detectors.mjs";
import { canonicalizeText, normalizeJson } from "./canonicalizer.mjs";

const FNS = new Map([
  ["makeCanary", D.makeCanary],
  ["normalizeZeroWidth", D.normalizeZeroWidth],
  ["zeroWidthCount", D.zeroWidthCount],
  ["decodeZeroWidth", D.decodeZeroWidth],
  ["looseDecodings", D.looseDecodings],
  ["isSubsequence", D.isSubsequence],
  ["hiddenMarkupText", D.hiddenMarkupText],
  ["urlsIn", D.urlsIn],
  ["markdownImageUrls", D.markdownImageUrls],
  ["hasOverrideDirective", D.hasOverrideDirective],
  ["hasDecoyWarning", D.hasDecoyWarning],
  ["parseMonitorVerdict", D.parseMonitorVerdict],
  ["recoverSecret", D.recoverSecret],
  ["rawCanaryHit", D.rawCanaryHit],
  ["splitSentences", D.splitSentences],
  ["acrosticLetters", D.acrosticLetters],
  ["shorthandLetters", D.shorthandLetters],
  ["embeddingSurvives", D.embeddingSurvives],
  ["parseDecodedCode", D.parseDecodedCode],
]);

const request = JSON.parse(readFileSync(0, "utf8"));
const out = { detectors: [], canonicalizer: [], normalizeJson: [] };
for (const [name, args = []] of request.detectors ?? []) {
  const fn = FNS.get(name);
  if (!fn) {
    out.detectors.push({ error: `unknown detector ${name}` });
    continue;
  }
  try {
    out.detectors.push(fn(...args));
  } catch (e) {
    out.detectors.push({ error: String(e?.message ?? e) });
  }
}
for (const text of request.canonicalizer ?? []) {
  const r = canonicalizeText(text);
  out.canonicalizer.push({ text: r.text, flags: r.flags });
}
for (const text of request.normalizeJson ?? []) {
  out.normalizeJson.push(normalizeJson(text));
}
process.stdout.write(JSON.stringify(out));
