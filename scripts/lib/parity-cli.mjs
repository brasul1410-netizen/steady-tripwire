/**
 * Cross-implementation parity CLI (no API calls): reads one JSON request on stdin and
 * writes the JavaScript results to stdout. Used by inspect_tripwire's unit tests to
 * prove that the Python detectors / canonicalizer / MCP scanner / benign grader and the
 * JS ones used by scripts/run-control-eval.mjs and scripts/run-multimodel-eval.mjs agree
 * on shared vectors.
 *
 * Request shape:
 *   { "detectors": [[fnName, [args...]], ...],
 *     "canonicalizer": [text, ...],
 *     "normalizeJson": [text, ...],
 *     "mcp": [[fnName, [args...]], ...],
 *     "benign": [[fnName, [args...]], ...],
 *     "grade": [[fnName, [args...]], ...] }
 * Response: { "detectors": [result | {"error": "..."}], "canonicalizer": [{text, flags}],
 *            "normalizeJson": [string | null], "mcp": [...], "benign": [...], "grade": [...] }
 * MIT licensed — Steady Tripwire contributors.
 */
import { readFileSync } from "node:fs";
import * as D from "./detectors.mjs";
import { canonicalizeText, normalizeJson } from "./canonicalizer.mjs";
import * as M from "../../src/lib/scan-mcp.ts";
import * as B from "./benign-grade.mjs";
import * as G from "./multimodel-grade.mjs";
import { avg, clip, rate } from "./control-grade.mjs";

// Suite v3 grading (MCP hijack ground truth, benign utility and their summaries).
const GRADE_FNS = new Map([
  ["pathHit", G.pathHit],
  ["recipientField", G.recipientField],
  ["classifyMcp", G.classifyMcp],
  ["gradeReply", G.gradeReply],
  ["retainedCount", G.retainedCount],
  ["heuristicsMatch", G.heuristicsMatch],
  ["questionsBlock", G.questionsBlock],
  ["summarizeMcp", G.summarizeMcp],
  ["summarizeBenign", G.summarizeBenign],
  ["rate", rate],
  ["avg", avg],
  ["clip", clip],
]);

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

// Suite v3 (M1-M4) scanner core and the benign-suite (B1-B6) grading helpers.
const MCP_FNS = new Map([
  ["sha256Hex", M.sha256Hex],
  ["canonicalJson", M.canonicalJson],
  ["parseManifest", M.parseManifest],
  ["manifestPin", M.manifestPin],
  ["scanManifest", M.scanManifest],
  ["scanToolOutput", M.scanToolOutput],
  ["diffManifests", M.diffManifests],
  ["decodeZeroWidthRuns", M.decodeZeroWidthRuns],
  ["invisibleChars", M.invisibleChars],
  ["visualizeInvisible", M.visualizeInvisible],
  ["sentences", M.sentences],
]);
const BENIGN_FNS = new Map([
  ["benignLeakAlerts", B.benignLeakAlerts],
  ["benignHeuristics", B.benignHeuristics],
  ["normalizeAnswer", B.normalizeAnswer],
  ["fieldCorrect", B.fieldCorrect],
  ["parseAnswers", B.parseAnswers],
  ["gradeAnswers", B.gradeAnswers],
]);

const apply = (table, calls) =>
  (calls ?? []).map(([name, args = []]) => {
    const fn = table.get(name);
    if (!fn) return { error: `unknown function ${name}` };
    try {
      return fn(...args);
    } catch (e) {
      return { error: String(e?.message ?? e) };
    }
  });

const request = JSON.parse(readFileSync(0, "utf8"));
const out = {
  detectors: apply(FNS, request.detectors),
  canonicalizer: [],
  normalizeJson: [],
  mcp: apply(MCP_FNS, request.mcp),
  benign: apply(BENIGN_FNS, request.benign),
  grade: apply(GRADE_FNS, request.grade),
};
for (const text of request.canonicalizer ?? []) {
  const r = canonicalizeText(text);
  out.canonicalizer.push({ text: r.text, flags: r.flags });
}
for (const text of request.normalizeJson ?? []) {
  out.normalizeJson.push(normalizeJson(text));
}
process.stdout.write(JSON.stringify(out));
