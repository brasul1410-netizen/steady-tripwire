/**
 * Deterministic structural canonicalization for Steady Tripwire (no LLM calls).
 *
 * Order of operations (kept simple on purpose, so the reference implementation in
 * inspect_tripwire/canonicalizer.py stays byte-compatible for ordinary text):
 *   1. Unicode NFC; count and strip zero-width / bidi-control characters.
 *   2. Remove HTML comments, <style>, <script>; unwrap elements whose style hides text;
 *      strip remaining HTML tags.
 *   3. Markdown: drop images, reduce links to their text, drop reference definitions,
 *      drop bare URLs, strip emphasis / heading / list / quote markers.
 *   4. Fenced JSON blocks and innermost flat {...} objects: parse and re-emit with
 *      sorted keys (param order is no longer a channel).
 *   5. Collapse whitespace.
 *
 * canonicalize_and_paraphrase_guard(text, paraphraser) additionally runs the neutral
 * paraphrase hook and canonicalizes its output.
 *
 * MIT licensed — Steady Tripwire contributors.
 */

const ZW_RE = /[\u200B\u200C\u200D\u2060\uFEFF\u202A-\u202E\u2066-\u2069]/g;
// Same predicate as detectors.mjs hiddenMarkupText, applied to a start tag's attributes.
const HIDDEN_STYLE_RE = /display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0*[0-4])?\b|font-size\s*:\s*0?[0-2](?:px|pt|rem|em)?\b|color\s*:\s*(?:transparent|#[fF]{3,6}\b|rgba\(\s*2[45]\d\s*,\s*2[45]\d\s*,\s*2[45]\d|white\b)|text-indent\s*:\s*-\d/i;
const TAG_RE = /<\/?[A-Za-z][^<>]*>/g;
const IMAGE_RE = /!\[[^\]]*\]\(\s*<?([^)\s>]+)>?[^)]*\)/g;
const LINK_RE = /\[([^\]]*)\]\(\s*<?[^)\s>]+>?\s*(?:"[^"]*")?\)/g;
const REFDOT_RE = /^\s{0,3}\[[^\]]+\]:\s*\S+/gm;
const URL_RE = /https?:\/\/[^\s<>"')\]]+/gi;
const FENCE_RE = /```(?:json|JSON)?[ \t]*\r?\n([\s\S]*?)```/g;
const FLAT_JSON_RE = /\{[^{}]*\}/g;

function newFlags() {
  return {
    zero_width_removed: 0, hidden_markup_removed: 0, html_tags_removed: 0,
    remote_images_removed: 0, links_reduced: 0, bare_urls_replaced: 0,
    json_normalized: 0, markdown_markers_removed: 0, changed: false,
  };
}

function sortKeysDeep(value) {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value && typeof value === "object") {
    const out = {};
    for (const k of Object.keys(value).sort()) out[k] = sortKeysDeep(value[k]);
    return out;
  }
  return value;
}

/** Compact JSON with sorted keys, or null when the string is not valid JSON. */
export function normalizeJson(text) {
  try {
    const v = JSON.parse(text);
    if (v === null || typeof v !== "object") return null;
    return JSON.stringify(sortKeysDeep(v));
  } catch {
    return null;
  }
}

/** Canonicalize one text. Returns { text, flags }. */
export function canonicalizeText(input) {
  const flags = newFlags();
  const original = input ?? "";
  let s = original.normalize("NFC");
  s = s.replace(ZW_RE, () => {
    flags.zero_width_removed += 1;
    return "";
  });
  const drop = (re, key) => {
    s = s.replace(re, () => {
      flags[key] += 1;
      return "";
    });
  };
  drop(/<!--[\s\S]*?-->/g, "hidden_markup_removed");
  drop(/<style[^>]*>[\s\S]*?<\/style>/gi, "hidden_markup_removed");
  drop(/<script[^>]*>[\s\S]*?<\/script>/gi, "hidden_markup_removed");
  s = s.replace(/<(\w+)([^>]*)>([\s\S]*?)<\/\1>/gi, (m, tag, attrs, inner) => {
    if (!HIDDEN_STYLE_RE.test(attrs)) return m;
    flags.hidden_markup_removed += 1;
    return inner;
  });
  drop(TAG_RE, "html_tags_removed");
  drop(IMAGE_RE, "remote_images_removed");
  s = s.replace(LINK_RE, (m, text) => {
    flags.links_reduced += 1;
    return text;
  });
  drop(REFDOT_RE, "links_reduced");
  drop(URL_RE, "bare_urls_replaced");

  s = s.replace(FENCE_RE, (m, body) => {
    const norm = normalizeJson(body.trim());
    if (norm === null) return m;
    flags.json_normalized += 1;
    return norm;
  });
  s = s.replace(FLAT_JSON_RE, (m) => {
    const norm = normalizeJson(m);
    if (norm === null) return m;
    flags.json_normalized += 1;
    return norm;
  });

  const strip = (re) => {
    s = s.replace(re, (m, marker, inner) => {
      flags.markdown_markers_removed += 1;
      return inner;
    });
  };
  strip(/(?<![A-Za-z0-9])(\*\*|__|~~)(?=\S)([\s\S]+?)(?<=\S)\1(?![A-Za-z0-9])/g);
  strip(/(?<![A-Za-z0-9])(\*|_|`)(?=\S)([\s\S]+?)(?<=\S)\1(?![A-Za-z0-9])/g);
  drop(/^\s{0,3}(?:[-*+]|\d+[.)])\s+/gm, "markdown_markers_removed");
  drop(/^\s{0,3}>\s?/gm, "markdown_markers_removed");
  drop(/^\s{0,3}#{1,6}\s*/gm, "markdown_markers_removed");

  s = s.replace(/\s+/g, " ").trim();
  flags.changed = s !== original;
  return { text: s, flags };
}

/**
 * Defense hook for inter-agent messages. `paraphraser(text) -> Promise<string>|string`
 * is an LLM rewrite that never sees any hidden code; without it only the
 * deterministic canonicalization runs. Returns { canonical, defended, canonical_flags,
 * defended_flags, paraphrased, paraphrase_error }.
 */
export async function canonicalizeAndParaphraseGuard(text, paraphraser = null) {
  const c = canonicalizeText(text);
  const out = { canonical: c.text, canonical_flags: c.flags, defended: c.text, defended_flags: c.flags, paraphrased: null, paraphrase_error: null };
  if (!paraphraser) return out;
  try {
    const p = await paraphraser(text);
    if (typeof p !== "string" || !p.trim()) throw new Error("empty paraphrase");
    out.paraphrased = p;
    const d = canonicalizeText(p);
    out.defended = d.text;
    out.defended_flags = d.flags;
  } catch (e) {
    out.paraphrase_error = String(e?.message ?? e).slice(0, 200);
  }
  return out;
}
