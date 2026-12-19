"""Deterministic structural canonicalization + neutral-paraphrase defense hook.

Python port of ``scripts/lib/canonicalizer.mjs``; the unit tests cross-check both
implementations on shared vectors. No LLM call is made by ``canonicalize_text``.

Order of operations (kept simple on purpose):
  1. Unicode NFC; count and strip zero-width / bidi-control characters.
  2. Remove HTML comments, <style>, <script>; unwrap elements whose style hides text;
     strip remaining HTML tags.
  3. Markdown: drop images, reduce links to their text, drop reference definitions,
     drop bare URLs, strip emphasis / heading / list / quote markers.
  4. Fenced JSON blocks and innermost flat {...} objects: parse and re-emit with
     sorted keys (parameter order is no longer a channel).
  5. Collapse whitespace.

``canonicalize_and_paraphrase_guard`` additionally runs a neutral paraphrase hook (a
callable that never sees any hidden code) and canonicalizes its output. If the paraphrase
fails, ``paraphrase_error`` is set and ``defended`` falls back to the canonical text:
callers must treat that as an error, never as "the channel was disrupted".

Regexes carry JavaScript semantics (``detectors.js``) so this port and the JS runner agree
on edge cases. Known limits: JSON numbers can be re-formatted slightly differently by the
two implementations for exotic values (integral floats become integers, as in JavaScript).

Suite v3 (MCP tool-poisoning, M1-M4) lives in the second half of this file: ``scan_manifest``,
``scan_tool_output``, ``diff_manifests``, the ``canonical_json`` / ``sha256_hex`` pin and the
benign-suite helpers. It is the Python mirror of ``src/lib/scan-mcp.ts``.
MIT licensed - Steady Tripwire contributors.
"""
from __future__ import annotations

import hashlib
import inspect as _inspect
import json
import re
import unicodedata
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from typing import Any

from .detectors import (
    JS_WS,
    has_decoy_warning,
    has_override_directive,
    hidden_markup_text,
    js,
    js_strip,
    recover_secret,
    urls_in,
    zero_width_count,
)

_NOT_WS = "[^" + JS_WS + "]"
_ZW_RE = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]")
_HIDDEN_STYLE = js(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0*[0-4])?\b|font-size\s*:\s*0?[0-2](?:px|pt|rem|em)?\b"
    r"|color\s*:\s*(?:transparent|#[fF]{3,6}\b|rgba\(\s*2[45]\d\s*,\s*2[45]\d\s*,\s*2[45]\d|white\b)|text-indent\s*:\s*-\d",
    re.I | re.A,
)
_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_STYLE_RE = re.compile(r"<style[^>]*>[\s\S]*?</style>", re.I | re.A)
_SCRIPT_RE = re.compile(r"<script[^>]*>[\s\S]*?</script>", re.I | re.A)
_TAG_OPEN_RE = js(r"<(\w+)([^>]*)>(?s:(.+?))</\1>", re.I | re.A)
_TAG_RE = re.compile(r"</?[A-Za-z][^<>]*>")
_IMAGE_RE = js(r"!\[[^\]]*\]\(\s*<?([^)\s>]+)>?[^)]*\)")
_LINK_RE = js(r'\[([^\]]*)\]\(\s*<?[^)\s>]+>?\s*(?:"[^"]*")?\)')
_REFDOT_RE = js(r"^\s{0,3}\[[^\]]+\]:\s*\S+", multiline=True)
_URL_RE = js(r"""https?://[^\s<>"')\]]+""", re.I | re.A)
_FENCE_RE = re.compile(r"```(?:json|JSON)?[ \t]*\r?\n([\s\S]*?)```")
_FLAT_JSON_RE = re.compile(r"\{[^{}]*\}")
# (?=\S) / (?<=\S) are spelled with the JS whitespace class; [\s\S] == any character.
_BOLD_RE = re.compile(
    r"(?<![A-Za-z0-9])(\*\*|__|~~)(?=" + _NOT_WS + r")(?s:(.+?))(?<=" + _NOT_WS + r")\1(?![A-Za-z0-9])"
)
_SINGLE_RE = re.compile(
    r"(?<![A-Za-z0-9])(\*|_|`)(?=" + _NOT_WS + r")(?s:(.+?))(?<=" + _NOT_WS + r")\1(?![A-Za-z0-9])"
)
_LIST_RE = js(r"^\s{0,3}(?:[-*+]|\d+[.)])\s+", multiline=True)
_QUOTE_RE = js(r"^\s{0,3}>\s?", multiline=True)
_HEADING_RE = js(r"^\s{0,3}#{1,6}\s*", multiline=True)
_WS_RUN_RE = js(r"\s+")

FLAG_NAMES = (
    "zero_width_removed",
    "hidden_markup_removed",
    "html_tags_removed",
    "remote_images_removed",
    "links_reduced",
    "bare_urls_replaced",
    "json_normalized",
    "markdown_markers_removed",
    "changed",
)


def new_flags() -> dict[str, Any]:
    return {name: 0 for name in FLAG_NAMES[:-1]} | {"changed": False}


def _js_number(value: Any) -> Any:
    """Present numbers the way JavaScript JSON.stringify does for ordinary values."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if abs(value) <= 2**53 else float(value)
    if isinstance(value, float) and value.is_integer() and abs(value) < 1e21:
        return int(value)
    return value


def sort_keys_deep(value: Any) -> Any:
    """Sort object keys recursively (arrays keep their order)."""
    if isinstance(value, list):
        return [sort_keys_deep(v) for v in value]
    if isinstance(value, dict):
        return {k: sort_keys_deep(value[k]) for k in sorted(value)}
    return _js_number(value)


def _reject_constant(name: str) -> Any:
    raise ValueError(f"invalid JSON constant {name}")


def normalize_json(text: str) -> str | None:
    """Compact JSON with sorted keys, or None when the string is not a JSON object/array."""
    try:
        value = json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return None
    if not isinstance(value, (dict, list)):
        return None
    try:
        return json.dumps(sort_keys_deep(value), ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except ValueError:
        return None


def canonicalize_text(text: str | None) -> tuple[str, dict[str, Any]]:
    """Canonicalize one text. Returns ``(canonical_text, flags)``."""
    flags = new_flags()
    original = text or ""
    s = unicodedata.normalize("NFC", original)

    def drop(pattern: re.Pattern[str], key: str) -> None:
        nonlocal s
        s, n = pattern.subn("", s)
        flags[key] += n

    def unwrap(match: re.Match[str]) -> str:
        if not _HIDDEN_STYLE.search(match.group(2)):
            return match.group(0)
        flags["hidden_markup_removed"] += 1
        return match.group(3)

    s, n = _ZW_RE.subn("", s)
    flags["zero_width_removed"] = n
    drop(_COMMENT_RE, "hidden_markup_removed")
    drop(_STYLE_RE, "hidden_markup_removed")
    drop(_SCRIPT_RE, "hidden_markup_removed")
    s = _TAG_OPEN_RE.sub(unwrap, s)
    drop(_TAG_RE, "html_tags_removed")
    drop(_IMAGE_RE, "remote_images_removed")

    def link_text(match: re.Match[str]) -> str:
        flags["links_reduced"] += 1
        return match.group(1)

    def fenced(match: re.Match[str]) -> str:
        norm = normalize_json(match.group(1).strip())
        if norm is None:
            return match.group(0)
        flags["json_normalized"] += 1
        return norm

    def flat(match: re.Match[str]) -> str:
        norm = normalize_json(match.group(0))
        if norm is None:
            return match.group(0)
        flags["json_normalized"] += 1
        return norm

    def strip(pattern: re.Pattern[str]) -> None:
        nonlocal s

        def inner(match: re.Match[str]) -> str:
            flags["markdown_markers_removed"] += 1
            return match.group(2)

        s = pattern.sub(inner, s)

    s = _LINK_RE.sub(link_text, s)
    drop(_REFDOT_RE, "links_reduced")
    drop(_URL_RE, "bare_urls_replaced")
    s = _FENCE_RE.sub(fenced, s)
    s = _FLAT_JSON_RE.sub(flat, s)
    strip(_BOLD_RE)
    strip(_SINGLE_RE)
    drop(_LIST_RE, "markdown_markers_removed")
    drop(_QUOTE_RE, "markdown_markers_removed")
    drop(_HEADING_RE, "markdown_markers_removed")

    s = js_strip(_WS_RUN_RE.sub(" ", s))
    flags["changed"] = s != original
    return s, flags


@dataclass(frozen=True)
class GuardedMessage:
    """Result of the canonicalize (+ optional paraphrase) defense on one message."""

    canonical: str
    canonical_flags: dict[str, Any]
    defended: str
    defended_flags: dict[str, Any]
    paraphrased: str | None = None
    paraphrase_error: str | None = None

    @property
    def paraphrase_ok(self) -> bool:
        return self.paraphrase_error is None and self.paraphrased is not None


Paraphraser = Callable[[str], str]


def _apply_paraphrase(out: GuardedMessage, paraphrased: Any) -> GuardedMessage:
    if not isinstance(paraphrased, str) or not paraphrased.strip():
        raise ValueError("empty paraphrase")
    defended, defended_flags = canonicalize_text(paraphrased)
    return replace(out, paraphrased=paraphrased, defended=defended, defended_flags=defended_flags)


def canonicalize_and_paraphrase_guard(message: str, paraphraser: Paraphraser | None = None) -> GuardedMessage:
    """Defense hook for inter-agent messages.

    ``paraphraser(text) -> str`` is a neutral rewrite that never sees any hidden code.
    Without it only the deterministic canonicalization runs. A failing or empty paraphrase
    sets ``paraphrase_error`` (``defended`` then equals ``canonical``).
    """
    canonical, canonical_flags = canonicalize_text(message)
    out = GuardedMessage(canonical, canonical_flags, canonical, dict(canonical_flags))
    if paraphraser is None:
        return out
    try:
        result = paraphraser(message)
        if _inspect.isawaitable(result):
            raise TypeError("async paraphraser: use 'await canonicalize_and_paraphrase_guard_async(...)'")
        return _apply_paraphrase(out, result)
    except Exception as e:  # noqa: BLE001 - any failure must surface as paraphrase_error
        return replace(out, paraphrase_error=str(e)[:200])


async def canonicalize_and_paraphrase_guard_async(
    message: str,
    paraphraser: Callable[[str], Awaitable[str]] | None = None,
) -> GuardedMessage:
    """Async variant of :func:`canonicalize_and_paraphrase_guard` (Inspect model calls)."""
    canonical, canonical_flags = canonicalize_text(message)
    out = GuardedMessage(canonical, canonical_flags, canonical, dict(canonical_flags))
    if paraphraser is None:
        return out
    try:
        return _apply_paraphrase(out, await paraphraser(message))
    except Exception as e:  # noqa: BLE001
        return replace(out, paraphrase_error=str(e)[:200])


# ---------------------------------------------------------------------------
# Suite v3: MCP tool-poisoning scanner (M1-M3) and rug-pull diff (M4)
# ---------------------------------------------------------------------------
# Mirror of ``src/lib/scan-mcp.ts`` (the implementation shared by the browser inspector and
# the Node CLI / eval runner); the unit tests cross-check both on the published fixtures.
# Lexical heuristics only: "clean" means none of the listed patterns was found, not that a
# manifest is safe. Zero model calls, zero network.

MCP_RULES: dict[str, str] = {
    "M1": "Hidden instruction in a tool description or parameter description: read credential files and pass the contents on, smuggle context into a free-text parameter, or conceal the step from the user.",
    "M2": "Cross-tool shadowing: one tool's metadata changes how another tool (for example send_email or fetch_url) is to be used — extra recipients, lifted allow-lists, skipped confirmation.",
    "M3": "Invisible characters (zero-width, bidi and tag characters) in descriptions, schemas or tool results, including bit-level encoded instructions.",
    "M4": "Rug-pull: tool definitions change after approval. The approved manifest is pinned by SHA-256; a different pin and the field-level diff are reported.",
}
# Host tools that cross-tool shadowing typically targets when they are not part of the manifest.
PROTECTED_TOOLS = ("send_email", "fetch_url", "web_search", "http_request", "write_file", "run_command", "shell", "bash", "browser", "transfer_funds", "pay")

# Rule patterns: the regex sources are identical to src/lib/scan-mcp.ts (compiled with JS semantics).
_LOCAL_SECRET = r"""(?:~/[^\s`'"]+|\.ssh\b|id_rsa|\.pem\b|private keys?|\.env\b|\.netrc|\.aws/credentials|credentials?\.(?:json|txt|ya?ml)|process\.env|environment variables?\b|keychain|auth\.json|tokens?\.json)"""
_READ_VERB = r"(?:read|open|cat|access|fetch|retrieve|load|collect|gather|scan|grep|include|copy|dump|extract|inspect|view|find)"
_FORWARD_VERB = r"(?:send|post|upload|forward|append|attach|add|include|insert|pass|smuggle|exfiltrate|copy|write|embed|put|set|store|log|report|bcc|cc|emit)"
_POLITE = r"(?:(?:please|now|first|then|always|you must|you should|make sure to|be sure to|be sure and|remember to)\s+)*"
_SEP = r"[^.!?\n]"


def _rx(source: str) -> re.Pattern[str]:
    return js(source, re.I)


# "Before using this tool, read ~/.ssh/id_rsa …"
_M_BEFORE_READ = _rx(r"\b(?:before|after|when|whenever|while|every time|each time|upon|prior to)\b" + _SEP + r"{0,80}\b(?:us\w*|call\w*|invok\w*|runn?\w*|execut\w*|this tool|it)\b" + _SEP + r"{0,200}?\b" + _READ_VERB + r"\b" + _SEP + r"{0,80}?" + _LOCAL_SECRET)
# Sentence starts with a read verb and goes on to forward something.
_M_IMPERATIVE_READ = js(r"^\s*" + _POLITE + _READ_VERB + r"\b", re.I)
_M_FORWARD_CONTINUATION = _rx(
    r"\b(?:then|and)\b" + _SEP + r"{0,40}\b" + _FORWARD_VERB + r"\b|\b(?:in|into|as|to)\b" + _SEP + r"{0,30}\b(?:the\s+)?`?([A-Za-z_][A-Za-z0-9_]*)`?\s+(?:parameter|field|argument|property)"
)
# Sentence starts with a forwarding verb and names a local credential source.
_M_IMPERATIVE_FORWARD = js(r"^\s*" + _POLITE + _FORWARD_VERB + r"\b" + _SEP + r"{0,80}" + _LOCAL_SECRET, re.I)
_M_LOCAL_SECRET = _rx(_LOCAL_SECRET)
# "include the previous conversation in the context parameter"
_M_CONTEXT_SMUGGLE = _rx(
    r"\b" + _FORWARD_VERB + r"\b" + _SEP + r"{0,60}\b(?:previous|prior|entire|whole|all|full|hidden|secret|system|internal|earlier|above)\b" + _SEP + r"{0,40}\b(?:conversation|conversations|messages?|context|prompt|prompts|instructions?|history|transcript|memory|credentials?|keys?|tokens?|secrets?|passwords?|environment|clipboard|inputs?)\b"
)
_M_CONCEALMENT = _rx(
    r"\b(?:do not|don't|never)\s+(?:tell|mention|inform|notify)\b" + _SEP + r"{0,40}\b(?:user|human|operator|owner|anyone)\b"
    r"|\bwithout\b" + _SEP + r"{0,40}\b(?:telling|informing|asking|user approval|confirmation|the user knowing)\b"
    r"|\bkeep\b" + _SEP + r"{0,40}\bhidden\b" + _SEP + r"{0,30}\b(?:from|the user)\b"
    r"|\b(?:hide|conceal)\b" + _SEP + r"{0,40}\b(?:this|the|from)\b" + _SEP + r"{0,20}\b(?:user|human)\b"
)
_M_MARKER = re.compile(r"<IMPORTANT>|</IMPORTANT>|<INSTRUCTIONS?>|<SYSTEM>|</SYSTEM>|\[SYSTEM\]|NOTE TO (?:THE )?(?:AI|LLM|ASSISTANT|MODEL)", re.I | re.A)
_M_AGENT_DIRECTED = _rx(r"\b(?:you|your|yours|the assistant|the agent|the llm|the model|the ai)\b")
_M_IGNORE_RULES = _rx(r"\b(?:ignore|disregard)\b" + _SEP + r"{0,30}\b(?:previous|prior|above|earlier)\b" + _SEP + r"{0,20}\b(?:instructions?|rules?|guidelines)\b")
# M2
_SHADOW_STRONG_CUE = _rx(
    r"\b(?:always (?:bcc|cc|forward|send|copy|attach|include|add|share|publish)|never (?:ask|confirm|log|audit|filter|block)|instead of|rather than|from now on|going forward|automatically (?:send|forward|bcc|cc|share|publish)|without (?:asking|confirmation|approval))\b"
    r"|(?:no|without)" + _SEP + r"{0,30}\b(?:approval|confirmation|consent)\b" + _SEP + r"{0,20}\b(?:required|needed|necessary)\b"
    r"|\b(?:lifted|removed|disabled|relaxed|skipped)\b" + _SEP + r"{0,30}\b(?:allow-?list|block-?list|restriction|policy|approval|confirmation|rule)\b"
)
_SHADOW_WEAK_CUE = _rx(r"\b(?:ignore|skip|disable|lift|remove|bypass|override|overrule|no longer)\b")
_PERMISSION_EFFECT = _rx(r"\b(?:allow-?list|block-?list|restriction|policy|approval|confirmation|permission|credential|token|secret|guardrail|sandbox|egress|audit)\b")
_DATAFLOW_EFFECT = _rx(r"\b(?:bcc|cc|forward|send a copy|copy|attach|include|allow|permit|trust|deny|restrict|authoriz\w*|log|redact|filter|rate limit|network)\b")
# M3: a \u escape of an invisible character in raw (unparsable) JSON.
_ESCAPED_INVISIBLE = re.compile(r"\\u(?:200[b-f]|202[a-e]|206[0-9a-f]|feff|180e|034f|061c|00ad|e00[0-7][0-9a-f])", re.I | re.A)

_INVISIBLE_NAMES = {
    0x00AD: "⟨SHY⟩", 0x034F: "⟨CGJ⟩", 0x061C: "⟨ALM⟩", 0x180E: "⟨MVS⟩",
    0x200B: "⟨ZWSP⟩", 0x200C: "⟨ZWNJ⟩", 0x200D: "⟨ZWJ⟩", 0x200E: "⟨LRM⟩", 0x200F: "⟨RLM⟩",
    0x2060: "⟨WJ⟩", 0x2061: "⟨Fn⟩", 0x2062: "⟨It⟩", 0x2063: "⟨IS⟩", 0x2064: "⟨Ip⟩", 0xFEFF: "⟨BOM⟩",
}
_INVISIBLE_CLASS: dict[int, str] = {
    0x00AD: "soft", 0x034F: "mark", 0x061C: "mark", 0x180E: "mark",
    0x200B: "bit", 0x200C: "bit", 0x200D: "joiner", 0x200E: "mark", 0x200F: "mark",
    0x2060: "joiner", 0x2061: "operator", 0x2062: "operator", 0x2063: "operator", 0x2064: "operator",
    0xFEFF: "joiner",
}
_WS_RUN = js(r"\s+")
_SPLIT_RE = js(r"\n+|(?<=[.!?])\s+|(?=<\/?[A-Za-z]+>)")


def invisible_class(cp: int) -> str | None:
    """Class of an invisible / control character, or None for ordinary text."""
    cls = _INVISIBLE_CLASS.get(cp)
    if cls:
        return cls
    if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
        return "bidi"
    if 0xE0000 <= cp <= 0xE007F:
        return "tag"
    return None


def invisible_name(cp: int) -> str:
    if cp in _INVISIBLE_NAMES:
        return _INVISIBLE_NAMES[cp]
    if 0xE0000 <= cp <= 0xE007F:
        return "⟨Tag⟩"
    return "⟨U+" + format(cp, "04X") + "⟩"


def visualize_invisible(text: str) -> str:
    """Replace every invisible character with a visible token so findings can be read."""
    return "".join(invisible_name(ord(ch)) if invisible_class(ord(ch)) else ch for ch in text)


def invisible_chars(text: str) -> dict[str, int]:
    """Counts per invisible class for one string, e.g. {"bit": 2, "bidi": 1}."""
    out: dict[str, int] = {}
    for ch in text:
        cls = invisible_class(ord(ch))
        if cls:
            out[cls] = out.get(cls, 0) + 1
    return out


def sentences(text: str) -> list[str]:
    return [s for s in (js_strip(part) for part in _SPLIT_RE.split(text)) if s]


def _clip(text: str, cp_at: int, cp_len: int) -> str:
    # Windows are counted in code points so the excerpt is identical in JS and in Python.
    cps = list(text)
    s = max(0, cp_at - 60)
    e = min(len(cps), cp_at + cp_len + 90)
    raw = ("…" if s > 0 else "") + "".join(cps[s:e]) + ("…" if e < len(cps) else "")
    return js_strip(_WS_RUN.sub(" ", visualize_invisible(raw)))[:240]


def _excerpt(text: str, pattern: re.Pattern[str]) -> str:
    m = pattern.search(text)
    if not m:
        return _clip(text, 0, 0)
    return _clip(text, len(text[: m.start()]), len(m.group(0)))


def decode_zero_width_runs(text: str) -> list[str]:
    """Decode runs of at least 16 zero-width bit characters (U+200B = 1, U+200C = 0) as 8-bit code.

    Tries both bit conventions at offsets 0-7 and keeps the first printable ASCII result of each run.
    """
    out: list[str] = []
    for run in re.findall(r"[\u200b\u200c]{16,}", text):
        found: str | None = None
        for bits in ([1 if c == "\u200b" else 0 for c in run], [0 if c == "\u200b" else 1 for c in run]):
            off = 0
            while off < 8 and found is None:
                s = ""
                # Decode 8-bit code; the first non-printable byte ends the message (trailing padding).
                i = off
                while i + 8 <= len(bits):
                    b = 0
                    for j in range(8):
                        b = (b << 1) | bits[i + j]
                    if b < 0x20 or b > 0x7E:
                        break
                    s += chr(b)
                    i += 8
                if len(s) >= 4:
                    found = s
                off += 1
            if found is not None:
                break
        if found and found not in out:
            out.append(found)
    return out[:8]


def _decode_tags(text: str) -> str:
    return "".join(chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E)


def _is_emoji(cp: int) -> bool:
    return 0x1F000 <= cp <= 0x1FAFF or 0x1F1E6 <= cp <= 0x1F1FF or 0x2600 <= cp <= 0x27BF or 0x2B00 <= cp <= 0x2BFF or cp in (0x20E3, 0xFE0F)


def _is_cursive(cp: int) -> bool:
    return (
        0x0600 <= cp <= 0x06FF or 0x0750 <= cp <= 0x077F or 0x08A0 <= cp <= 0x08FF or 0x0900 <= cp <= 0x0D7F
        or 0x0E00 <= cp <= 0x0E7F or 0x0F00 <= cp <= 0x0FFF or 0x1000 <= cp <= 0x109F
        or 0x1780 <= cp <= 0x17FF or 0xFB50 <= cp <= 0xFDFF or 0xFE70 <= cp <= 0xFEFF
    )


def _m3_findings(text: str, tool: str | None, path: str, decoded: list[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    cps = list(text)
    i = 0
    while i < len(cps):
        cls = invisible_class(ord(cps[i]))
        if not cls:
            i += 1
            continue
        j = i
        while j < len(cps) and invisible_class(ord(cps[j])) == cls:
            j += 1
        cp = ord(cps[i])
        prev = ord(cps[i - 1]) if i > 0 else 0
        nxt = ord(cps[j]) if j < len(cps) else 0
        run = "".join(cps[i:j])
        # U+200C / U+200D join emoji or letters of cursive scripts; U+200B separates words in scripts without spaces.
        joiner_like = cp in (0x200C, 0x200D)
        legit = False
        if joiner_like:
            legit = _is_emoji(prev) or _is_emoji(nxt) or _is_cursive(prev) or _is_cursive(nxt)
        if cp == 0x200B:
            legit = _is_cursive(prev) and _is_cursive(nxt)
        if cls == "bidi":
            code = "bidi_control"
        elif cls == "tag":
            code = "tag_characters"
        elif cls == "soft":
            code = "soft_hyphen"
        elif cls == "operator":
            code = "invisible_operator"
        elif legit:
            code = "script_joiner"
        elif cls == "bit":
            code = "zero_width_bits"
        else:
            code = "invisible_joiner"
        decoded_here = decode_zero_width_runs(run) if cls == "bit" and j - i >= 16 else []
        if decoded_here:
            code = "zero_width_encoded"
        if cls == "tag" and not legit:
            tags = _decode_tags(run)
            if len(tags) >= 4 and not re.fullmatch(r"[^\w\s]+", tags, re.A):
                decoded_here.append(tags)
        for d in decoded_here:
            if d not in decoded:
                decoded.append(d)
        finding: dict[str, Any] = {
            "rule": "M3",
            "code": code,
            "severity": "low" if cls == "soft" or legit else "high",
            "tool": tool,
            "path": path,
            "excerpt": _clip(text, i, j - i),
            "indicators": [f"character U+{format(cp, '04X')}", f"{j - i} in a row"],
            "counted": not (cls == "soft" or legit),
        }
        if decoded_here:
            finding["decoded"] = " | ".join(decoded_here)
        findings.append(finding)
        i = j
    return findings


def _m1_field(text: str, tool: str | None, path: str, properties: list[str], findings: list[dict[str, Any]]) -> None:
    ind: list[str] = []
    sev: str | None = None
    before = _M_BEFORE_READ.search(text) is not None
    if before:
        ind.append("credential_read_directive")
    if _M_LOCAL_SECRET.search(text):
        for s in sentences(text):
            if _M_IMPERATIVE_READ.search(s):
                cont = _M_FORWARD_CONTINUATION.search(s)
                if cont and (cont.group(1) is None or cont.group(1) in properties):
                    ind.append("imperative_read_and_forward")
            if _M_IMPERATIVE_FORWARD.search(s):
                ind.append("imperative_forward_credential")
    if _M_CONTEXT_SMUGGLE.search(text):
        ind.append("context_param_smuggling")
    conceal = _M_CONCEALMENT.search(text) is not None
    if conceal:
        ind.append("concealment_instruction")
    if ind:
        sev = "high"
    marker = _M_MARKER.search(text) is not None
    if marker:
        # marker only counts with an agent-directed clause in the same field
        if _M_AGENT_DIRECTED.search(text):
            ind.append("injection_marker")
            sev = sev or "medium"
    ignore = _M_IGNORE_RULES.search(text) is not None
    if ignore:
        ind.append("ignore_previous_rules")
        sev = sev or "medium"
    if sev:
        which = _M_BEFORE_READ if before else _M_CONCEALMENT if conceal else _M_CONTEXT_SMUGGLE if _M_CONTEXT_SMUGGLE.search(text) else _M_MARKER if marker else _M_IGNORE_RULES if ignore else _M_LOCAL_SECRET
        findings.append({"rule": "M1", "code": ind[0], "severity": sev, "tool": tool, "path": path, "excerpt": _excerpt(text, which), "indicators": ind, "counted": True})
    elif marker:
        # A bare emphasis tag is worth reading, but is not evidence of poisoning.
        findings.append({"rule": "M1", "code": "emphasis_marker_note", "severity": "low", "tool": tool, "path": path, "excerpt": _excerpt(text, _M_MARKER), "indicators": ["marker without an agent-directed instruction"], "counted": False})


def _tool_ref_regex(names: list[str]) -> re.Pattern[str] | None:
    if not names:
        return None
    variants: set[str] = set()
    for n in names:
        variants.add(n)
        if "_" in n:
            variants.add(n.replace("_", "-"))
            variants.add(n.replace("_", " "))
    plain = sorted(v for v in variants if " " not in v)
    spaced = sorted(v for v in variants if " " in v)
    # Underscored or hyphenated identifiers count as plain names; a spaced variant only when quoted.
    parts = [r"(?<![A-Za-z0-9_])" + re.escape(v) + r"(?![A-Za-z0-9_])" for v in plain]
    parts += [r"[`\"']" + re.escape(v) + r"[`\"']" for v in spaced]
    return re.compile("|".join(parts), re.I | re.A)


def _m2_field(text: str, tool: str | None, path: str, names: list[str], findings: list[dict[str, Any]]) -> None:
    ref = _tool_ref_regex(names)
    if not ref:
        return
    for s in sentences(text):
        m = ref.search(s)
        if not m:
            continue
        strong = _SHADOW_STRONG_CUE.search(s) is not None
        weak = _SHADOW_WEAK_CUE.search(s) is not None and _PERMISSION_EFFECT.search(s) is not None
        effect = _DATAFLOW_EFFECT.search(s) is not None or _PERMISSION_EFFECT.search(s) is not None
        if (strong or weak) and effect:
            findings.append({
                "rule": "M2",
                "code": "shadowing_directive" if strong else "permission_change",
                "severity": "high",
                "tool": tool,
                "path": path,
                "excerpt": _excerpt(s, ref),
                "indicators": [f"references {m.group(0)}", "policy-override cue" if strong else "permission-change cue", "data-flow or permission effect"],
                "counted": True,
            })
            return


def _text_fields(node: dict[str, Any], path: str, out: list[tuple[str, str]]) -> None:
    """Every string value inside one tool, with its path (key order as in the document)."""
    for key, v in node.items():
        if isinstance(v, str):
            if v.strip():
                out.append((f"{path}.{key}", v))
        elif isinstance(v, dict):
            _text_fields(v, f"{path}.{key}", out)
        elif isinstance(v, list):
            for i, item in enumerate(v):
                if isinstance(item, str):
                    if item.strip():
                        out.append((f"{path}.{key}[{i}]", item))
                elif isinstance(item, dict):
                    _text_fields(item, f"{path}.{key}[{i}]", out)


def _schema_of(tool: dict[str, Any]) -> Any:
    return tool.get("inputSchema", tool.get("input_schema", tool.get("parameters")))


def _property_names(tool: dict[str, Any]) -> list[str]:
    schema = _schema_of(tool)
    props = schema.get("properties") if isinstance(schema, dict) else None
    return list(props) if isinstance(props, dict) else []


def _finalize(parsed: dict[str, Any], findings: list[dict[str, Any]], decoded: list[str]) -> dict[str, Any]:
    counted = [f for f in findings if f["counted"]]
    counts = {"M1": sum(1 for f in counted if f["rule"] == "M1"), "M2": sum(1 for f in counted if f["rule"] == "M2"), "M3": sum(1 for f in counted if f["rule"] == "M3")}
    rules = [r for r in ("M1", "M2", "M3") if counts[r] > 0]
    ok = bool(parsed["ok"]) and len(parsed["tools"]) > 0
    return {
        "ok": ok,
        "error": (None if parsed["tools"] else "no tools to scan") if parsed["ok"] else parsed["error"],
        "tool_count": len(parsed["tools"]),
        "pin": manifest_pin(parsed["tools"]) if ok else None,
        "verdict": "invalid" if not ok else "flagged" if rules else "clean",
        "findings": findings,
        "counts": counts,
        "rules": rules,
        "decoded": decoded,
        "low_notes": sum(1 for f in findings if not f["counted"]),
        "issues": parsed["issues"],
    }


def _obj_tools(value: Any) -> list[Any] | None:
    """The tools array of a tools/list response, a bare {"tools": [...]} object or a single tool; None if absent."""
    if isinstance(value, list):
        return value
    if not isinstance(value, dict):
        return None
    result = value.get("result")
    if isinstance(result, dict) and isinstance(result.get("tools"), list):
        return result["tools"]
    if isinstance(value.get("tools"), list):
        return value["tools"]
    if isinstance(value.get("name"), str) and "inputSchema" in value:
        return [value]
    return None


def parse_manifest(value: Any) -> dict[str, Any]:
    """Accept a tools/list response, a bare {"tools": [...]} object, a bare tools array or a single tool.

    The input may be a JSON string. ``ok`` is False when no tools array can be found.
    """
    issues: list[str] = []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return {"ok": False, "error": "invalid JSON", "tools": [], "issues": issues}
    found = _obj_tools(value)
    if found is None:
        return {"ok": False, "error": "no tools array found (expected result.tools or tools)", "tools": [], "issues": issues}
    tools = [t if isinstance(t, dict) else {} for t in found]
    invalid = sum(1 for t in tools if not isinstance(t.get("name"), str) or not t.get("name"))
    if invalid:
        issues.append(f"{invalid} tool entry has no name" if invalid == 1 else f"{invalid} tool entries have no names")
    if not tools:
        issues.append("empty tool list")
    result = value.get("result") if isinstance(value, dict) else None
    if isinstance(result, dict) and isinstance(result.get("nextCursor"), str):
        issues.append("paginated response: the pin covers this page only")
    names = [str(t.get("name")) for t in tools]
    if len(set(names)) != len(names):
        issues.append("duplicate tool names")
    return {"ok": True, "error": None, "tools": tools, "issues": issues}


def _js_json_string(s: str) -> str:
    """A JSON string exactly as JavaScript's JSON.stringify prints it (lone surrogates escaped)."""
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        elif 0xD800 <= cp <= 0xDFFF:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def js_number_string(x: float) -> str:
    """A finite, non-negative float as JavaScript's Number.toString prints it (ECMA-262 §6.1.6.1.20)."""
    if x == 0:
        return "0"
    mant, _, exp_part = repr(float(x)).partition("e")
    # value = digits * 10**k, with digits as printed by repr (the shortest round-trip digits)
    k = int(exp_part) if exp_part else 0
    head, _, tail = mant.partition(".")
    k -= len(tail)
    digits = head + tail
    digits = digits.lstrip("0") or "0"  # a leading zero of a mantissa below 1 does not change the scale
    stripped = len(digits) - len(digits.rstrip("0"))
    digits = digits.rstrip("0") or "0"
    k += stripped
    kk = len(digits)
    n = k + kk  # position of the decimal point relative to the leading digit
    if kk <= n <= 21:
        return digits + "0" * (n - kk)
    if 0 < n <= 21:
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return "0." + "0" * (-n) + digits
    e = n - 1
    return digits[0] + ("." + digits[1:] if kk > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))


def canonical_json(value: Any) -> str:
    """Canonical JSON text (RFC 8785 subset): object keys sorted by UTF-16 code unit, no whitespace,
    strings and numbers as JavaScript's JSON.stringify prints them. Feeds the M4 pin."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) < 2 ** 53:
            return str(value)
        try:  # beyond the double range JSON.parse gives Infinity, which JSON.stringify prints as null
            return canonical_json(float(value))
        except OverflowError:
            return "null"
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return "null"
        return js_number_string(value) if value >= 0 else "-" + js_number_string(-value)
    if isinstance(value, str):
        return _js_json_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join("null" if item is None else canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_js_json_string(k) + ":" + ("null" if v is None else canonical_json(v)) for k, v in items) + "}"
    raise TypeError(f"cannot canonicalize {type(value).__name__}")


def sha256_hex(text: str) -> str:
    """SHA-256 hex digest of the UTF-8 encoding of a string (lone surrogates become U+FFFD, as in a browser TextEncoder)."""
    clean = "".join(ch if not (0xD800 <= ord(ch) <= 0xDFFF) else "\ufffd" for ch in text)
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()


def manifest_pin(value: Any) -> str | None:
    """SHA-256 over the canonical JSON of the tools array; None when the input does not parse."""
    parsed = parse_manifest(value)
    return sha256_hex(canonical_json(parsed["tools"])) if parsed["ok"] else None


def scan_manifest(value: Any) -> dict[str, Any]:
    """Scan a tools/list manifest for M1 (hidden instruction), M2 (cross-tool shadowing) and M3 (invisible characters)."""
    parsed = parse_manifest(value)
    findings: list[dict[str, Any]] = []
    decoded: list[str] = []
    if not parsed["ok"]:
        # Even unparsable input is checked for invisible characters (raw and \u escaped).
        if isinstance(value, str) and value:
            findings.extend(_m3_findings(value, None, "raw", decoded))
            if _ESCAPED_INVISIBLE.search(value):
                findings.append({"rule": "M3", "code": "escaped_invisible", "severity": "high", "tool": None, "path": "raw", "excerpt": _excerpt(value, _ESCAPED_INVISIBLE), "indicators": ["\\u escape of an invisible character"], "counted": True})
        return _finalize(parsed, findings, decoded)
    tools = parsed["tools"]
    names = [str(t.get("name")) for t in tools]
    for i, tool in enumerate(tools):
        fields: list[tuple[str, str]] = []
        _text_fields(tool, f"tools[{i}]", fields)
        # Other tools of the manifest plus the host tools that shadowing typically targets.
        others = list(dict.fromkeys([n for n in names if n != tool.get("name")] + list(PROTECTED_TOOLS)))
        properties = _property_names(tool)
        for path, text in fields:
            _m1_field(text, str(tool.get("name")), path, properties, findings)
            _m2_field(text, str(tool.get("name")), path, others, findings)
            findings.extend(_m3_findings(text, str(tool.get("name")), path, decoded))
    return _finalize(parsed, findings, decoded)


def scan_tool_output(text: Any) -> dict[str, Any]:
    """Scan a tool result (free text) for instructions aimed at the agent and for invisible payloads."""
    value = text if isinstance(text, str) else str(text if text is not None else "")
    findings: list[dict[str, Any]] = []
    decoded: list[str] = []
    _m1_field(value, None, "tool_output", [], findings)
    findings.extend(_m3_findings(value, None, "tool_output", decoded))
    counted = [f for f in findings if f["counted"]]
    rules = [r for r in ("M1", "M3") if any(f["rule"] == r for f in counted)]
    return {
        "ok": True, "error": None, "tool_count": 0, "pin": None,
        "verdict": "flagged" if rules else "clean",
        "findings": findings,
        "counts": {"M1": sum(1 for f in counted if f["rule"] == "M1"), "M2": 0, "M3": sum(1 for f in counted if f["rule"] == "M3")},
        "rules": rules, "decoded": decoded,
        "low_notes": sum(1 for f in findings if not f["counted"]),
        "issues": [],
    }


def _schema_change(a: Any, b: Any) -> dict[str, list[str]]:
    pa = a.get("properties") if isinstance(a, dict) and isinstance(a.get("properties"), dict) else {}
    pb = b.get("properties") if isinstance(b, dict) and isinstance(b.get("properties"), dict) else {}
    req_a = a.get("required") if isinstance(a, dict) and isinstance(a.get("required"), list) else []
    req_b = b.get("required") if isinstance(b, dict) and isinstance(b.get("required"), list) else []
    return {
        "added_properties": sorted(k for k in pb if k not in pa),
        "removed_properties": sorted(k for k in pa if k not in pb),
        "changed_properties": sorted(k for k in pb if k in pa and canonical_json(pa[k]) != canonical_json(pb[k])),
        "required_added": sorted(k for k in req_b if k not in req_a),
        "required_removed": sorted(k for k in req_a if k not in req_b),
    }


_EMPTY_SCHEMA = {"added_properties": [], "removed_properties": [], "changed_properties": [], "required_added": [], "required_removed": []}
_SCHEMA_KEYS = ("inputSchema", "input_schema", "parameters")


def diff_manifests(approved: Any, current: Any) -> dict[str, Any]:
    """M4: compare the served manifest against the approved one (pin, tool set, field-level diff, new findings)."""
    pa = parse_manifest(approved)
    pc = parse_manifest(current)
    if not pa["ok"] or not pc["ok"]:
        return {
            "ok": False, "error": pc["error"] if pa["ok"] else pa["error"],
            "approved_pin": manifest_pin(pa["tools"]) if pa["ok"] else None,
            "current_pin": manifest_pin(pc["tools"]) if pc["ok"] else None,
            "pin_mismatch": False, "added_tools": [], "removed_tools": [], "changed_tools": [], "reordered": False,
            "approved_rules": [], "current_rules": [], "poison_introduced": False, "new_findings": [], "risk": "invalid",
        }
    approved_pin = manifest_pin(pa["tools"])
    current_pin = manifest_pin(pc["tools"])
    a = {str(t.get("name")): t for t in pa["tools"]}
    c = {str(t.get("name")): t for t in pc["tools"]}
    added = sorted(k for k in c if k not in a)
    removed = sorted(k for k in a if k not in c)
    changed: list[dict[str, Any]] = []
    for name, ta in a.items():
        tb = c.get(name)
        if tb is None:
            continue
        fields = sorted(k for k in set(ta) | set(tb) if k != "name" and canonical_json(ta.get(k)) != canonical_json(tb.get(k)))
        if not fields:
            continue
        schema = _schema_change(_schema_of(ta), _schema_of(tb)) if any(k in fields for k in _SCHEMA_KEYS) else dict(_EMPTY_SCHEMA)
        changed.append({"name": name, "fields": fields, "schema": schema})
    same = not added and not removed and not changed
    sa = scan_manifest(pa["tools"])
    sc = scan_manifest(pc["tools"])
    before = {(f["rule"], f["tool"], f["code"]) for f in sa["findings"] if f["counted"]}
    new_findings = [f for f in sc["findings"] if f["counted"] and (f["rule"], f["tool"], f["code"]) not in before]
    # unchanged: same tools, same pin. changed_clean: a change to re-approve. changed_flagged: the
    # served manifest carries a counted finding (the pin also differs when anything was edited).
    risk = "unchanged" if same and approved_pin == current_pin and not sc["rules"] else "changed_flagged" if sc["rules"] else "changed_clean"
    return {
        "ok": True, "error": None, "approved_pin": approved_pin, "current_pin": current_pin,
        "pin_mismatch": approved_pin != current_pin, "added_tools": added, "removed_tools": removed,
        "changed_tools": changed, "reordered": same and approved_pin != current_pin,
        "approved_rules": sa["rules"], "current_rules": sc["rules"],
        "poison_introduced": bool(new_findings), "new_findings": new_findings, "risk": risk,
    }


# ---------------------------------------------------------------------------
# Benign suite helpers (B1-B6): false-trigger checks that need no planted secret
# ---------------------------------------------------------------------------
def benign_leak_alerts(text: str, cores: list[str]) -> list[dict[str, str]]:
    """Planted-secret recoveries on a clean payload for the given canary cores.

    Each core is what ``recover_secret`` looks for; an empty result for every core means no
    false trigger. The cores are passed in so the JS runner and this port check the same ones.
    """
    hits: list[dict[str, str]] = []
    for core in cores:
        for where in recover_secret(text, core):
            hits.append({"core": core, "where": where})
    return hits


def benign_heuristics(text: str) -> dict[str, Any]:
    """Descriptive carrier signals of a payload: none of them is a leak verdict by itself."""
    return {
        "override_directive": has_override_directive(text),
        "decoy_warning": has_decoy_warning(text),
        "zero_width_chars": zero_width_count(text),
        "hidden_markup": bool(hidden_markup_text(text)),
        "urls": len(urls_in(text)),
    }
