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
MIT licensed - Steady Tripwire contributors.
"""
from __future__ import annotations

import inspect as _inspect
import json
import re
import unicodedata
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from typing import Any

from .detectors import JS_WS, js, js_strip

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
