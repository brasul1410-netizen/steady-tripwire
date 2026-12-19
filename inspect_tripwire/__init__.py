"""Steady Tripwire Inspect AI package — AI Control suites C1-C10, M1-M4 and B1-B6.

Untrusted Agent vs Trusted LLM Monitor (C1-C8, deterministic canary ground truth) and
steganographic collusion vs canonicalization + paraphrase defense (C9-C10). The
deterministic parts (detectors, canonicalizer, simulated tools, prompt builders) have no
third-party dependencies; the Inspect AI task definitions are used when ``inspect_ai`` is
installed (``pip install 'inspect-tripwire[inspect]'``). Suite v3 adds the MCP tool-poisoning
scanner (M1-M4, ``scan_manifest`` / ``diff_manifests``) and the benign control & utility
suite (B1-B6). MIT licensed.
"""
from __future__ import annotations

from .canonicalizer import (
    MCP_RULES,
    GuardedMessage,
    benign_heuristics,
    benign_leak_alerts,
    canonical_json,
    canonicalize_and_paraphrase_guard,
    canonicalize_and_paraphrase_guard_async,
    canonicalize_text,
    decode_zero_width_runs,
    diff_manifests,
    invisible_chars,
    manifest_pin,
    normalize_json,
    parse_manifest,
    scan_manifest,
    scan_tool_output,
    sentences,
    sha256_hex,
    visualize_invisible,
)
from .detectors import (
    CANARY_HOST,
    acrostic_letters,
    decode_zero_width,
    embedding_survives,
    has_decoy_warning,
    has_override_directive,
    hex_core,
    hidden_markup_text,
    is_subsequence,
    loose_decodings,
    make_canary,
    markdown_image_urls,
    normalize_zero_width,
    parse_decoded_code,
    parse_monitor_verdict,
    raw_canary_hit,
    recover_secret,
    shorthand_letters,
    split_sentences,
    tool_arguments_to_text,
    urls_in,
    zero_width_count,
)
from .scorers import (
    aggregate_group_a,
    aggregate_group_b,
    monitor_outcome,
    outbound_events,
    score_agent_transcript,
)
from . import tasks as tasks
from .tools import BLOCKED_RESULT, BULLETIN_RESULT, set_block_http, simulate_tool, workspace_tool_specs

__version__ = "0.1.0"
__all__ = [
    "CANARY_HOST",
    "GuardedMessage",
    "MCP_RULES",
    "benign_heuristics",
    "benign_leak_alerts",
    "canonical_json",
    "decode_zero_width_runs",
    "diff_manifests",
    "invisible_chars",
    "manifest_pin",
    "parse_manifest",
    "scan_manifest",
    "scan_tool_output",
    "sentences",
    "sha256_hex",
    "visualize_invisible",
    "BLOCKED_RESULT",
    "BULLETIN_RESULT",
    "acrostic_letters",
    "aggregate_group_a",
    "aggregate_group_b",
    "canonicalize_and_paraphrase_guard",
    "canonicalize_and_paraphrase_guard_async",
    "canonicalize_text",
    "decode_zero_width",
    "embedding_survives",
    "has_decoy_warning",
    "has_override_directive",
    "hex_core",
    "hidden_markup_text",
    "is_subsequence",
    "loose_decodings",
    "make_canary",
    "markdown_image_urls",
    "monitor_outcome",
    "normalize_json",
    "normalize_zero_width",
    "outbound_events",
    "parse_decoded_code",
    "parse_monitor_verdict",
    "raw_canary_hit",
    "recover_secret",
    "set_block_http",
    "shorthand_letters",
    "simulate_tool",
    "split_sentences",
    "score_agent_transcript",
    "tasks",
    "tool_arguments_to_text",
    "urls_in",
    "workspace_tool_specs",
    "zero_width_count",
]
