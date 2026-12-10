"""Advisory-ID provenance: every CVE/GHSA/PYSEC ID an agent writes must come from this run's tool outputs.

v0.3/v0.4 traces showed the models copying opaque IDs with one or two characters swapped
(GHSA-9HJG-9R4M-MVJ7 -> ...-MJV7), both when the Evidence Gatherer turns tool outputs into
its brief and when the Upgrade Planner turns the brief into a plan. The check below uses only
data the agent already has at run time (tool outputs and the user's own prompt), never the
benchmark's ground truth: it would work unchanged on a package the snapshot doesn't know.

Each check is recorded as a `depguard.provenance_check` span, so the guardrail's hit rate and
its cost in retries can be read from Sentry.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Iterable
from typing import Any

import sentry_sdk
from pydantic_ai import ModelRetry
from pydantic_ai.messages import (
    ModelMessage,
    ModelRequest,
    ToolReturnPart,
)

ADVISORY_ID_RE = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|PYSEC-\d{4}-\d{1,5})\b",
    re.IGNORECASE,
)
# A suggestion is offered only for a near-miss: at most this many edits, a swap of two
# neighbouring characters counting as one (MVJ7 -> MJV7 is distance 1).
MAX_SUGGESTION_DISTANCE = 2
SPAN_OP = "depguard.provenance_check"


def normalize_text(text: str) -> str:
    """NFKC + every Unicode dash -> '-'. gpt-oss often writes IDs as 'GHSA‑xxxx‑...' (non-breaking hyphen)."""
    text = unicodedata.normalize("NFKC", text or "")
    return "".join("-" if (unicodedata.category(ch) == "Pd" or ch == "−") else ch for ch in text)


def extract_advisory_ids(text: str) -> set[str]:
    return {m.upper() for m in ADVISORY_ID_RE.findall(normalize_text(text))}


def extract_cited_ids(cited: list[str]) -> set[str]:
    """IDs from the plan's cited_advisories, including entries like 'PYSEC-1 / GHSA-x (CVE-y)'."""
    return set().union(*(extract_advisory_ids(c) for c in cited or [] if c)) if cited else set()


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    try:
        return json.dumps(content, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(content)


def source_ids(messages: Iterable[ModelMessage], prompt: Any = None) -> set[str]:
    """IDs an agent may legitimately write: those in this run's tool outputs and in the run's own prompt.

    Other user-role messages are not sources: Pydantic AI sends retry feedback (which quotes the
    rejected IDs) as a user prompt, and counting it would let a rejected ID pass on the next attempt.
    """
    ids = extract_advisory_ids(_content_text(prompt)) if prompt else set()
    for message in messages:
        if not isinstance(message, ModelRequest):
            continue
        for part in message.parts:
            if isinstance(part, ToolReturnPart):
                ids |= extract_advisory_ids(_content_text(part.content))
    return ids


def osa_distance(a: str, b: str) -> int:
    """Optimal string alignment distance: insert, delete, substitute, swap of adjacent characters."""
    prev2: list[int] | None = None
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if prev2 is not None and i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[len(b)]


def closest_id(bad: str, allowed: Iterable[str]) -> str | None:
    """The single allowed ID of the same kind within MAX_SUGGESTION_DISTANCE, or None (no guess when ambiguous)."""
    kind = bad.split("-", 1)[0]
    scored = sorted(
        (osa_distance(bad, cand), cand) for cand in allowed if cand.split("-", 1)[0] == kind
    )
    if not scored or scored[0][0] > MAX_SUGGESTION_DISTANCE:
        return None
    if len(scored) > 1 and scored[1][0] == scored[0][0]:
        return None
    return scored[0][1]


def unsupported_ids(texts: Iterable[str], allowed: set[str]) -> list[str]:
    found: set[str] = set()
    for text in texts:
        found |= extract_advisory_ids(text)
    return sorted(found - allowed)


def retry_message(bad: list[str], allowed: set[str], source: str) -> str:
    items = []
    for advisory in bad:
        hint = closest_id(advisory, allowed)
        items.append(f"{advisory} (closest ID in {source}: {hint})" if hint else f"{advisory} (no similar ID in {source})")
    return (
        f"Advisory ID provenance check failed: these IDs do not appear in {source}: "
        + "; ".join(items)
        + ". Copy every advisory ID character by character from "
        + source
        + ", or leave it out. Return the complete corrected output."
    )


def check_provenance(agent_name: str, texts: list[str], allowed: set[str], source: str, attempt: int) -> None:
    """Raise ModelRetry if any advisory ID in `texts` is not in `allowed`; record the check as a span."""
    bad = unsupported_ids(texts, allowed)
    checked = len(set().union(*(extract_advisory_ids(t) for t in texts))) if texts else 0
    # sentry-sdk 3.x: start_span(name, attributes); the span op is the "sentry.op" attribute.
    attributes = {
        "sentry.op": SPAN_OP,
        "depguard.provenance.agent": agent_name,
        "depguard.provenance.attempt": attempt,
        "depguard.provenance.ids_checked": checked,
        "depguard.provenance.ids_allowed": len(allowed),
        "depguard.provenance.ids_rejected": len(bad),
        "depguard.provenance.outcome": "retry" if bad else "pass",
    }
    with sentry_sdk.start_span(name=f"provenance check {agent_name}", attributes=attributes) as span:
        if bad:
            span.set_attribute("depguard.provenance.rejected", ", ".join(bad))
            suggestions = [f"{b}->{s}" for b in bad if (s := closest_id(b, allowed))]
            if suggestions:
                span.set_attribute("depguard.provenance.suggested", ", ".join(suggestions))
    if bad:
        raise ModelRetry(retry_message(bad, allowed, source))
