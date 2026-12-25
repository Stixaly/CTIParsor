"""
Stage 4c — LLM-backed long-distance relation inferer (Stage 4b, step 3).

Injected into ``complete_graph(long_distance_infer=...)``.  Given a report's
central node and its topic node (chosen by Stage 4b from two disconnected
sub-graphs), it asks the LLM whether the *text itself* states a relationship
between them — and requires the model to **quote the exact supporting sentence**,
the same evidence bar Stage 3d applies to extracted relationships (aCTIon,
ADR-004 P3-A).  No quote ⟹ no edge, so a cross-sub-graph link is only proposed
when the report actually asserts it.

Kept in a separate module so the STIX mapping (Stage 4/4b) stays network-free
unless a caller explicitly opts in via the policy ``completion.long_distance``
flag.  The LLM client is bound lazily (``default_long_distance_inferer``) to
avoid importing the network layer at mapping-module load time.
"""
from __future__ import annotations

import json
import re
from typing import Callable, Optional

from api.logging_config import get_logger
from models.schemas import STIX_RELATIONSHIP_TYPES
from pipeline import llm_stats
from pipeline.evidence_span import stated_in, words
from pipeline.llm_parse import JsonScan, ScanExhausted, fit_report, strip_reasoning
from pipeline.stage4b_graph_completion import LONG_DISTANCE_TYPES, InferredEdge
from pipeline.stix_access import field

logger = get_logger(__name__)

_SYSTEM = """\
You are a strict CTI relationship extractor.

You are given a report and TWO entities from it.  Decide whether the report text
directly and unambiguously states a relationship between them.

Rules:
- Assert a relationship ONLY if a single sentence in the text clearly states it
  (not implied, not inferred from background knowledge, not paraphrased).
- Choose the verb from this exact list: {verbs}.
- "source" says which entity is the subject of the verb: "a" or "b".
- Quote the EXACT sentence that supports the relationship.
- If no sentence supports any relationship between them, set related=false.
- Return ONLY valid JSON, no surrounding text or markdown fences.
"""

_USER_TEMPLATE = """\
Report text:
---
{text}
---

Entity A: "{a_name}" (type: {a_type})
Entity B: "{b_name}" (type: {b_type})

Does the text state a relationship between A and B?

Return a single JSON object:
{{"related": true, "source": "a", "verb": "uses", "quote": "exact sentence from text"}}
or
{{"related": false, "source": null, "verb": null, "quote": null}}"""


def _name(obj: object) -> str:
    return field(obj, "name") or field(obj, "value") or ""


def _type(obj: object) -> str:
    return field(obj, "type") or ""


def _surface_forms(obj: object) -> list[str]:
    """Every string the report may use for `obj`: its name, its aliases, and
    its ATT&CK ID (a technique is often cited as T1059 alone)."""
    forms = [_name(obj), *(field(obj, "aliases") or [])]
    for ref in field(obj, "external_references") or []:
        if field(ref, "source_name") == "mitre-attack" and field(ref, "external_id"):
            forms.append(field(ref, "external_id"))
    # Two-letter forms ("Go") would match inside ordinary words.
    return sorted({f.lower() for f in forms if isinstance(f, str) and len(f) >= 3})


_WINDOW = 700   # characters kept on each side of a mention
_SNAP = 200     # how far a window edge may move to reach a sentence boundary
_GAP = "\n[...]\n"  # between two passages


def _snap(text: str, start: int, end: int) -> tuple[int, int]:
    """Move a window's edges out to the nearest sentence or line boundary, so
    the model can quote whole sentences."""
    lo = max(0, start - _SNAP)
    cut = max(text.rfind("\n", lo, start), text.rfind(". ", lo, start))
    if cut != -1:
        start = cut + (2 if text.startswith(". ", cut) else 1)
    m = re.search(r"[.!?](?=\s|$)|\n", text[end:end + _SNAP])
    if m:
        end += m.end()
    return start, end


def _excerpt(text: str, forms_a: list[str], forms_b: list[str], budget: int) -> str:
    """The report text sent for one A/B question: all of it when it fits in
    `budget`, otherwise the passages that mention A or B.

    The first `budget` characters used to be sent instead, so an entity first
    named further down could never be connected — and connecting entities
    named far apart is what this step is for.  Passages naming both entities
    come first; the rest follow in document order until the budget is spent.
    Falls back to the start of the report when neither entity is found.
    """
    if len(text) <= budget:
        return text
    low = text.lower()
    windows = []
    for form in {*forms_a, *forms_b}:
        i = low.find(form)
        while i != -1:
            windows.append(_snap(text, max(0, i - _WINDOW), min(len(text), i + len(form) + _WINDOW)))
            i = low.find(form, i + len(form))
    if not windows:
        return text[:budget]

    windows.sort()
    merged = [list(windows[0])]
    for s, e in windows[1:]:
        if s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])

    def names_both(span: list[int]) -> bool:
        seg = low[span[0]:span[1]]
        return any(f in seg for f in forms_a) and any(f in seg for f in forms_b)

    chosen: list[tuple[int, str]] = []
    left = budget
    for s, e in sorted(merged, key=lambda sp: (not names_both(sp), sp[0])):
        if left <= 0:
            break
        seg = text[s:e][:left]
        chosen.append((s, seg))
        left -= len(seg) + len(_GAP)
    return _GAP.join(seg for _, seg in sorted(chosen))


def _parse(raw: str) -> Optional[dict]:
    """Return the JSON object of the response that answers, or None.  The
    `<think>` block of a reasoning model is dropped first (#503): a draft
    object in it is not the answer.

    An example object may come before the answer (#1242): the last object with
    a `related` key, the one `infer` decides on, is taken, else the first
    object.  A format reminder after the answer is so read in its place; the edge
    is then usually lost, never invented: `infer` checks the quote against the
    report.  The inside of a decoded object is not decoded again."""
    cleaned = strip_reasoning(raw)
    scan = JsonScan(cleaned)
    first: Optional[dict] = None
    answer: Optional[dict] = None
    i = cleaned.find("{")
    while i != -1:
        end = i + 1
        try:
            obj, end = scan.decode(i)
        except json.JSONDecodeError:
            pass
        except ScanExhausted:
            break               # too deep, or too costly, to read (#617)
        else:
            if isinstance(obj, dict):
                if first is None:
                    first = obj
                if "related" in obj:
                    answer = obj
        i = cleaned.find("{", end)
    return answer if answer is not None else first


def build_long_distance_inferer(
    llm_fn: Callable[[str, str], str],
    *,
    max_chars: int = 12_000,
    confidence: float = 0.6,
    max_prompt_chars: int | None = None,
) -> Callable[[object, object, str], Optional[InferredEdge]]:
    """Build the ``(central, topic, report_text) -> InferredEdge | None`` callable
    that Stage 4b's long-distance step invokes, bound to ``llm_fn``.

    ``max_chars`` bounds the report text of each call (see ``_excerpt``): one
    call per disconnected sub-graph, so sending a whole long report every time
    would multiply its cost by the number of islands.  ``max_prompt_chars`` is
    the length the whole prompt must fit in: the report text is shortened to
    make room, so the question after it is never the part the LLM cut drops."""
    system = _SYSTEM.format(verbs=", ".join(sorted(STIX_RELATIONSHIP_TYPES)))

    def infer(central, topic, report_text) -> Optional[InferredEdge]:
        # Stage 4b only pairs SDOs (issue #417); never ask about an Artifact or an observable.
        if _type(central) not in LONG_DISTANCE_TYPES or _type(topic) not in LONG_DISTANCE_TYPES:
            return None
        a_name, b_name = _name(central), _name(topic)
        if not a_name or not b_name:
            return None
        prompt, spotlight = fit_report(
            _USER_TEMPLATE,
            _excerpt(report_text or "", _surface_forms(central), _surface_forms(topic), max_chars),
            max_prompt_chars,
            a_name=a_name, a_type=_type(central),
            b_name=b_name, b_type=_type(topic),
        )
        raw = llm_fn(f"{system}\n\n{spotlight}", prompt)
        if not raw:
            # A failed request or an empty answer: no question answered (#998).
            llm_stats.bump("long_distance_unanswered")
            return None
        data = _parse(raw)
        # An unreadable answer is not "no link" (#998): counted, and the orchestrator says so.
        if data is None:
            llm_stats.bump("long_distance_unparsed")
            return None
        llm_stats.bump("long_distance_answered")
        if data.get("related") is not True:
            return None

        verb = str(data.get("verb") or "").strip().lower()
        if verb not in STIX_RELATIONSHIP_TYPES:
            return None
        quote = str(data.get("quote") or "").strip()
        if not quote:
            return None   # evidence bar: a supporting sentence is mandatory
        if not stated_in(quote, words(report_text or "")):
            return None   # and it must be in the report, as Stage 3d requires

        # The objects may be dicts or stix2 objects (#502): read the id as the other Stage 4 code does.
        central_id, topic_id = field(central, "id"), field(topic, "id")
        if not central_id or not topic_id:
            return None

        # "source" picks which entity is the subject of the verb.
        if str(data.get("source") or "a").strip().lower() == "b":
            src_id, tgt_id = topic_id, central_id
        else:
            src_id, tgt_id = central_id, topic_id
        return InferredEdge(
            source_id=src_id, verb=verb, target_id=tgt_id,
            confidence=confidence, evidence_text=quote,
        )

    return infer


def default_long_distance_inferer(
    policy: Optional[dict],
) -> Optional[Callable[[object, object, str], Optional[InferredEdge]]]:
    """Return an inferer bound to the configured Stage 3 LLM provider, or None.

    Returns None (long-distance stays off) when the policy does not enable
    ``completion.long_distance`` or when the LLM provider is not ready — so
    callers can pass the result to ``build_stix_bundle`` unconditionally.
    """
    comp = (policy or {}).get("completion") or {}
    if not comp.get("long_distance"):
        return None
    # Lazy import: keep the network layer out of module import graph.
    from pipeline.stage3_llm import _MAX_PROMPT_LENGTH, _call_llm, _provider_ready

    if not _provider_ready():
        logger.info(
            "[Stage 4c] completion.long_distance enabled but LLM provider not "
            "ready — long-distance prediction skipped."
        )
        return None
    # _call_llm cuts the user prompt at this length, from its end: the prompt is
    # fitted to it here instead (#910).
    return build_long_distance_inferer(lambda s, u: _call_llm(s, u), max_prompt_chars=_MAX_PROMPT_LENGTH)
