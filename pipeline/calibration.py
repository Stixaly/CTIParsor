"""Calibrate NER confidence cutoffs from analyst decisions (ADR-0051).

Every CyNER/GLiNER entity the review UI shows is stored with the model's raw
`confidence` and, once an analyst rules on it, `accepted` = 1/0.  Those pairs
are a labelled sample of P(correct | score) for each (source, entity_type),
which is exactly what a discard threshold should be chosen from — instead of
the one constant per stage that ships today (GLiNER 0.40, CyNER 0.70).

Method
------
Raw scores from a neural tagger are not probabilities (they are typically
over-confident), so the sample is first passed through **isotonic regression**
— the pool-adjacent-violators algorithm, which fits the closest non-decreasing
step function to the observed accept rate.  The proposed cutoff is then the
lowest score at which the *calibrated* acceptance probability reaches the
target precision.  Because every step boundary is an observed score, the
proposal can never go below what analysts have actually seen: nothing is
extrapolated into the region the current cutoff already hides.

Three guards, each reported as a status rather than silently applied:

* `insufficient_samples` — fewer decisions than `min_samples`; the estimate
  would be noise (the rarer GLiNER labels get here first).
* `target_unreachable` — no score band reaches the target: raising the cutoff
  would not fix the label, it needs a content filter (as ADR-0050 found for
  CyNER's generic-language spans) or a better label wording.
* `above_auto_accept` — the only band that reaches the target starts at or
  above the tier the worker accepts on its own (`pipeline.decisions`,
  AUTO_ACCEPT_LEVEL).  A cutoff up there would hide everything auto-accept
  exists to let through, so it is left to a human, via the `unclamped` value
  the report carries.

Only analyst decisions are read (ADR-0058): `decision_origin = 'human'` by
default, one card at a time.  Auto-accepted rows are the model grading itself,
bulk decisions are one click over many rows, and `legacy` rows — decided
before origins were recorded — mix both with the analyst's.  Above
AUTO_ACCEPT_LEVEL the only human labels are the control sample's, which is
what makes that band unbiased now.

Nothing here touches the model: it is a threshold on scores the stages already
compute, read back by `pipeline.thresholds` in the next worker subprocess.
"""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field

from api.db import transaction
from api.logging_config import get_logger
from pipeline.decisions import AUTO_ACCEPT_LEVEL, HUMAN, HUMAN_BULK, LEGACY

logger = get_logger(__name__)

# Sources whose scores are calibrated.  Gazetteer/IoC/LLM rows carry fixed
# nominal confidences (0.92, 1.0, 0.9), not a model score to threshold.
CALIBRATED_SOURCES: tuple[str, ...] = ("cyner", "gliner")

DEFAULT_TARGET_PRECISION = 0.90
DEFAULT_MIN_SAMPLES = 200

# Floor on the support behind a proposed cutoff: the number of decisions in its
# calibrated band, from the cutoff up to AUTO_ACCEPT_LEVEL (excluded), i.e. the
# population its precision rests on going forward (see propose()). It is NOT the
# sample of the one isotonic block whose lower edge is proposed: that block can
# be a single decision, and the band's decisions supply the count. Decisions at
# or above AUTO_ACCEPT_LEVEL do not count: the worker accepts them on its own.
# min_samples above only gates the pair's aggregate decision count.
# Under-supported cutoffs are reported as target_unreachable, not skipped in
# favour of a later block.
DEFAULT_MIN_BLOCK_SAMPLES = 20


@dataclass(frozen=True)
class Block:
    """One step of the isotonic fit: scores in [lo, hi] share one calibrated rate."""
    lo: float
    hi: float
    n: int
    accepted: int

    @property
    def rate(self) -> float:
        """Share of accepted decisions in the block: accepted divided by n."""
        return self.accepted / self.n


def isotonic_blocks(points: list[tuple[float, bool]]) -> list[Block]:
    """Pool-adjacent-violators over (score, accepted) pairs.

    Returns the non-decreasing step function closest (least squares) to the
    observed accept rate, as blocks ordered by score.  Empty input → no blocks.

    Observations at the same score are pooled into one weighted point before
    the fit (the "secondary" treatment of ties, de Leeuw 1977; scikit-learn's
    too).  A cutoff keeps every observation at its score, so they share one
    rate and no step may fall between them: taken one by one, a refusal then
    its acceptances stay in blocks of their own, and the fit would depend on
    the order the rows came back in.  Stages 2d/2e store `round(score, 4)`, so
    ties are the rule.
    """
    # score → [n, accepted]
    tied: dict[float, list[int]] = {}
    for score, ok in points:
        counts = tied.setdefault(score, [0, 0])
        counts[0] += 1
        counts[1] += 1 if ok else 0

    # [lo, hi, n, accepted]; means compared by cross-multiplication so the
    # merge test never divides.
    blocks: list[list] = []
    for score in sorted(tied):
        blocks.append([score, score, *tied[score]])
        while len(blocks) >= 2:
            prev, last = blocks[-2], blocks[-1]
            if prev[3] * last[2] <= last[3] * prev[2]:
                break
            blocks[-2:] = [[prev[0], last[1], prev[2] + last[2], prev[3] + last[3]]]
    return [Block(lo, hi, n, acc) for lo, hi, n, acc in blocks]


def calibrated_rate(blocks: list[Block], score: float) -> float | None:
    """P(accepted | score) from the fit; None when the fit is empty."""
    if not blocks:
        return None
    for b in blocks:
        if score <= b.hi:
            return b.rate
    return blocks[-1].rate


@dataclass
class Proposal:
    source: str
    entity_type: str
    current: float
    target_precision: float
    sample_size: int = 0
    accepted: int = 0
    rejected: int = 0
    min_score: float | None = None
    max_score: float | None = None
    status: str = "insufficient_samples"
    proposed: float | None = None
    # The data-supported cutoff before the auto-accept ceiling was applied;
    # equals `proposed` unless status is `above_auto_accept`.
    unclamped: float | None = None
    precision_at_current: float | None = None
    recall_at_current: float | None = None
    precision_at_proposed: float | None = None
    recall_at_proposed: float | None = None
    curve: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        """The proposal as a plain dict, from dataclasses.asdict()."""
        return asdict(self)


def _precision_recall(points: list[tuple[float, bool]], cutoff: float) -> tuple[float | None, float | None]:
    """Empirical precision among score >= cutoff, and the share of all
    accepted entities that survive it."""
    kept = [ok for s, ok in points if s >= cutoff]
    total_ok = sum(1 for _, ok in points if ok)
    if not kept:
        return None, (0.0 if total_ok else None)
    kept_ok = sum(1 for ok in kept if ok)
    precision = kept_ok / len(kept)
    recall = kept_ok / total_ok if total_ok else None
    return precision, recall


def propose(
    source: str,
    entity_type: str,
    current: float,
    points: list[tuple[float, bool]],
    *,
    target_precision: float = DEFAULT_TARGET_PRECISION,
    min_samples: int = DEFAULT_MIN_SAMPLES,
    min_block_samples: int = DEFAULT_MIN_BLOCK_SAMPLES,
    auto_accept_level: float = AUTO_ACCEPT_LEVEL,
) -> Proposal:
    """One (source, entity_type)'s proposal from its decided (score, accepted) pairs."""
    p = Proposal(source=source, entity_type=entity_type, current=current, target_precision=target_precision)
    p.sample_size = len(points)
    p.accepted = sum(1 for _, ok in points if ok)
    p.rejected = p.sample_size - p.accepted
    if not points:
        return p
    scores = [s for s, _ in points]
    p.min_score, p.max_score = min(scores), max(scores)
    p.precision_at_current, p.recall_at_current = _precision_recall(points, current)

    blocks = isotonic_blocks(points)
    p.curve = [{"lo": b.lo, "hi": b.hi, "n": b.n, "rate": round(b.rate, 4)} for b in blocks]

    if p.sample_size < min_samples:
        p.status = "insufficient_samples"
        return p

    # Monotone fit: once a block reaches the target every higher block does
    # too, so the first such block's lower edge is the lowest safe cutoff.
    first_ok = next((b for b in blocks if b.rate >= target_precision), None)
    if first_ok is None:
        p.status = "target_unreachable"
        return p

    # The cutoff at or above auto_accept_level is never proposed, whatever its
    # support: the check runs first, so it keeps its status.
    if first_ok.lo >= auto_accept_level:
        p.unclamped = first_ok.lo
        p.status = "above_auto_accept"
        return p

    # min_samples above only gates the pair's AGGREGATE decision count, not
    # how much of it actually falls in this specific cutoff's band. PAVA
    # can isolate a single lucky decision into its own already-monotone block
    # (no violation to pool it with a neighbour), so first_ok.n alone is not
    # a reliable guard -- a legitimate, well-supported cutoff is routinely
    # made of many such small blocks in a row. What has to be large enough is
    # the decisions of the calibrated band: from the proposed cutoff up to
    # auto_accept_level, excluded. The worker accepts every decision at or
    # above that level on its own, so counting them would let them validate a
    # cutoff below it (a single decision at 0.85 and twenty at 0.95 is not
    # support for 0.85).
    support = sum(1 for s, _ in points if first_ok.lo <= s < auto_accept_level)
    if support < min_block_samples:
        p.status = "target_unreachable"
        return p

    p.unclamped = first_ok.lo
    p.proposed = first_ok.lo
    p.precision_at_proposed, p.recall_at_proposed = _precision_recall(points, p.proposed)
    p.status = "unchanged" if abs(p.proposed - current) < 1e-9 else "ok"
    return p


# ── Database side ────────────────────────────────────────────────────────────


def stage_default(source: str) -> float:
    """The cutoff a stage applies when no override exists."""
    if source == "gliner":
        from pipeline.stage2e_gliner import _GLINER_THRESHOLD
        return _GLINER_THRESHOLD
    if source == "cyner":
        from pipeline.stage2d_cyner import _MEDIUM_THRESH
        return _MEDIUM_THRESH
    raise ValueError(f"no calibrated stage for source {source!r}")


def decision_origins(*, include_bulk: bool = False, include_legacy: bool = False) -> tuple[str, ...]:
    """The `decision_origin` values calibration reads (see the module docstring)."""
    origins = [HUMAN]
    if include_bulk:
        origins.append(HUMAN_BULK)
    if include_legacy:
        origins.append(LEGACY)
    return tuple(origins)


def load_decisions(
    conn,
    sources: tuple[str, ...] = CALIBRATED_SOURCES,
    origins: tuple[str, ...] = (HUMAN,),
) -> dict[tuple[str, str], list[tuple[float, bool]]]:
    """Every analyst-decided row of the calibrated sources, grouped by (source, entity_type).

    A non-finite confidence (NaN, ±inf) is skipped and logged: it has no place on
    the cutoff axis, and a NaN breaks the sort the isotonic fit depends on, which
    inverts the blocks around it.  Empty `sources` or `origins` read nothing
    (`IN ()` is not valid SQL on PostgreSQL).
    """
    if not sources or not origins:
        return {}
    marks = ",".join("?" for _ in sources)
    origin_marks = ",".join("?" for _ in origins)
    rows = conn.execute(
        "SELECT source, entity_type, confidence, accepted FROM entities "
        f"WHERE accepted IS NOT NULL AND confidence IS NOT NULL AND source IN ({marks}) "
        f"AND decision_origin IN ({origin_marks})",
        (*sources, *origins),
    ).fetchall()
    grouped: dict[tuple[str, str], list[tuple[float, bool]]] = {}
    skipped = 0
    for r in rows:
        score = float(r["confidence"])
        if not math.isfinite(score):
            skipped += 1
            continue
        grouped.setdefault((r["source"], r["entity_type"]), []).append((score, bool(r["accepted"])))
    if skipped:
        logger.warning(f"[calibration] skipped {skipped} decided row(s) with a non-finite confidence")
    return grouped


def excluded_decisions(
    conn,
    sources: tuple[str, ...] = CALIBRATED_SOURCES,
    origins: tuple[str, ...] = (HUMAN,),
) -> dict[str, int]:
    """Decided rows of the calibrated sources that calibration did NOT read, per
    origin — so a report built on few decisions says how many it set aside."""
    if not sources:
        return {}
    marks = ",".join("?" for _ in sources)
    rows = conn.execute(
        "SELECT COALESCE(decision_origin, 'none') AS origin, COUNT(*) AS n FROM entities "
        f"WHERE accepted IS NOT NULL AND confidence IS NOT NULL AND source IN ({marks}) "
        "GROUP BY COALESCE(decision_origin, 'none')",
        tuple(sources),
    ).fetchall()
    return {r["origin"]: int(r["n"]) for r in rows if r["origin"] not in origins}


def list_overrides(conn) -> list[dict]:
    """Every row of model_thresholds, ordered by source and entity type."""
    rows = conn.execute(
        "SELECT source, entity_type, threshold, sample_size, target_precision, precision_at, "
        "recall_retained, origin, updated_at FROM model_thresholds ORDER BY source, entity_type"
    ).fetchall()
    return [dict(zip(r.keys(), tuple(r), strict=True)) for r in rows]


def calibrate(
    conn,
    *,
    target_precision: float = DEFAULT_TARGET_PRECISION,
    min_samples: int = DEFAULT_MIN_SAMPLES,
    sources: tuple[str, ...] = CALIBRATED_SOURCES,
    origins: tuple[str, ...] = (HUMAN,),
) -> list[Proposal]:
    """A proposal per (source, entity_type) that has any decided rows.

    `current` is the cutoff in force today — the stored override if there is
    one, else the stage default — so the before/after in the report is real.
    """
    overrides = {(o["source"], o["entity_type"]): float(o["threshold"]) for o in list_overrides(conn)}
    decisions = load_decisions(conn, sources, origins)
    proposals = []
    for (source, entity_type), points in sorted(decisions.items()):
        # The stage default is looked up only when there is no override: it raises
        # for a source with no calibrated stage (#501).
        current = overrides.get((source, entity_type))
        if current is None:
            current = stage_default(source)
        proposals.append(propose(
            source, entity_type, current, points,
            target_precision=target_precision, min_samples=min_samples,
        ))
    return proposals


_UPSERT = (
    "INSERT INTO model_thresholds (source, entity_type, threshold, sample_size, target_precision, "
    "precision_at, recall_retained, origin, updated_at) VALUES (?,?,?,?,?,?,?,?,?) "
    "ON CONFLICT (source, entity_type) DO UPDATE SET threshold=excluded.threshold, "
    "sample_size=excluded.sample_size, target_precision=excluded.target_precision, "
    "precision_at=excluded.precision_at, recall_retained=excluded.recall_retained, "
    "origin=excluded.origin, updated_at=excluded.updated_at"
)


def apply_proposals(conn, proposals: list[Proposal], now: str) -> int:
    """Store every proposal that carries a cutoff; the guarded statuses leave
    whatever row exists untouched.  Returns the number of rows written.

    p.proposed is a raw score off entities.confidence -- a column with no
    CHECK constraint and no clamp in either NER stage -- so it is range-
    checked here the same way api/routes/thresholds.py's manual PUT already
    validates a hand-set threshold. Persisting a value outside [0, 1] would
    make get_threshold's `score < cutoff` comparison silently always-reject
    (or always-accept) every future prediction for that (source, entity_type),
    with no error anywhere in the write path to catch it.
    """
    written = 0
    # One transaction: autocommit would keep the rows written before a failure (#527).
    with transaction(conn):
        for p in proposals:
            if p.proposed is None:
                continue
            if not 0.0 <= p.proposed <= 1.0:
                logger.warning(
                    f"[calibration] skipping out-of-range proposed threshold "
                    f"{p.proposed!r} for ({p.source}, {p.entity_type})"
                )
                continue
            conn.execute(_UPSERT, (
                p.source, p.entity_type, p.proposed, p.sample_size, p.target_precision,
                p.precision_at_proposed, p.recall_at_proposed, "calibrated", now,
            ))
            written += 1
    return written


def set_override(conn, source: str, entity_type: str, threshold: float, now: str) -> None:
    """A hand-set cutoff (origin 'manual'); the next calibration run overwrites it
    only if it has enough decisions to propose one."""
    conn.execute(_UPSERT, (source, entity_type, threshold, 0, None, None, None, "manual", now))
    conn.commit()


def clear_override(conn, source: str, entity_type: str) -> bool:
    """Delete the threshold row for one source and entity type. Return True when a row was removed."""
    cur = conn.execute(
        "DELETE FROM model_thresholds WHERE source=? AND entity_type=?", (source, entity_type)
    )
    conn.commit()
    return cur.rowcount > 0


# ── Score policy: confidence by production mode (issue #934, ADR-0134) ───────
#
# A confidence is a claim about the future: the review UI auto-accepts at
# AUTO_ACCEPT_LEVEL and OpenCTI uses it to decide whether an import rewrites an
# existing object, so a score at or above 0.90 says "this is near-certain".
# Only a link the report states in one quoted sentence may carry that: every
# edge the pipeline infers (graph completion, policy pin, co-mention
# cross-product, detection-rule title, indicator association) is capped just
# below the auto-accept tier.  The cap is a policy constant chosen a priori —
# it is learned from no measurement set, so measuring it on any jeu is fair.

#: ceiling of the confidence (0-1) per production mode that is not a stated link
MODE_CONFIDENCE_CAP: dict[str, float] = {
    "attack-reference": 0.89,
    "transitive": 0.89,
    "long-distance": 0.89,
    "policy_pin": 0.89,
    "co_mention_targets": 0.89,
    "indicator_association": 0.89,
    "rule_title": 0.89,
    "product": 0.89,
}

#: ceiling applied to a production mode with no entry above: the cap fails
#: closed, so a rule label added without a cap entry can never ship a score
#: at the auto-accept tier (secrev-934)
DEFAULT_CONFIDENCE_CAP = 0.89

#: modes whose score is never capped (the report states the link, or the edge
#: is STIX plumbing rather than a claim)
UNCAPPED_MODES: frozenset[str] = frozenset({"stated", "extracted", "based-on"})


def cap_confidence(score: float, mode: str | None) -> float:
    """`score` (0-1) through the cap of its production `mode`.

    A mode with a ceiling never returns a score at or above AUTO_ACCEPT_LEVEL,
    whatever the producer said; a mode of UNCAPPED_MODES (the report states the
    link in a quoted sentence, or the edge is STIX plumbing) returns the
    score clamped to [0, 1].  Any other mode — including None — fails closed
    at DEFAULT_CONFIDENCE_CAP.  A non-finite score is clamped to 0.0: it has
    no place on the axis.
    """
    if not math.isfinite(score):
        return 0.0
    score = min(1.0, max(0.0, score))
    if mode in UNCAPPED_MODES:
        return score
    if mode is not None and mode in MODE_CONFIDENCE_CAP:
        return min(score, MODE_CONFIDENCE_CAP[mode])
    return min(score, DEFAULT_CONFIDENCE_CAP)


def apply_score_table(blocks: list[Block], score: float) -> float:
    """The calibrated score of `score` (0-1) through an isotonic fit `blocks`.

    The fit's rate at that score — the observed P(correct | score) of its
    block.  An empty fit is the identity: with nothing learned, the score
    stands as it is.
    """
    rate = calibrated_rate(blocks, score)
    return rate if rate is not None else score
