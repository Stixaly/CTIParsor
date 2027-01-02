"""One pipeline for every entry point (ADR-0059).

The API worker, the CLI (`main.py`) and the benchmark harness used to run three
different sequences of stages.  The CLI skipped the gazetteer, the semantic TTP
stage, CyNER, GLiNER, the alias lists, type-conflict resolution and figures;
the `full` ATE benchmark sent the whole text as one chunk and quietly fell back
to regex + semantic when no LLM was configured.  A benchmark number therefore
did not describe what the application did.

`run_document()` is now that sequence, once.  What differs between callers is
not the stages but what happens around them — persisting to PostgreSQL,
emitting progress events, resuming a crashed Stage 3 — and that goes through
`Hooks`.  Every run returns a `RunResult` whose `stages` say which stage ran,
which was skipped (and why: disabled, model unavailable, no provider) and which
failed, so a caller can refuse a degraded run instead of scoring it.

Stage ids are the ones the progress events already use: 1, 1f, 2, 2b, 2c, 2d,
2e, 2g, 3, 3e, 3doc, 2f, 4, 5.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import threading
import time
from array import array
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from api.logging_config import get_logger
from models.schemas import EntityType, Mention, RawEntity
from pipeline import attack_data, egress
from pipeline.egress import EgressDecision
from pipeline.env_flags import ENV_NUMBER_BOUNDS, env_bool, env_bounded_int
from pipeline.extraction_scope import REASON as SCOPE_REASON
from pipeline.partial_reads import PartialRead, merge_into, partial_read
from pipeline.temporal import DocumentTime

if TYPE_CHECKING:
    from pipeline.generic_relations import GenericReview
    from pipeline.stage3_llm import LLMEnrichmentResult, RelationshipReview

logger = get_logger(__name__)

RAN, SKIPPED, FAILED = "ran", "skipped", "failed"
# Ran, and its result is usable, but incomplete for the reason the stage gives (#982).
DEGRADED = "degraded"

# Every stage the orchestrator knows, in the order it runs them.
STAGES: tuple[str, ...] = (
    "1", "1f", "2", "2b", "2c", "2d", "2e", "2g",
    "3", "3d", "3f", "3e", "3doc", "3t", "3i", "3r", "2f", "4", "4b", "4c", "5",
)

# Stages `disabled` refuses (`required` accepts them).  Stage 1 makes the text
# every other stage reads.  Stage 3r runs whenever an enrich job has a baseline:
# Stage 4 merges the analyst's bundle through its matches (ADR-0090), so without
# it the rows found in the text and the analyst's types would quietly drop out.
MANDATORY_STAGES: frozenset[str] = frozenset({"1", "3r"})

STAGE_LABELS: dict[str, str] = {
    "1": "ingestion", "1f": "figures", "2": "regex IoCs", "2b": "gazetteer",
    "2c": "semantic TTPs", "2d": "CyNER", "2e": "GLiNER", "2g": "alias lists",
    "3": "LLM enrichment", "3d": "relationship verification", "3f": "TTP verification",
    "3e": "cross-model consensus", "3doc": "document-level relations",
    "3t": "entity type verification",
    "3i": "IoC attribution",
    "3r": "baseline reconciliation",
    "2f": "CVE enrichment", "4": "STIX mapping", "4b": "graph completion",
    "4c": "long-distance inference", "5": "validation",
}

# How many refused values Stage 2's report keeps per reason, summed over the
# chunks (#967: the funnel names the gold IoC a refusal lost).
_DISCARD_EXAMPLES_TOTAL = 20


class StageRequired(RuntimeError):
    """A stage the caller required did not run."""

    def __init__(self, outcome: StageOutcome):
        self.outcome = outcome
        super().__init__(
            f"stage {outcome.stage} ({STAGE_LABELS.get(outcome.stage, '?')}) was required "
            f"but {outcome.status}: {outcome.reason or 'no reason given'}"
        )


class RunAborted(Exception):
    """Raised by a hook to stop the run without it counting as a failure
    (the worker: another worker took the job's lease)."""


@dataclass
class StageOutcome:
    stage: str
    status: str
    reason: str = ""
    seconds: float = 0.0
    counts: dict[str, int] = field(default_factory=dict)
    # Non-numeric facts about the stage (Stage 2c: the embedding model and the
    # TTP mode); merged into the report entry, absent when empty.
    details: dict[str, Any] = field(default_factory=dict)
    # Bounds that made this stage read only part of the document (#940, ADR-0110):
    # one entry per bound that cut, as PartialRead.as_dict().  Absent when empty,
    # so a document under every bound produces no warning.
    partial_reads: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        """The outcome as a flat dict: the details are merged into the top level."""
        d = asdict(self)
        d.update(d.pop("details"))
        if not d["partial_reads"]:
            d.pop("partial_reads")
        return d


@dataclass
class RunOptions:
    """What to run.  `from_env()` is the one place the environment is read for
    these choices; every entry point starts there and overrides what it must."""

    disabled: frozenset[str] = frozenset()
    required: frozenset[str] = frozenset()
    # None = decide from the environment when the stage is reached.
    consensus: bool | None = None
    document_relations: bool | None = None
    verify_relationships: bool | None = None     # Stage 3d
    verify_ttps: bool | None = None              # Stage 3f
    verify_types: bool | None = None             # Stage 3t (#949)
    # Issue #964: "two_pass" moves the chunk relationships out of the
    # extraction call into the per-pair closed questions (steps B/C).
    two_pass_relations: bool | None = None
    # ADR-0072 — "select" (default since the 2026-10-03 dev run,
    # docs/eval/baseline-2026-10.md): 2c only retrieves candidates and 3f
    # selects among them, so nothing ships without a quote; "verify": 2c emits
    # techniques and 3f checks the LLM's.
    ttp_mode: str = "select"
    llm_parallelism: int = 3
    checkpoint_every: int = 5

    @classmethod
    def from_env(cls, *, disabled=(), required=(), **overrides) -> RunOptions:
        """`PIPELINE_DISABLED_STAGES` (comma-separated ids, e.g. "2d,2e") turns
        stages off for every run of this process — an ablation through the API
        path itself.  `disabled` adds to it.  `MANDATORY_STAGES` are refused."""
        from pipeline.stage3_llm import (
            document_level_relations_enabled,
            entity_type_verification_enabled,
            two_pass_relations_enabled,
        )
        from pipeline.stage3d_verify import verify_enabled as rel_verify_enabled
        from pipeline.stage3e_consensus import consensus_enabled
        from pipeline.stage3f_ttp_select import ttp_mode
        from pipeline.stage3f_ttp_verify import verify_enabled as ttp_verify_enabled

        values: dict[str, Any] = {
            "consensus": consensus_enabled(),
            "document_relations": document_level_relations_enabled(),
            "verify_relationships": rel_verify_enabled(),
            "verify_ttps": ttp_verify_enabled(),
            "verify_types": entity_type_verification_enabled(),
            "two_pass_relations": two_pass_relations_enabled(),
            "ttp_mode": ttp_mode(),
            "llm_parallelism": env_bounded_int("LLM_PARALLELISM", default=3),
            "checkpoint_every": env_bounded_int("CHECKPOINT_EVERY", default=5),
        }
        values.update(overrides)
        env_disabled = {s.strip() for s in os.getenv("PIPELINE_DISABLED_STAGES", "").split(",")
                        if s.strip()}
        return cls(disabled=frozenset(disabled) | env_disabled, required=frozenset(required),
                   **values)

    def __post_init__(self) -> None:
        # #1246: LLM_PARALLELISM has a ceiling — no path (env read, rerun
        # override, direct construction) may open more parallel provider calls
        # than ENV_NUMBER_BOUNDS allows.
        parallelism_bound = ENV_NUMBER_BOUNDS["LLM_PARALLELISM"]
        self.llm_parallelism = int(max(parallelism_bound.lo,
                                       min(parallelism_bound.hi, self.llm_parallelism)))
        unknown = (set(self.disabled) | set(self.required)) - set(STAGES)
        if unknown:
            raise ValueError(f"unknown stage id(s): {', '.join(sorted(unknown))}; "
                             f"known: {', '.join(STAGES)}")
        mandatory = set(self.disabled) & MANDATORY_STAGES
        if mandatory:
            raise ValueError(f"stage(s) {', '.join(sorted(mandatory))} cannot be disabled: "
                             "Stage 1 (ingestion) makes the text every stage reads, and Stage 3r "
                             "(baseline reconciliation) runs whenever an enrich job has a "
                             "baseline, which Stage 4 merges through it (ADR-0090)")
        if self.ttp_mode not in ("verify", "select"):
            raise ValueError(f"ttp_mode must be 'verify' or 'select', not {self.ttp_mode!r}")

    def switch(self, stage: str, configured: bool | None, default: Callable[[], bool]) -> bool:
        """Effective on/off for an optional stage: off when disabled, else the
        configured value, else the environment's."""
        if stage in self.disabled:
            return False
        return configured if configured is not None else default()


@dataclass
class Document:
    """The input.  Either `file_path` (ingested by Stage 1) or `text` (already
    extracted — Stage 1 then only refangs it)."""

    file_path: str | None = None
    text: str | None = None
    original_filename: str = ""
    # The PDF whose figures Stage 1f reads; None = derived from file_path.
    figure_pdf: Path | None = None
    tlp_level: str | None = None
    pap_level: str | None = None
    # Where Stage 5 writes the bundle; None = Stage 5 is skipped.
    output_path: str | None = None
    # The analyst's STIX bundle, indexed (pipeline.baseline_stix.BaselineIndex,
    # ADR-0090); None = full mode, Stage 3r is skipped.
    baseline: Any = None
    # Its objects as received, by id (job_baselines.bundle_json), for Stage 4's
    # merge; None in full mode.
    baseline_objects: Any = None
    # The STIX types the report extracts (ADR-0117); None = every type.  It belongs
    # to the report, as its TLP does: `pipeline.extraction_scope.parse_types` checks it.
    extraction_types: frozenset[str] | None = None
    # The publisher, address and reliability of the source (pipeline.report_source, #978); None = unknown.
    report_source: Any = None

    @property
    def name(self) -> str:
        """The original file name, else the file name, else text for pasted text."""
        return self.original_filename or (Path(self.file_path).name if self.file_path else "text")

    @property
    def report_name(self) -> str:
        """The name as a report identifier: the file stem with every character that is not a word character or a hyphen
        replaced by an underscore."""
        return re.sub(r"[^\w\-]", "_", Path(self.name).stem)


class Hooks:
    """What a caller does around the stages.  Every method may be left as is."""

    #: Stage 3 crash-resume store; None = no resume.
    checkpoint: FileCheckpoint | None = None

    def progress(self, event: str, data: dict) -> None:
        """A progress event, with the payloads the review UI already consumes."""

    def check_timeout(self) -> None:
        """Raise to stop the run (called between stages and between LLM chunks)."""

    def text_ready(self, text: str, figure_spans: list, figure_provider: str) -> None:
        """The final report text (refanged, figures appended) is known."""

    def extraction_ready(self, entities: list[RawEntity], llm_result: LLMEnrichmentResult,
                         text: str) -> None:
        """Stages 2-3 are done; the first hard-to-undo write belongs here.
        Raise RunAborted to stop before Stage 4."""

    def type_conflicts_resolved(self, resolved_away: list[RawEntity]) -> None:
        """The entities Stage 2's `resolve_type_conflicts` dropped (a name typed two
        ways, its losing type); called just before extraction_ready (#397)."""

    def policy(self) -> dict | None:
        """The relationship policy Stage 4 applies (read when Stage 4 starts)."""
        return None

    def decided_relationships(self) -> set[tuple[str, str, str]]:
        """The (source, verb, target) somebody already accepted when Stage 4 starts, by hand or on
        the report this run repeats: they ship even as a `related-to` (ADR-0146)."""
        return set()

    def baseline_reconciled(self, reconciliation: Any) -> None:
        """Stage 3r matched the run's extractions to the analyst's STIX bundle
        (ADR-0090); called just before extraction_ready, only in enrich mode."""

    def policy_used(self, policy: dict | None) -> None:
        """Stage 4 is about to run under `policy` — record the run config here."""


@dataclass
class RunResult:
    document: Document
    stages: list[StageOutcome] = field(default_factory=list)
    text: str = ""
    # The report as written and the offset in it of each character of `text`, which
    # is refanged (#1392).  Kept up to Stage 2, and only when the report wrote a
    # technology's name defanged ("asp[.]net"): it is then an indicator.
    source: "tuple[str, array[int]] | None" = None
    reference_date: datetime | None = None
    # The document anchor relationship dates resolve against, with its source
    # (ADR-0063 §4): a pipeline.temporal.Anchor, or None.
    anchor: Any = None
    chunks: list[str] = field(default_factory=list)
    entities_per_chunk: list[list[RawEntity]] = field(default_factory=list)
    entities: list[RawEntity] = field(default_factory=list)
    # The Stage 2 entities resolve_type_conflicts dropped (a name typed two ways,
    # its losing type): not in `entities`, and Stage 4 records them in the ledger
    # as outranked (#397).
    resolved_away: list[RawEntity] = field(default_factory=list)
    gazetteer: list[RawEntity] = field(default_factory=list)
    semantic_ttps: list[RawEntity] = field(default_factory=list)
    # ADR-0072 select mode: the retrieved candidates of each chunk.  Never
    # entities, never in the bundle — Stage 3f selects from them.
    ttp_candidates: list[list] = field(default_factory=list)
    cyner: list[RawEntity] = field(default_factory=list)
    gliner: list[RawEntity] = field(default_factory=list)
    alias_list: list[RawEntity] = field(default_factory=list)
    figure_spans: list = field(default_factory=list)
    figure_provider: str = ""
    llm_result: LLMEnrichmentResult | None = None
    policy: dict | None = None
    bundle: Any = None
    # What Stage 4 did with each entity and relationship (ADR-0061), as a dict.
    ledger: dict | None = None
    ioc_coverage: dict | None = None
    synthesis: dict | None = None
    valid: bool | None = None
    # Stage 5's status: "validated", "unverified" (no JSON schemas) or "invalid".
    validation: str | None = None
    # Stage 5's error messages when the bundle is "invalid" (empty otherwise).
    validation_errors: list[str] = field(default_factory=list)
    # Stage 3r's result (pipeline.baseline_stix.Reconciliation), None in full mode.
    reconciliation: Any = None
    # Stage 4's merge input and output (pipeline.baseline_stix.BaselineBuild:
    # `verbatim` and `trusted` are filled by Stage 4), None in full mode.  The
    # bundle is written with baseline_stix.serialize_bundle(bundle, build.verbatim).
    baseline_build: Any = None
    # What the extraction scope removed (ADR-0117), per STIX type and in
    # relationships; empty without a scope.
    scope_removed: dict[str, int] = field(default_factory=dict)
    scope_relationships_removed: int = 0
    # Stage 3t (#949): candidates whose verified type differs from the claimed
    # one — (value, claimed_type, verified_type, source), for the ledger.
    type_retyped: list[tuple[str, str, str, str]] = field(default_factory=list)
    # The rows Stage 4 held as a generic `related-to` (ADR-0146): moved from
    # `llm_result.relationships` to its `rel_review`, and listed here because the
    # job store received the rows before Stage 4 ran.
    generic_held: list[RelationshipReview] = field(default_factory=list)

    def outcome(self, stage: str) -> StageOutcome | None:
        """The outcome of one stage id, or None when the run has no outcome for it."""
        return next((o for o in self.stages if o.stage == stage), None)

    def ran(self, stage: str) -> bool:
        """True when the stage ran, degraded or not, as opposed to being skipped or failing."""
        o = self.outcome(stage)
        return o is not None and o.status in (RAN, DEGRADED)

    def not_run(self) -> list[StageOutcome]:
        """The outcomes of the stages that did not run: skipped or failed."""
        return [o for o in self.stages if o.status not in (RAN, DEGRADED)]

    def stage_report(self) -> list[dict]:
        """Every outcome as a flat dict, for the stage report."""
        return [o.as_dict() for o in self.stages]


# ── Stage 3 checkpoint ───────────────────────────────────────────────────────


class PassagesChanged(RuntimeError):
    """The answers kept for a partial re-run belong to another configuration or text (ADR-0160).  The message is
    for the user: the run fails with it, and the whole report must be run again."""

    def __init__(self) -> None:
        super().__init__("the answers kept for this report cannot be used (the configuration or the text changed "
                         "since, or the file is damaged): re-run the whole report")


class FileCheckpoint:
    """Stage 3 crash-resume file, written atomically (tmp → rename).

    A checkpoint is only resumed when its fingerprint matches: the chunk texts,
    the provider and model, the prompts' hash and the options that change
    Stage 3 output.  The chunk COUNT alone used to be the check, so a job
    re-run on an edited document, another model or another prompt with the
    same number of chunks resumed results that belonged to a different run.

    The run writes it and never deletes it: only the caller knows when the result is stored, and it calls `clear`
    then (ADR-0158).  `may_write` says whether this run still owns the file: a worker that lost its job must not
    write over what its successor saved.
    """

    def __init__(self, path: Path, job_id: str, may_write: Callable[[], bool] | None = None):
        self.path = path
        self.job_id = job_id
        self.may_write = may_write
        #: What the saved passages cost and lost: the counters of llm_stats, the removals of Stage 3b, the passages
        #: read twice.  Set by `load`; empty when nothing was resumed.
        self.tally: dict[str, Any] = {}
        #: Set by `load` when the file is the answers of a partial re-run (ADR-0160): the key is kept on every save.
        self.only_missing = False

    @property
    def answers_path(self) -> Path:
        """The answers of the passages read, kept beside the checkpoint for a partial re-run (ADR-0160)."""
        return self.path.with_name(f"{self.job_id}_stage3.answers.json")

    def load(self, fingerprint: str, total: int) -> tuple[dict[int, Any], str]:
        """Read the saved Stage 3 chunk results. Return (results by chunk index, saved_at). Return an empty result when
        the file is absent, belongs to another run (different fingerprint or chunk count), or cannot be read.  A file
        of a partial re-run that belongs to another run, or cannot be read, raises PassagesChanged instead."""
        from pipeline.stage3_llm import LLMEnrichmentResult

        if not self.path.exists():
            return {}, ""
        only_missing = False
        try:
            raw = self.path.read_text(encoding="utf-8")
            # Before the parse: a damaged file must not become a whole re-run.  The answers are strings in the JSON,
            # so their own quotes are escaped and cannot make this key.
            only_missing = '"only_missing": true' in raw
            data = json.loads(raw)
            if (data.get("job_id") != self.job_id or data.get("fingerprint") != fingerprint
                    or data.get("total_chunks") != total):
                if only_missing:
                    raise PassagesChanged()
                logger.warning("[Stage 3] Checkpoint belongs to another run (job, fingerprint or "
                               "chunk count differs) — ignoring")
                return {}, ""
            loaded = {int(k): LLMEnrichmentResult.model_validate_json(v)
                      for k, v in data.get("chunks", {}).items()}
            self.tally = data.get("tally") or {}
            self.only_missing = only_missing
            return loaded, data.get("saved_at", "")
        except PassagesChanged:
            raise
        except Exception as exc:
            # The text of a validation error quotes the answer, so the report: neither logged nor chained.
            if only_missing:
                raise PassagesChanged() from None
            logger.warning(f"[Stage 3] Could not load checkpoint ({type(exc).__name__}) — starting fresh")
            return {}, ""

    def _write(self, path: Path, fingerprint: str, total: int, results: dict[int, Any],
               tally: dict[str, Any] | None) -> bool:
        """Write the Stage 3 chunk results and their tally to `path`, through a temporary file that is then renamed.
        Return False when the write failed: it is logged and does not stop the stage."""
        from api.db import now_iso

        data = {
            "job_id": self.job_id,
            "fingerprint": fingerprint,
            "total_chunks": total,
            "saved_at": now_iso(),
            "chunks": {str(k): v.model_dump_json() for k, v in results.items()},
            "tally": tally or {},
        }
        if self.only_missing:
            data["only_missing"] = True
        tmp = path.with_suffix(".tmp")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(data), encoding="utf-8")
            tmp.replace(path)
            return True
        except Exception as exc:
            logger.warning(f"[Stage 3] Checkpoint save failed: {exc}")
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)      # a full disk: give back what the partial file took
            return False

    def save(self, fingerprint: str, total: int, results: dict[int, Any], tally: dict[str, Any] | None = None) -> None:
        """Write the Stage 3 chunk results and their tally to the checkpoint file. A failed write is logged and does
        not stop the stage."""
        if self.may_write is not None and not self.may_write():
            logger.info("[Stage 3] Checkpoint not saved: the job is no longer this run's")
            return
        if self._write(self.path, fingerprint, total, results, tally):
            logger.debug(f"[Stage 3] Checkpoint saved ({len(results)}/{total} chunks)")

    def keep_answers(self, fingerprint: str, total: int, results: dict[int, Any],
                     tally: dict[str, Any] | None = None) -> None:
        """Write the answers beside the checkpoint, for a partial re-run of the passages that failed (ADR-0160).  A
        cancel may land between the owner check and the write: then the file is removed.  Never raises."""
        if not self._write(self.answers_path, fingerprint, total, results, tally):
            return
        if self.may_write is not None and not self.may_write():
            self.drop_answers()

    def drop_answers(self) -> None:
        """Delete the answers kept for a partial re-run.  A failure leaves the file on disk."""
        with contextlib.suppress(OSError):
            self.answers_path.unlink(missing_ok=True)

    def clear(self) -> None:
        """Delete the checkpoint file and its temporary file. A failure is logged and the file is left on disk."""
        try:
            self.path.unlink(missing_ok=True)
            self.path.with_suffix(".tmp").unlink(missing_ok=True)
        except OSError as exc:
            # Harmless for results (a checkpoint resumes only on a matching
            # fingerprint, see load), but the file stays on disk.
            logger.warning(f"[Stage 3] Checkpoint not removed: {exc}")


def _entities_key(entities: list) -> list:
    return sorted((e.value, e.entity_type.value, e.mitre_id or "", round(e.confidence, 4))
                  for e in entities)


def stage3_fingerprint(settings: dict, inputs: dict) -> str:
    """Everything that decides what Stage 3 returns: `settings` from
    stage3_llm.stage3_settings (models, every prompt, sampling, 3d/3f
    switches, consensus model, limits) and `inputs` — the chunks and every
    argument enrich_chunk receives with them."""
    payload = json.dumps({"settings": settings, "inputs": inputs}, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# ── Helpers shared with the finalize path ────────────────────────────────────


def figure_source_pdf(file_path: str | Path | None) -> Path | None:
    """The PDF whose figures belong to this document, or None when there is none.

    An upload is its own source.  A URL capture is not: ADR-0029 deliberately
    feeds the pipeline `{job_id}.txt`, the rendered DOM, because the PDF's text
    layer wraps a 64-character hash into column fragments and loses 28% of the
    observables — on the COLDRIVER report, 9 of 12 SHA-256 hashes.  But the
    capture also writes `{job_id}.pdf` beside it as the archive, and the archive
    is where the figures are.  So the text comes from the DOM and the figures
    from the PDF.

    Offsets are unaffected: `inject_append` appends figure blocks *after* the
    document text, so the spans it records are relative to the final
    `report_text` whichever document the crops came from.

    `.pdf.part` is never returned — that is a capture which timed out
    mid-render, and `/jobs/{id}/source` already refuses to serve it.
    """
    if file_path is None:
        return None
    path = Path(file_path)
    if path.suffix.lower() == ".pdf":
        return path if path.is_file() else None
    sibling = path.with_suffix(".pdf")
    return sibling if sibling.is_file() else None


def chunk_size_for(doc_len: int) -> int:
    """Adaptive chunk size — larger chunks for large documents so the number of
    LLM calls stays manageable (~33% fewer calls at 4 500 than at 3 000)."""
    if doc_len > 60_000:
        return 5000
    if doc_len > 30_000:
        return 4000
    return 3000


# The "Key techniques" line of build_doc_context(): only semantic TTPs at or above
# this confidence are listed, the highest first, at most SUMMARY_TTP_TOP_N of them.
# The line is part of the prompt given to every Stage 3 chunk call. No ADR or
# commit message records why these values were chosen. 0.55 is the same number
# as the confidence of Stage 2g alias lists (docs/pipeline.md) but is a separate
# setting. It is not read from configuration.
SUMMARY_TTP_MIN_CONFIDENCE = 0.55
SUMMARY_TTP_TOP_N = 5


def build_doc_context(gazetteer_entities: list, cyner_entities: list,
                      gliner_entities: list, semantic_ttp_entities: list) -> str:
    """A concise document-level entity summary passed to every LLM chunk call.

    Solves the "IoC appendix" problem (CyNER/Fujii 2024): threat-intel reports
    often list IoCs in a separate appendix section with no local context.
    Without this summary the LLM sees only raw IPs/hashes in those chunks and
    cannot create `ioc_associations` linking them to the right malware family.
    """
    lines: list[str] = []

    malware_names = sorted({e.value for e in (gazetteer_entities + cyner_entities)
                            if e.entity_type == EntityType.MALWARE})
    if malware_names:
        lines.append(f"Malware in this report: {', '.join(malware_names)}")

    actor_names = sorted({e.value for e in (gazetteer_entities + cyner_entities)
                          if e.entity_type == EntityType.THREAT_ACTOR})
    if actor_names:
        lines.append(f"Threat actors: {', '.join(actor_names)}")

    top_ttps = sorted(
        [e for e in semantic_ttp_entities
         if e.mitre_id and e.confidence >= SUMMARY_TTP_MIN_CONFIDENCE],
        key=lambda x: x.confidence, reverse=True,
    )[:SUMMARY_TTP_TOP_N]
    if top_ttps:
        lines.append(f"Key techniques: {', '.join(f'{e.value} ({e.mitre_id})' for e in top_ttps)}")

    for label, etype in (
        ("Targeted sectors", EntityType.IDENTITY),
        ("Targeted countries", EntityType.LOCATION),
        ("Campaign name(s)", EntityType.CAMPAIGN),
        ("Attack infrastructure", EntityType.INFRASTRUCTURE),
    ):
        names = sorted({e.value for e in gliner_entities if e.entity_type == etype})
        if names:
            lines.append(f"{label}: {', '.join(names)}")

    return "\n".join(lines)


def chunk_skip_reason(chunk: str, chunk_ents: list, known_values: set[str]) -> str | None:
    """Why this chunk is not worth sending to the LLM, None when it is.

    "short": chunks under 200 characters (headings, page numbers, footers).
    "no_signal": chunks with no regex IoC where none of the document's known entity
    names appears — cover pages, tables of contents, bibliographies.
    """
    if len(chunk.strip()) < 200:
        return "short"
    if chunk_ents:
        return None
    lower = chunk.lower()
    return None if any(v in lower for v in known_values) else "no_signal"


def chunk_has_signals(chunk: str, chunk_ents: list, known_values: set[str]) -> bool:
    """True if this chunk is worth sending to the LLM."""
    return chunk_skip_reason(chunk, chunk_ents, known_values) is None


def load_file_bytes(path: str | Path | None) -> tuple[str | None, bytes | None]:
    """(sha256 hex, raw bytes) of the source file, or (None, None) when unreadable."""
    if path is None:
        return None, None
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None, None
    return hashlib.sha256(data).hexdigest(), data


def build_bundle(
    entities: list[RawEntity],
    llm_result: LLMEnrichmentResult,
    *,
    report_name: str,
    report_text: str,
    original_filename: str,
    source_hash: str | None,
    source_bytes: bytes | None,
    policy: dict | None,
    tlp_level: str | None,
    pap_level: str | None,
    cve_metadata: dict | None = None,
    graph_completion: bool = True,
    long_distance: bool = True,
    ledger=None,
    document_anchor=None,
    baseline=None,
    refused_relationships=None,
    indicators: bool = True,
    withheld_entity_names: Mapping[str, str] | None = None,
    chosen_mentions: Mapping[str, list[Mention]] | None = None,
    generic_review: GenericReview | None = None,
    report_source=None,
):
    """Stage 4 (with the Stage 4c long-distance inferer it needs) — shared by
    a pipeline run and by finalize.  `cve_metadata` comes from lookup_cves().
    `ledger` is an optional MappingLedger Stage 4 fills (ADR-0061).
    `document_anchor` is the report's publication date and its source
    (ADR-0063 §7), carried on the Report as `x_source_published`.
    `refused_relationships` are the rows that do not ship (rejected, or held
    for review), whose triples graph completion may not add back (ADR-0013,
    amendment 2026-10-26).  `indicators` is False when `indicator` is outside the
    report's extraction scope (ADR-0117): Stage 4 builds none.
    `withheld_entity_names` maps the names that do not ship to their reason
    (`rejected_by_analyst`, `denied`, `held_for_review`, `not_reviewed`): such a
    name is not published as an alias (#975).  Both production paths pass it; None
    means the names are unknown to the caller (Stage 4 documents what that allows).
    `chosen_mentions` are the passages an analyst selected, by "entity type:lower-case name" (#1396).
    `generic_review` holds back the `related-to` rows nobody decided and says which
    (ADR-0146).  Both production paths pass it too."""
    from pipeline.stage4_stix_mapping import build_stix_bundle
    from pipeline.stage4c_long_distance import default_long_distance_inferer

    # The inferer sends report text to the Stage 3 provider: TLP decides first.
    long_distance = long_distance and text_egress(tlp_level).allowed

    return build_stix_bundle(
        entities, llm_result, report_name,
        report_text=report_text,
        original_filename=original_filename,
        source_hash=source_hash,
        source_bytes=source_bytes,
        cve_metadata=cve_metadata or {},
        relationship_policy=policy,
        tlp_level=tlp_level,
        pap_level=pap_level,
        long_distance_infer=default_long_distance_inferer(policy) if long_distance else None,
        graph_completion=graph_completion,
        ledger=ledger,
        document_anchor=document_anchor,
        baseline=baseline,
        refused_relationships=refused_relationships,
        withheld_entity_names=withheld_entity_names,
        chosen_mentions=chosen_mentions,
        report_source=report_source,
        indicators=indicators,
        generic_review=generic_review,
    )


def lookup_cves(entities: list[RawEntity]) -> dict[str, dict]:
    """Stage 2f: CIRCL metadata for the document's CVEs.  Serves the job
    store's cache even when the network lookup (CVE_ENRICHMENT) is off, so it
    needs the database — callers decide what a failure costs."""
    from pipeline.stage2f_cve_enrichment import enrich_cves

    cve_ids = {e.value for e in entities if e.entity_type == EntityType.CVE}
    return enrich_cves(cve_ids) if cve_ids else {}


def synthesis_stats(bundle) -> dict | None:
    """The Report SDO's per-rule synthesis accounting (ADR-0026), or None."""
    for obj in bundle.objects:
        otype = obj.get("type") if hasattr(obj, "get") else getattr(obj, "type", None)
        if otype == "report":
            return (obj.get("x_synthesis_stats") if hasattr(obj, "get")
                    else getattr(obj, "x_synthesis_stats", None))
    return None


# ── The run ──────────────────────────────────────────────────────────────────


def language_record(text: str) -> dict[str, Any]:
    """The language of the report, for the stage report (#685): what the detector found, with its warnings and
    the passages in another language than the report's, as offsets of `text`.  Local, and never an error: a
    detector that fails leaves the language unknown."""
    from pipeline.language import UNKNOWN_LANGUAGE, detect_language
    try:
        found = detect_language(text)
    except Exception as exc:
        logger.warning(f"[Stage 1] language not detected: {exc}")
        return {"language": UNKNOWN_LANGUAGE, "confidence": 0.0, "method": None,
                "error": f"{type(exc).__name__}: language detection failed",
                "warnings": ["The language of the report was not detected: the detector failed. "
                             "Extraction is qualified for English only."]}
    # Lists, code and sector names read as another language in most English reports (3 % of the letters at most in
    # the seven measured): under 5 %, what the detector says of them is kept as notes, not shown as a warning.
    foreign = sum(share for lang, share in found.language_shares.items() if lang != "en")
    shown = found.language != "en" or foreign >= 0.05 or found.is_poor_ocr or found.fallback_reason is not None
    others = [s for s in found.segments if s.language not in (UNKNOWN_LANGUAGE, "en", found.language)]
    return {"language": found.language, "confidence": found.confidence, "method": found.method,
            "shares": found.language_shares, "poor_ocr": found.is_poor_ocr, "short": found.is_short,
            "other_passages": [{"start": s.start, "end": s.end, "language": s.language}
                               for s in others[:_LANGUAGE_PASSAGES]],
            "other_passages_total": len(others),
            "warnings": list(found.warnings) if shown else [], "notes": [] if shown else list(found.warnings)}


#: The passages in another language that the stage report lists; the rest is counted.
_LANGUAGE_PASSAGES = 20


def stage3_can_run(opts: RunOptions) -> bool:
    """Stage 3 is enabled and its provider ready; with `ttp_mode == "select"`, this
    is what makes Stage 2c retrieve candidates instead of detecting techniques."""
    from pipeline.stage3_llm import _provider_ready
    return "3" not in opts.disabled and _provider_ready()


def text_egress(tlp_level: str | None, provider: str | None = None) -> EgressDecision:
    """May a report marked `tlp_level` (None = the default marking) go to the Stage 3
    provider, or to `provider` (ADR-0097)?  Stage 3 and everything that sends the
    report's text follow it; `stage3_can_run` only says the provider is configured."""
    from pipeline.stage3_llm import text_provider
    return egress.decide(egress.effective_tlp(tlp_level), provider or text_provider())


def _is_control_exception(exc: BaseException) -> bool:
    """True when `exc` must stop the whole run even though it was raised inside
    an LLM call (#1236): check_timeout's TimeoutError, the worker's
    JobCancelled (#1150) and a hook's RunAborted.  KeyboardInterrupt is a
    BaseException — an `except Exception` handler never catches it."""
    if isinstance(exc, (TimeoutError, RunAborted)):
        return True
    try:
        from api.worker import JobCancelled  # lazy: api.worker imports this module
    except ImportError:                        # the pipeline running without the worker module
        return False
    return isinstance(exc, JobCancelled)


class _Run:
    """State of one run_document() call; one method per stage."""

    def __init__(self, document: Document, options: RunOptions, hooks: Hooks):
        self.doc = document
        self.opts = options
        self.hooks = hooks
        self.r = RunResult(document=document)
        # May the report go to the Stage 3 provider?  Stage 3 and what follows it obey it.
        self.text_decision = text_egress(document.tlp_level)
        # ADR-0117: the types the report extracts, and the stages nothing in them needs.
        # Whether a model selects techniques is asked only when 2c depends on it.
        from pipeline import extraction_scope
        self.scope = extraction_scope.parse_types(document.extraction_types)
        self.scope_skips = extraction_scope.skipped_stages(self.scope, ttp_select_with_model=False)
        if (self.scope is not None and "2c" not in self.scope_skips and options.ttp_mode == "select"
                and "attack-pattern" not in self.scope and self._stage3_ready()):
            self.scope_skips = extraction_scope.skipped_stages(self.scope, ttp_select_with_model=True)

    # -- bookkeeping ---------------------------------------------------------

    def record(self, stage: str, status: str, reason: str = "", seconds: float = 0.0,
               details: Any = None,   # Any: **counts of a dict[str, int] must not read as a mismatch
               partial_reads: Any = None,
               **counts: int) -> None:
        # One line: a reason may carry a driver's multi-line error message.
        outcome = StageOutcome(stage, status, " ".join(reason.split()), round(seconds, 3), counts,
                               details or {}, partial_reads or [])
        self.r.stages.append(outcome)
        if status != RAN:
            log = logger.warning if status in (FAILED, DEGRADED) else logger.info
            log(f"[Stage {stage}] {status}: {reason}")
        if stage in self.opts.required and status not in (RAN, DEGRADED):
            raise StageRequired(outcome)

    def gate(self, stage: str, available: Callable[[], bool] | None = None,
             unavailable_reason: str | Callable[[], str] = "model or index unavailable",
             details: Callable[[], dict[str, Any]] | None = None,
             disabled_details: dict[str, Any] | None = None) -> bool:
        """True if `stage` should run; otherwise records why it will not.  The
        reason may be computed when needed; `details` is recorded with an
        unavailable skip and `disabled_details` with a disabled one."""
        if stage in self.opts.disabled:
            self.record(stage, SKIPPED, "disabled", details=disabled_details)
            return False
        if stage in self.scope_skips:
            self.record(stage, SKIPPED, SCOPE_REASON)
            return False
        if available is not None and not available():
            reason = unavailable_reason() if callable(unavailable_reason) else unavailable_reason
            self.record(stage, SKIPPED, reason, details=details() if details else None)
            return False
        return True

    def _embedding_details(self, status: dict) -> dict[str, Any]:
        """What Stage 2c's record carries: the embedding status and the TTP mode."""
        return {"embedding": status, "ttp_mode": self.opts.ttp_mode}

    def _embedding_reason(self, generic: str, rebuild: str) -> str:
        """Why Stage 2c is unavailable: the encoder/cache mismatch when that is
        the cause, else `generic`."""
        from pipeline import stage2c_ttp_semantic as s2c

        if rebuild == "retrieval":
            from pipeline.ttp_retrieval import REBUILD_COMMAND, retrieval_status
            status = retrieval_status()
            cache = status["corpus_model"]
            command = REBUILD_COMMAND
        else:
            status = s2c.embedding_status()
            cache = status["cache_model"]
            command = f"python scripts/build_indexes.py --only {rebuild}"
        if cache is not None and not status["cache_matches"]:
            in_use = status["loaded"] or status["requested"]
            return (f"embedding cache built for {cache}, model in use {in_use}: "
                    f"rebuild with {command}")
        return generic

    @staticmethod
    def _embedding_caveat(status: dict) -> str:
        """What a Stage 2c that ran says about its encoder when it is not the one
        requested or its cache is for another: "" otherwise."""
        cache = status.get("corpus_model", status.get("cache_model"))
        parts = []
        if status["fallback"]:
            parts.append(f"fallback to {status['loaded']}")
        if not status["cache_matches"] and cache is not None:
            parts.append(f"cache built for {cache}")
        return "; ".join(parts)

    # -- stages --------------------------------------------------------------

    def ingest(self) -> None:
        from pipeline.stage1_ingestion import (
            cap_report_text,
            chunk_text,
            extract_anchor,
            extract_reference_date,
            ingest,
            ingestion_notes,
            ingestion_record,
            ocr_summary,
            ocr_timeout_check,
            reference_date_error,
        )
        from pipeline.stage2_extraction import (
            defangs_a_technology,
            defangs_an_unknown_suffix,
            refang,
            refang_with_offsets,
        )

        t0 = time.monotonic()
        self.hooks.check_timeout()
        ocr: dict[str, Any] = {}
        notes: list[str] = []
        ref_error: str | None = None
        if self.doc.text is not None:
            raw_text = self.doc.text
            reason = "text provided"
        elif self.doc.file_path is not None:
            # #1225: the OCR loops consult hooks.check_timeout between page
            # batches, so WORKER_JOB_TIMEOUT and the cancel notice apply while a
            # scanned PDF is read too, not only around ingest().
            with ocr_summary() as ocr, ingestion_record(), ocr_timeout_check(self.hooks.check_timeout):
                raw_text = ingest(self.doc.file_path)
                # #994: the reads that came out incomplete (tables, scan detection).
                notes = ingestion_notes()
                # Best-effort document creation time (TimeML/TIMEX3-style anchor)
                # for Stage 3 to resolve simple relative relationship dates against.
                self.r.reference_date = extract_reference_date(self.doc.file_path)
                ref_error = reference_date_error()
            reason = ""
        else:
            raise ValueError("Document needs a file_path or a text")
        self.hooks.check_timeout()
        # Cut before anything keeps an offset per character of it.
        raw_text, text_cut = cap_report_text(raw_text)
        # Refang immediately so entity values (stored refanged) can be found in
        # the displayed text.  "keepassxc[.]us[.]org" → "keepassxc.us.org"
        self.r.text = refang(raw_text)
        if (defangs_a_technology(raw_text, self.r.text)
                or defangs_an_unknown_suffix(raw_text, self.r.text)):
            self.r.source = (raw_text, refang_with_offsets(raw_text)[1])
        t_ingest = time.monotonic() - t0

        self.figures()

        # #982: a text with nothing readable is a failed ingestion, not a run over
        # an empty report whose every stage then "ran".  Stage 1 is mandatory.
        if not self.r.text.strip():
            unavailable = ocr.get("unavailable")
            pages_total = ocr.get("pages_total")
            if unavailable:
                no_text = f"no readable text: {unavailable}"
            elif pages_total and ocr.get("pages_failed", 0) == pages_total:
                no_text = "no readable text: OCR failed on every page"
            else:
                no_text = "no readable text in the document"
            self.record("1", FAILED, no_text, t_ingest,
                        details={"ocr": ocr} if ocr else None, chars=0, chunks=0)
            raise StageRequired(self.r.stages[-1])   # the outcome just recorded

        # The anchor relationship dates resolve against, and where it came from
        # (ADR-0063 §4) — a pasted text has no file, but may have a header line.
        # Read from the final text (figures included), the same text finalize
        # reads it from, so a rebuild finds the same anchor.
        # #1117: extract_anchor() reads the HTML publication metadata, and a
        # read that fails there is noted in the ingestion record — the record
        # is kept open around the call so the note reaches the stage report
        # (ADR-0104: the stage is degraded, with the reason).
        try:
            with ingestion_record():
                self.r.anchor = extract_anchor(self.doc.file_path, self.r.text)
                anchor_notes = ingestion_notes()
                anchor_ref_error = reference_date_error()
        except Exception as exc:   # an anchor must never fail a run
            logger.warning(f"[Stage 1] document anchor unavailable: {exc}")
            self.r.anchor = None
            anchor_notes, anchor_ref_error = [], None
        # A note raised both by the read and by the anchor is said once.
        notes = [*notes, *(n for n in anchor_notes if n not in notes)]
        ref_error = ref_error or anchor_ref_error

        t0 = time.monotonic()
        max_chars = chunk_size_for(len(self.r.text))
        self.r.chunks = chunk_text(self.r.text, max_chars=max_chars)
        logger.info(f"[Stage 1] {len(self.r.text):,} chars — {len(self.r.chunks)} chunks "
                    f"(max_chars={max_chars})")
        # The OCR record (pages, languages, scripts) is counts only; it is kept
        # only for a document with OCR'd pages.
        # #982: pages OCR could not read leave the text incomplete: degraded, said.
        pages_failed = ocr.get("pages_failed", 0)
        if pages_failed:
            missing = f"{pages_failed} of {ocr.get('pages_total', '?')} pages could not be read by OCR"
            if ocr.get("unavailable"):
                missing += f" ({ocr['unavailable']})"
            reason = "; ".join(filter(None, [reason, missing]))
        # #994: a read that came out incomplete is degraded too, and says what was lost.
        # The reference date is not: it is an anchor's absence, kept in the details.
        if notes:
            reason = "; ".join(filter(None, [reason, *notes]))
        details: dict[str, Any] = {}
        if ocr:
            details["ocr"] = ocr
        if notes:
            details["ingestion_notes"] = notes
        if ref_error:
            details["reference_date_error"] = ref_error
        details["language"] = language_record(self.r.text)
        self.record("1", DEGRADED if pages_failed or notes else RAN, reason, t_ingest + time.monotonic() - t0,
                    details=details,
                    chars=len(self.r.text), chunks=len(self.r.chunks),
                    partial_reads=[text_cut.as_dict()] if text_cut else None)
        self.hooks.progress("stage", {
            "stage": 1, "label": "Ingestion",
            "chars": len(self.r.text), "chunks": len(self.r.chunks),
        })
        self.hooks.text_ready(self.r.text, self.r.figure_spans, self.r.figure_provider)

    def figures(self) -> None:
        """Stage 1f (ADR-0032, ADR-0033).  Runs after refang and before
        chunking, and that order is load-bearing: refang shortens the text, so
        a span computed before it would point at the wrong characters."""
        pdf = self.doc.figure_pdf or figure_source_pdf(self.doc.file_path)
        if not self.gate("1f"):
            return
        if pdf is None:
            self.record("1f", SKIPPED, "no PDF")
            return
        from pipeline.vlm import follows_text, get_backend, skip_reason, vision_provider_name
        if "3" in self.opts.disabled and follows_text():
            # Under `auto` a figure goes where the text goes, and no text goes
            # anywhere: `--no-llm` sends nothing.  Decided before get_backend(),
            # so not even a probe leaves the host.  A named VISION_PROVIDER is
            # the operator's explicit choice and is not asked.
            self.record("1f", SKIPPED, "auto: Stage 3 is disabled, so figures stay local")
            return
        # Decided before get_backend(), whose probe may already send a request.
        # Under `auto` a figure goes where the text goes.
        # A setting with no backend (none, unknown, no vision provider) sends nothing:
        # get_backend() says why.
        named = vision_provider_name()
        decision = (egress.decide(egress.effective_tlp(self.doc.tlp_level), named)
                    if named else None)
        egress_note = {"egress": decision.record()} if decision else None
        if decision is not None and not decision.allowed:
            self.record("1f", SKIPPED, decision.reason, details=egress_note)
            return
        vision = get_backend()
        if vision is None:
            self.record("1f", SKIPPED, skip_reason() or "no vision backend", details=egress_note)
            return
        from pipeline.figure_store import SqliteReadCache
        from pipeline.stage1f_figures import (
            count_unexpected_kind,
            figures_partial_read,
            figures_too_large_partial_read,
            find_figures_error,
            inject_append,
            map_verbatim,
            read_figures,
        )
        from pipeline.stage2_extraction import refang

        t0 = time.monotonic()
        figure_cuts: list[PartialRead] = []
        try:
            # The head of the report is MM-AttacKG's Global-Context: title and
            # opening paragraphs tell a model which campaign a bare hostname
            # on a screenshot belongs to.  Already refanged, like the rest.
            reads = read_figures(str(pdf), vision, cache=SqliteReadCache(),
                                 global_context=self.r.text[:2000])
            # #940: a figure bound that cut says so in the stage report.
            figure_cuts = [c for c in (figures_partial_read(), figures_too_large_partial_read()) if c]
            reads = map_verbatim(reads, refang)
            self.r.text, self.r.figure_spans = inject_append(self.r.text, reads)
            self.r.figure_provider = vision.name
            kept = sum(1 for _, r, _ in reads if r.kind != "unread")
            logger.info(f"[Stage 1f] {len(reads)} figures, {kept} read via "
                        f"{vision.name}/{vision.model}")
            self.hooks.progress("stage", {"stage": "1f", "label": "Figures",
                                          "figures": len(reads), "read": kept,
                                          "provider": vision.name, "model": vision.model})
        except Exception as exc:
            # A figure that cannot be read must never cost the report.
            self.r.figure_spans = []
            self.record("1f", FAILED, str(exc), time.monotonic() - t0, details=egress_note)
            return
        # Said in the stage report, as the run manifest cannot: which
        # provider and model read the figures depends on VISION_PROVIDER
        # and LLM_PROVIDER together.  Recorded outside the try: a required
        # stage that is degraded raises StageRequired, which must not be read
        # back as a failed figure stage.
        # #982: a figure answer of an unexpected type was never read: degraded, said.
        unexpected = count_unexpected_kind(reads)
        reason = f"{vision.name}/{vision.model}"
        if unexpected:
            reason += f"; {unexpected} figure answer(s) of an unexpected type left unread"
        # #994: a PDF whose images could not be listed has no figure read at all.
        not_detected = find_figures_error()
        if not_detected:
            reason += f"; figures not detected: {not_detected}"
        self.record("1f", DEGRADED if unexpected or not_detected else RAN, reason, time.monotonic() - t0,
                    details=egress_note, figures=len(reads), read=kept, unexpected_kind=unexpected,
                    partial_reads=[c.as_dict() for c in figure_cuts] or None)

    def _chunk_sources(self) -> "list[tuple[str, array[int]] | None]":
        """What `extract_entities` needs to know how each chunk was written (#1392);
        None for each chunk when no name of the text depends on it."""
        if self.r.source is None:
            return [None] * len(self.r.chunks)
        from pipeline.stage1_ingestion import chunk_offsets

        written, offsets = self.r.source
        # The figures Stage 1f appended were not in the report's own text: they are
        # read as they stand.
        appended = self.r.text[len(offsets):]
        offsets = offsets + array("I", range(len(written), len(written) + len(appended)))
        self.r.source = (written + appended, offsets)
        return [(self.r.source[0], array("I", map(offsets.__getitem__, at)))
                for at in chunk_offsets(self.r.text, chunk_size_for(len(self.r.text)))]

    def extract(self) -> None:
        from pipeline import ner_precision
        from pipeline.base import BaseExtractionStage, resolve_type_conflicts
        from pipeline.host_artifacts import enabled as host_artifacts_enabled
        from pipeline.host_artifacts import extract_host_artifacts
        from pipeline.stage2_extraction import (
            attach_report_mention_context,
            cite_defanged_names,
            discarded_counts,
            discarded_iocs,
            document_hash_context,
            extract_entities,
            ner_partial_read,
            nlp_status,
        )

        text = self.r.text
        # Said in the stage report: the run manifest records the variable only
        # when it is set, not the default it falls back to.
        ner_note = "precision filters on (ADR-0088)" if ner_precision.enabled() else ""

        # Stage 2 — regex IoCs, per chunk (Stage 3 needs each chunk's own),
        # deduplicated by (value, type) keeping the highest confidence.
        best: dict[tuple, RawEntity] = {}
        from pipeline.stage4_stix_mapping import _url_key

        def _dedup_key(e: RawEntity) -> tuple:
            # A URL's path keeps its case, as Stage 4 keeps it: /A and /a are
            # two resources, and lower-casing merged them into one IoC (#289).
            value = _url_key(e.value) if e.entity_type == EntityType.URL else e.value.lower()
            return (value, e.entity_type)
        self.r.entities_per_chunk = [[] for _ in self.r.chunks]
        host_entities: list[RawEntity] = []
        if self.gate("2"):
            t0 = time.monotonic()
            # #973: what each chunk's call refused, summed over the chunks for the report.
            # #967: the refused values too (bounded), so the funnel can say which gold
            # IoC the regex pass discarded, and why.
            discarded: dict[str, int] = {}
            # #940: a bound that cut a chunk's read (spaCy's character cap), summed
            # over the chunks for the stage report.
            partials: list[PartialRead] = []
            discarded_examples: dict[str, list[str]] = {}
            entities_per_chunk = []
            host_enabled = host_artifacts_enabled()
            options: dict[str, Any] = {"host_artifacts": False} if host_enabled else {}
            sources = self._chunk_sources()
            with document_hash_context(text):
                for i, c in enumerate(self.r.chunks):
                    written: dict[str, Any] = {} if sources[i] is None else {"source": sources[i]}
                    entities_per_chunk.append(extract_entities(c, **options, **written))
                    merge_into(partials, ner_partial_read())
                    for reason, count in discarded_counts().items():
                        discarded[reason] = discarded.get(reason, 0) + count
                    for reason, values in discarded_iocs().items():
                        kept = discarded_examples.setdefault(reason, [])
                        for v in values:
                            if v not in kept and len(kept) < _DISCARD_EXAMPLES_TOTAL:
                                kept.append(v)
            self.r.entities_per_chunk = entities_per_chunk
            for chunk_ents in self.r.entities_per_chunk:
                for e in chunk_ents:
                    # Keyed as Stage 4 keys an observable: a URL's path keeps
                    # its case, so /A and /a stay two IoCs (#289).
                    key = _dedup_key(e)
                    if key not in best or e.confidence > best[key].confidence:
                        best[key] = e
            if self.r.source is not None:
                cite_defanged_names(text, self.r.source, list(best.values()))
            # #1274: a figure block split at a chunk boundary has lost its
            # opening sentinel in the later chunk — rebuild the figure/mention
            # context of the merged chunk entities on the FULL report text, so
            # an observable read only there keeps source="figure:N" / 0.85
            # instead of the "ioc" / 1.0 fallback (#958 item 4).
            attach_report_mention_context(text, list(best.values()))
            # #982: a missing optional library silently narrows what is extracted.
            # An absent spaCy model that was skipped by choice (SKIP_HEAVY_MODELS) is not a fault.
            st = nlp_status()
            missing = []
            if st["spacy_model"] is None and not st["spacy_skipped"]:
                missing.append("spaCy model not installed: named-entity recognition is off")
            if not st["iocextract"]:
                missing.append("iocextract not installed: IPv6 addresses are not extracted")
            host_details: dict[str, Any] = {}
            if host_enabled:
                try:
                    host_entities, host_refusals = extract_host_artifacts(text)
                except Exception:
                    logger.exception("[Stage 2] Host artifact extraction failed")
                    missing.append("host artifact extraction failed")
                    host_details = {"host_artifacts": {"status": FAILED}}
                else:
                    for reason, count in host_refusals.items():
                        discarded[reason] = count
                    capped = any(reason.endswith("_cap") for reason in host_refusals)
                    if capped:
                        missing.append("host artifact extraction capped")
                    host_details = {"host_artifacts": {
                        "status": DEGRADED if capped else RAN,
                        "entities": len(host_entities), "discarded": host_refusals,
                    }}
                    # #1274 item 4: the host-artifact pass runs once at document
                    # level, outside extract_entities — it gets the same
                    # mention/figure context pass, so a command line or mutex
                    # the vision model transcribed in a figure is marked too.
                    attach_report_mention_context(text, host_entities)
            self.record("2", DEGRADED if missing else RAN, "; ".join(filter(None, [ner_note, *missing])),
                        time.monotonic() - t0, details={"spacy_model": st["spacy_model"],
                                                        "iocextract": st["iocextract"],
                                                        "discarded_iocs": discarded,
                                                        "discarded_ioc_examples": discarded_examples,
                                                        **host_details},
                        partial_reads=[p.as_dict() for p in partials] or None,
                        entities=len(best) + len(host_entities))

        self.r.source = None        # one offset per character: not kept further, with Stage 2 or not

        # Stage 2b — gazetteer; regex wins a tie (more precise for exact values).
        from pipeline import gazetteer_policy
        from pipeline.stage2b_gazetteer import available as gaz_available
        from pipeline.stage2b_gazetteer import load_error, match_gazetteer_traced
        if self.gate("2b", gaz_available):
            t0 = time.monotonic()
            self.r.gazetteer, gaz_trace = match_gazetteer_traced(text)
            for ge in self.r.gazetteer:
                best.setdefault(_dedup_key(ge), ge)
            # The ordinary-word policy's counts (docs/gazetteer-ordinary-words.md):
            # in shadow mode what it would withhold, in apply mode what it did.
            policy_mode = gazetteer_policy.mode()
            policy_note = f"ordinary-word policy: {policy_mode} ({gazetteer_policy.version()})"
            # #982: a gazetteer file that cannot be read is a failed stage, not an empty one.
            unreadable = load_error()
            if unreadable is not None:
                self.record("2b", FAILED, f"gazetteer unreadable: {unreadable}",
                            time.monotonic() - t0, entities=len(self.r.gazetteer),
                            **gazetteer_policy.summary(gaz_trace))
            else:
                self.record("2b", RAN, "" if policy_mode == "off" else policy_note,
                            time.monotonic() - t0, entities=len(self.r.gazetteer),
                            **gazetteer_policy.summary(gaz_trace))
        entities = list(best.values())

        # Stage 2c — semantic TTP detection (verify mode), or candidate
        # retrieval for Stage 3f to select from (select mode, ADR-0072).
        from pipeline.stage2c_ttp_semantic import detect_ttps_semantic, embedding_status, semantic_available
        offline_note = ""
        off = {"ttp_mode": self.opts.ttp_mode}      # a disabled 2c loads and reads nothing
        if self.opts.ttp_mode == "select" and self._stage3_can_run():
            from pipeline.ttp_retrieval import (
                REBUILD_COMMAND,
                candidate_cap_partial_read,
                candidates_for_chunks,
                retrieval_available,
                retrieval_domains,
                retrieval_status,
            )
            if self.gate("2c", retrieval_available,
                         lambda: self._embedding_reason("retrieval corpus or model unavailable "
                                                        f"({REBUILD_COMMAND})", "retrieval"),
                         details=lambda: self._embedding_details(retrieval_status()),
                         disabled_details=off):
                from pipeline.ttp_retrieval import exclusions_error
                t0 = time.monotonic()
                self.r.ttp_candidates = candidates_for_chunks(self.r.chunks)
                # #940: a per-chunk candidate cap that cut says so in the report.
                candidate_cut = candidate_cap_partial_read()
                status = retrieval_status()
                # #999: exclusions asked for and not applied leave a measurement
                # without the leak guard it was set up with.
                excl_error = exclusions_error()
                note = "; ".join(filter(None, ["candidates only (select mode)",
                                               self._embedding_caveat(status), excl_error]))
                self.record("2c", DEGRADED if excl_error else RAN, note, time.monotonic() - t0,
                            details={**self._embedding_details(status),
                                     "retrieval_domains": retrieval_domains(self.r.chunks)},
                            partial_reads=[candidate_cut.as_dict()] if candidate_cut else None,
                            candidates=sum(len(c) for c in self.r.ttp_candidates))
        elif self.gate("2c", semantic_available,
                       lambda: self._embedding_reason(
                           "model or index unavailable (python scripts/build_indexes.py "
                           "--only embeddings)", "embeddings"),
                       details=lambda: self._embedding_details(embedding_status()),
                       disabled_details=off):
            if self.opts.ttp_mode == "select":
                # No LLM to select with: the old detector, said to be weaker.
                offline_note = ("offline fallback (select mode without an LLM): "
                                "unvalidated semantic matches, less reliable")
                logger.warning(f"[Stage 2c] {offline_note}")
            t0 = time.monotonic()
            from pipeline.stage2c_ttp_semantic import clear_last_error
            clear_last_error()
            self.r.semantic_ttps = detect_ttps_semantic(text)
            # #940: the candidate cap (TTP_MAX_CANDIDATES) that cut says so in the report.
            from pipeline.stage2c_ttp_semantic import candidate_cap_partial_read
            candidate_cut = candidate_cap_partial_read()
            # #996: a scoring or corpus error also gives [], and is not "no technique".
            # The whole text is one call here (no chunks), so a failure is all of 2c.
            from pipeline.stage2c_ttp_semantic import last_error, threshold_warnings
            error = last_error()
            keys = {(e.value.lower(), e.entity_type) for e in entities}
            for se in self.r.semantic_ttps:
                key = (se.value.lower(), se.entity_type)
                if key not in keys:
                    entities.append(se)
                    keys.add(key)
            status = embedding_status()
            # An ignored threshold setting is said in the reason, the state unchanged.
            threshold_notes = threshold_warnings()
            if error:
                state, reason = FAILED, f"semantic scoring failed: {error}"
            else:
                state = RAN
                reason = "; ".join(filter(None, [offline_note, self._embedding_caveat(status)]))
            self.record("2c", state, "; ".join(filter(None, [reason, *threshold_notes])),
                        time.monotonic() - t0, details=self._embedding_details(status),
                        partial_reads=[candidate_cut.as_dict()] if candidate_cut else None,
                        entities=len(self.r.semantic_ttps))

        # Stage 2d — CyNER.
        from pipeline.stage2d_cyner import (
            cyner_available,
            cyner_unavailable_reason,
            run_cyner,
        )
        if self.gate("2d", cyner_available, unavailable_reason=cyner_unavailable_reason):
            t0 = time.monotonic()
            cyner_run = run_cyner(text)
            self.r.cyner = cyner_run.entities
            entities = BaseExtractionStage.merge_into(entities, self.r.cyner)
            # `ran` only when the model was asked and answered (#768, as 2e).
            failure = cyner_run.failure()
            note = "; ".join(filter(None, [ner_note, cyner_run.note()]))
            self.record("2d", FAILED if failure else RAN, failure or note,
                        time.monotonic() - t0, entities=len(self.r.cyner),
                        chunks=cyner_run.chunks, chunks_unanswered=cyner_run.unanswered)

        # Stage 2e — GLiNER zero-shot NER: sectors, campaigns, infrastructure,
        # novel actors and malware ("0-CTI", CY4GATE 2025 — ADR-0004 P2-A).
        from pipeline.stage2e_gliner import (
            _MODEL_TOKEN_LIMIT,
            _merge_gliner_into,
            gliner_available,
            gliner_unavailable_reason,
            run_gliner,
        )
        if self.gate("2e", gliner_available, unavailable_reason=gliner_unavailable_reason):
            t0 = time.monotonic()
            gliner_run = run_gliner(text)
            self.r.gliner = gliner_run.entities
            entities = _merge_gliner_into(entities, self.r.gliner)
            # `ran` only when the model was asked and answered (ADR-0098).
            failure = gliner_run.failure()
            # #940: chunks the model cut at its token limit are a partial read too.
            gliner_cut = None
            if gliner_run.truncated_chunks:
                gliner_cut = PartialRead(
                    bound="gliner_model_token_limit", label="GLiNER", unit="chunks",
                    read=gliner_run.chunks - gliner_run.truncated_chunks, total=gliner_run.chunks,
                    limit=_MODEL_TOKEN_LIMIT,
                    note=f"each cut chunk read only its first {_MODEL_TOKEN_LIMIT} tokens",
                )
            self.record("2e", FAILED if failure else RAN, failure or gliner_run.note(),
                        time.monotonic() - t0, entities=len(self.r.gliner),
                        chunks=gliner_run.chunks, chunks_unanswered=gliner_run.unanswered,
                        truncated_chunks=gliner_run.truncated_chunks,
                        partial_reads=[gliner_cut.as_dict()] if gliner_cut else None)

        # Stage 2g — "X (aka Y, Z)" alias lists, deterministic.
        from pipeline.stage2g_alias_list import extract_alias_list_entities, policy_cut_reason
        if self.gate("2g"):
            t0 = time.monotonic()
            cut = policy_cut_reason()
            if cut is not None:
                self.record("2g", SKIPPED, cut, time.monotonic() - t0, entities=0)
            else:
                self.r.alias_list = extract_alias_list_entities(text)
                entities = BaseExtractionStage.merge_into(entities, self.r.alias_list)
                self.record("2g", RAN, "", time.monotonic() - t0, entities=len(self.r.alias_list))

        # #966: one document-level pass locates every entity whose extractor
        # did not already record exact spans (the regex IoCs run per chunk, on
        # refanged text): all of its mentions in the ORIGINAL report text,
        # deduplicated and capped — a truncation is returned and logged, never
        # silent.  Gazetteer/CyNER/GLiNER entities already carry their spans.
        from pipeline.object_mentions import locate_mentions
        mentions_truncated = locate_mentions(text, entities)
        # These already carry exact document spans and keep their literal case;
        # the name extractors' case-insensitive mergers do not apply to them.
        entities.extend(host_entities)

        # Same value, different type from two stages (gazetteer `tool` vs
        # CyNER `malware`): merge_into's (value, type) key kept both.
        self.r.entities = resolve_type_conflicts(entities)
        # resolve_type_conflicts returns the objects it was given: what is not
        # left is what it dropped, kept for Stage 4's ledger (#397).
        kept_objects = {id(e) for e in self.r.entities}
        self.r.resolved_away = [e for e in entities if id(e) not in kept_objects]

        logger.info(f"[Stage 2] Extracted {len(self.r.entities)} entities "
                    f"(gazetteer={len(self.r.gazetteer)}, semantic_ttp={len(self.r.semantic_ttps)}, "
                    f"cyner={len(self.r.cyner)}, gliner={len(self.r.gliner)}, "
                    f"alias_list={len(self.r.alias_list)})")
        self.hooks.progress("stage", {
            "stage": 2, "label": "Extraction",
            "entities": len(self.r.entities),
            "gazetteer": len(self.r.gazetteer),
            "semantic_ttps": len(self.r.semantic_ttps),
            "cyner": len(self.r.cyner),
            "gliner": len(self.r.gliner),
            "alias_list": len(self.r.alias_list),
            # #966: entities whose mention list hit the cap (the count itself
            # is logged; the dropped spans are not stored).
            "mentions_truncated": len(mentions_truncated),
        })

    def _stage3_ready(self) -> bool:
        """Stage 3 is enabled, ready, and allowed to receive the report (ADR-0097),
        the scope aside."""
        return self.text_decision.allowed and stage3_can_run(self.opts)

    def _stage3_can_run(self) -> bool:
        """Stage 3 will run for this report: enabled, ready, allowed to receive it
        (ADR-0097) and not made useless by the extraction scope.  Stage 2c's mode follows it."""
        return "3" not in self.scope_skips and self._stage3_ready()

    def enrich(self) -> None:
        from pipeline import stage3b_validate
        from pipeline.stage3_llm import (
            _merge_results,
            _provider_ready,
            provider_label,
        )

        # #967: the hallucination filter's removals are traced for this document.
        stage3b_validate.reset_trace()
        results: list[LLMEnrichmentResult] = []
        if "3" not in self.opts.disabled and "3" in self.scope_skips:
            # Nothing in the scope needs the model: no provider is probed, nothing is sent.
            for sid in ("3", "3d", "3f", "3e", "3doc", "3t"):
                self.record(sid, SKIPPED, SCOPE_REASON)
        elif "3" not in self.opts.disabled and not self.text_decision.allowed:
            # Refused before any call: nothing of the report reaches the provider.
            self.record("3", SKIPPED, self.text_decision.reason,
                        details={"egress": self.text_decision.record()})
            for sid in ("3d", "3f", "3e", "3doc", "3t"):
                self.record(sid, SKIPPED, "Stage 3 did not run")
        elif self.gate("3", _provider_ready,
                       f"LLM provider not ready ({provider_label()})"):
            results = self._chunks_to_llm()
            # A Stage 3 with no usable answer would only send the same provider
            # another call (#787). An off 3doc keeps its own "disabled" status:
            # _document_relations records it and makes no call.
            if self.r.ran("3") or not self._document_relations_on():
                self._document_relations(results)
            else:
                self.record("3doc", SKIPPED, "Stage 3 failed")
        else:
            for sid in ("3d", "3f", "3e", "3doc", "3t"):
                self.record(sid, SKIPPED, "Stage 3 did not run")

        # Stage 3c normalisation runs either way: it is what merges the
        # semantic TTPs and the gazetteer names into the result.
        self.r.llm_result = _merge_results(
            results,
            gazetteer_entities=self.r.gazetteer,
            semantic_ttp_entities=self.r.semantic_ttps,
            cyner_entities=self.r.cyner,
        )
        # Stage 3t (#949): verify the TYPE of every named-entity candidate with
        # a citation in the report — after the merge, on the merged candidates.
        self._verify_entity_types()

    def _entity_type_candidates(self) -> list:
        """Every named-entity candidate of the run — malware, tool, threat
        actor, campaign, whatever claimed it (gazetteer, CyNER, GLiNER, LLM) —
        deduplicated by (name, type), in a stable order (#949)."""
        from pipeline.named_entities import NAMED_LISTS
        from pipeline.stage3b_validate import TypeCandidate

        r = self.r
        if r.llm_result is None:   # enrich() always sets it
            raise RuntimeError("Stage 3t reached without a Stage 3 result")
        cands: dict[tuple[str, str], TypeCandidate] = {}
        order: list[tuple[str, str]] = []

        def add(name: str, etype: str, source: str, mitre_id: str | None = None) -> None:
            key = ((name or "").strip().lower(), etype)
            if not key[0] or key in cands:
                return
            cands[key] = TypeCandidate(name=name.strip(), entity_type=etype,
                                       source=source, mitre_id=mitre_id)
            order.append(key)

        # The Stage 2 entities first: a name the gazetteer recognized carries
        # its source and MITRE id, so the unambiguous ones are exempt (#949).
        named = {EntityType.MALWARE, EntityType.THREAT_ACTOR, EntityType.TOOL, EntityType.CAMPAIGN}
        for e in r.entities:
            if e.entity_type in named:
                add(e.value, e.entity_type.value, e.source or "ioc", e.mitre_id)
        for etype, field_name in NAMED_LISTS.items():
            for name in getattr(r.llm_result, field_name):
                add(name, etype.value, "llm")
        if r.llm_result.campaign_name:
            add(r.llm_result.campaign_name, EntityType.CAMPAIGN.value, "llm")
        for c in getattr(r.llm_result, "campaigns", ()) or ():
            if c.name:
                add(c.name, EntityType.CAMPAIGN.value, "llm")
        return [cands[k] for k in order]

    def _apply_type_verification(self, ver, candidates) -> None:
        """Apply a TypeVerification to the run: the LLM lists and `entities`
        keep only the verified (name, type) — a retyped candidate moves to the
        verified type and is recorded in `r.type_retyped` — and every held
        candidate leaves them for `llm_result.entity_review` (ADR-0082), never
        dropped silently."""
        from pipeline.named_entities import NAMED_LISTS

        r = self.r
        if r.llm_result is None:   # enrich() always sets it
            raise RuntimeError("Stage 3t reached without a Stage 3 result")
        # A candidate kept under another type than the claimed one was retyped by
        # a valid citation.  `ver.verified` says it per candidate: a held one whose
        # name is kept under another claimed type is not a retype.
        for c in candidates:
            vtype = ver.verified.get(c.key)
            if vtype is not None and vtype != c.entity_type:
                r.type_retyped.append((c.name, c.entity_type, vtype, c.source))

        # One entry per verified (name, type): two claims of a name may be
        # verified as the same type.
        kept: dict[tuple[str, str], Any] = {}
        for c in ver.kept:
            kept.setdefault(c.key, c)

        # The named lists, rebuilt from the verified candidates (whatever
        # source claimed them — with_named_entities merges the Stage 2 ones
        # into the lists at Stage 4 anyway); a held name leaves them.
        update: dict[str, Any] = {}
        for etype, field_name in NAMED_LISTS.items():
            update[field_name] = [c.name for c in kept.values() if c.entity_type == etype.value]
        campaigns = {key[0]: c for key, c in kept.items()
                     if c.entity_type == EntityType.CAMPAIGN.value}
        # The LLM's own campaign keeps the one `campaign_name` slot when it is verified.
        campaign_key = (r.llm_result.campaign_name or "").strip().lower()
        if campaign_key not in campaigns:
            campaign_key = next(iter(campaigns), "")
        shipped_campaign = campaigns.get(campaign_key)
        update["campaign_name"] = shipped_campaign.name if shipped_campaign else None
        # #977 — the campaigns list follows the same verification: a held
        # campaign leaves it (entity_review carries it), a verified one stays,
        # with the naming phrase of its original entry.
        from pipeline.stage3_llm import CampaignExtracted
        phrase_by_key = {c.name.strip().lower(): c.naming_phrase
                         for c in (r.llm_result.campaigns or [])}
        update["campaigns"] = [CampaignExtracted(name=c.name, naming_phrase=phrase_by_key.get(key))
                              for key, c in campaigns.items()]
        update["entity_review"] = [*r.llm_result.entity_review, *ver.held]
        update["entity_checks"] = [*r.llm_result.entity_checks, *ver.checks]
        r.llm_result = r.llm_result.model_copy(update=update)

        # The Stage 2 entities: a verified (name, type) stays (retyped when the
        # citation established another type), a held one leaves `entities` so
        # Stage 4 neither ships it nor re-adds it to the lists; its review row
        # comes from `entity_review`.
        named = {EntityType.MALWARE, EntityType.THREAT_ACTOR, EntityType.TOOL, EntityType.CAMPAIGN}
        new_entities: list[RawEntity] = []
        seen: set[tuple[str, str]] = set()
        for e in r.entities:
            if e.entity_type not in named:
                new_entities.append(e)
                continue
            name_key = e.value.strip().lower()
            vtype = ver.verified.get((name_key, e.entity_type.value))
            if vtype is None:
                continue    # held: entity_review carries it with its reason
            if (name_key, vtype) in seen:
                continue    # a second claim verified as the same type
            seen.add((name_key, vtype))
            new_entities.append(e if vtype == e.entity_type.value
                                else e.model_copy(update={"entity_type": EntityType(vtype)}))
        # A further verified campaign that only the LLM named has no slot: it goes
        # to `entities`, where it is stored and ledgered as a Stage 2 one is.
        for key, c in campaigns.items():
            if key != campaign_key and (key, EntityType.CAMPAIGN.value) not in seen:
                new_entities.append(RawEntity(value=c.name, entity_type=EntityType.CAMPAIGN,
                                              source=c.source))
        r.entities = new_entities

    def _verify_entity_types(self) -> None:
        """Stage 3t (#949): verify the type of every named-entity candidate
        with a citation located in the report.  One document-level pass, in
        batches (ENTITY_TYPE_VERIFY_BATCH_SIZE), behind its switch; the
        unambiguous gazetteer ATT&CK entries (one MITRE id, one type) are
        exempt — measured, not assumed.  A candidate without a valid citation
        is held for review (ADR-0082), never dropped; a provider outage holds
        every candidate it could not ask about and degrades the stage
        (ADR-0104)."""
        from pipeline import llm_stats, stage3_llm
        from pipeline.stage3_llm import _DOC_MAX_PROMPT_LENGTH, entity_type_verification_enabled
        from pipeline.stage3b_validate import unambiguous_gazetteer_keys, verify_entity_types

        if self.r.outcome("3t") is not None:
            return    # a skip loop of enrich() already recorded it (scope, egress, no provider)
        on = self.opts.switch("3t", self.opts.verify_types, entity_type_verification_enabled)
        if not on:
            self.record("3t", SKIPPED, "disabled")
            return
        if not self.r.ran("3"):
            self.record("3t", SKIPPED, "Stage 3 did not run")
            return
        if not self.text_decision.allowed:
            self.record("3t", SKIPPED, self.text_decision.reason,
                        details={"egress": self.text_decision.record()})
            return
        candidates = self._entity_type_candidates()
        if not candidates:
            self.record("3t", RAN, "nothing to verify", 0.0, candidates=0)
            return
        t0 = time.monotonic()
        before = llm_stats.snapshot()
        ver = verify_entity_types(
            self.r.text, candidates, stage3_llm._entity_type_call,
            enabled=True, max_prompt_chars=_DOC_MAX_PROMPT_LENGTH,
            exempt=unambiguous_gazetteer_keys(),
        )
        d = llm_stats.delta(before, llm_stats.snapshot())
        self._apply_type_verification(ver, candidates)
        ok = d.get("type_verification_ok", 0)
        unparsed = d.get("type_verification_unparsed", 0)
        failed = d.get("type_verification_failed", 0)
        answers = ok + unparsed + failed
        counts = dict(
            candidates=len(candidates), exempt=ver.exempt,
            verified=len(ver.kept) - ver.exempt, retyped=ver.retyped, held=len(ver.held),
            calls=d.get("provider_calls", 0), provider_failures=d.get("provider_failures", 0),
            at_ceiling=d.get("provider_at_ceiling", 0),
            prompt_tokens=d.get("provider_prompt_tokens", 0),
            completion_tokens=d.get("provider_completion_tokens", 0),
            ok=ok, unparsed=unparsed, failed=failed,
        )
        if answers == 0:
            # Every candidate was exempt: no call was needed or made.
            self.record("3t", RAN, "nothing to verify (every candidate exempt)",
                        time.monotonic() - t0, **counts)
        elif ok == 0:
            # The pass was requested and could not ask anything usable: the
            # candidates are held, not dropped, and the stage says so (ADR-0104).
            self.record("3t", DEGRADED,
                        f"no usable type-verification answer ({unparsed} unparseable, "
                        f"{failed} failed): every candidate held for review, none dropped",
                        time.monotonic() - t0, **counts)
        else:
            notes = (f"{unparsed + failed} of {answers} verification answers unusable, "
                     f"their candidates held for review" if unparsed + failed else "")
            self.record("3t", RAN, notes, time.monotonic() - t0, **counts)

    def attribute_iocs(self) -> None:
        """Stage 3i (#1144, ADR-0151): each IoC association gets the sentence, the row or the title
        that links it; what a row or a title gives is added; what nothing links is held (ADR-0082).
        Pure and without a model call, so it runs when Stage 3 did not."""
        if not self.gate("3i"):
            return
        from pipeline.ioc_attribution import attribute
        r = self.r
        if r.llm_result is None:   # enrich() always sets it
            raise RuntimeError("Stage 3i reached without a Stage 3 result")
        t0 = time.monotonic()
        found = attribute(r.text, r.entities, r.llm_result)
        r.llm_result = r.llm_result.model_copy(update={
            "ioc_associations": found.associations, "rel_review": [*r.llm_result.rel_review, *found.held]})
        self.record("3i", RAN, "", time.monotonic() - t0,
                    details={"abstentions": found.abstentions} if found.abstentions else None, **found.counts)

    def reconcile(self) -> None:
        """Stage 3r (ADR-0090): match the run's extractions to the analyst's STIX
        bundle.  Pure; an error fails the run (no silent fall back to full mode)."""
        r = self.r
        if r.document.baseline is None:
            self.record("3r", SKIPPED, "no baseline")
            return
        from pipeline.baseline_stix import reconcile
        t0 = time.monotonic()
        r.reconciliation = reconcile(r.entities, r.llm_result, r.text, r.document.baseline)
        self.record("3r", RAN, seconds=time.monotonic() - t0, **r.reconciliation.stats)
        self.hooks.baseline_reconciled(r.reconciliation)

    def apply_scope(self) -> None:
        """Remove what the extraction scope leaves out (ADR-0117), after Stage 3r and
        before the first write.  A no-op without a scope."""
        if self.scope is None:
            return
        from pipeline.extraction_scope import apply_scope
        r = self.r
        if r.llm_result is None:   # enrich() always sets it
            raise RuntimeError("the extraction scope was reached without a Stage 3 result")
        scoped = apply_scope(self.scope, r.entities, r.resolved_away, r.llm_result,
                             reconciliation=r.reconciliation, baseline_index=self.doc.baseline)
        r.entities, r.resolved_away, r.llm_result = scoped.entities, scoped.resolved_away, scoped.llm_result
        r.scope_removed, r.scope_relationships_removed = scoped.removed, scoped.relationships_removed

    def _chunks_to_llm(self) -> list[LLMEnrichmentResult]:
        from pipeline import llm_stats, stage3b_validate
        from pipeline.passages import passage_record, passage_spans
        from pipeline.stage3_llm import (
            LLMEnrichmentResult,
            enrich_chunk,
            last_chunk_answered,
            stage3_settings,
            two_pass_relations_enabled,
        )
        from pipeline.stage3d_verify import verify_enabled as rel_verify_enabled
        from pipeline.stage3e_consensus import (
            consensus_disabled_reason,
            consensus_enabled,
            consensus_provider,
            reconcile,
        )
        from pipeline.stage3f_ttp_verify import verify_enabled as ttp_verify_enabled

        r, hooks, opts = self.r, self.hooks, self.opts
        chunks, total = r.chunks, len(r.chunks)
        consensus = opts.switch("3e", opts.consensus, consensus_enabled)
        # The second provider receives the text too: a refusal turns consensus off.
        consensus_refusal = ""
        if consensus:
            second = text_egress(self.doc.tlp_level, consensus_provider())
            if not second.allowed:
                consensus, consensus_refusal = False, second.reason
        verify_rels = opts.switch("3d", opts.verify_relationships, rel_verify_enabled)
        # ADR-0117: without `attack-pattern` the selection call is not made.
        scope_off_3f = "3f" in self.scope_skips and "3f" not in opts.disabled
        verify_ttps = False if scope_off_3f else opts.switch("3f", opts.verify_ttps, ttp_verify_enabled)
        # Issue #964: chunk relationships from the per-pair closed questions
        # (steps B/C) instead of the extraction call.
        rel_mode = ("two_pass" if opts.switch("3", opts.two_pass_relations,
                                              two_pass_relations_enabled) else "free")

        known_values = {e.value.lower()
                        for e in r.gazetteer + r.cyner + r.semantic_ttps + r.gliner}
        doc_context = build_doc_context(r.gazetteer, r.cyner, r.gliner, r.semantic_ttps)
        # Names the high-precision NER stages found, so the hallucination
        # filter can skip its fuzzy scan for them.
        ner_allow_list = set(known_values)

        fingerprint = stage3_fingerprint(
            stage3_settings(consensus=consensus, verify_rels=verify_rels, verify_ttps=verify_ttps,
                            ttp_mode=opts.ttp_mode, rel_mode=rel_mode),
            {"chunks": chunks,
             "ttp_candidates": [[c.attack_id for c in cs] for cs in r.ttp_candidates],
             "entities_per_chunk": [_entities_key(e) for e in r.entities_per_chunk],
             "gazetteer": _entities_key(r.gazetteer), "cyner": _entities_key(r.cyner),
             "semantic": _entities_key(r.semantic_ttps), "doc_context": doc_context,
             "allow_list": sorted(ner_allow_list), "reference_date": r.reference_date,
             "anchor": r.anchor.model_dump(mode="json") if r.anchor is not None else None},
        )
        # ADR-0063 — built once: the folded document text places every date
        # occurrence, so two overlapping chunks count it once.
        self._document_time = DocumentTime.build(r.text, r.anchor)
        checkpoint = hooks.checkpoint
        chunk_results: dict[int, LLMEnrichmentResult] = {}
        if checkpoint is not None:
            chunk_results, saved_at = checkpoint.load(fingerprint, total)
            if chunk_results:
                logger.info(f"[Stage 3] Resuming from checkpoint — {len(chunk_results)}/{total} "
                            f"chunks already done (saved {saved_at})")

        totals = {
            "malware": sum(len(x.malware_families) for x in chunk_results.values()),
            "actors": sum(len(x.threat_actors) for x in chunk_results.values()),
            "tools": sum(len(x.tools) for x in chunk_results.values()),
            "relationships": sum(len(x.relationships) for x in chunk_results.values()),
        }

        work: list[tuple[int, str, list]] = []
        select_only: list[tuple[int, str]] = []
        # Opt-in: on AnnoCTR dev 36 of 101 chunks would cost a call for at most
        # 5 of 129 gold techniques (3.9%) found only in skipped chunks.
        select_skipped = (opts.ttp_mode == "select" and verify_ttps
                          and env_bool("TTP_SELECT_SKIPPED_CHUNKS", default=False))
        skipped = 0
        for i, (chunk, ents) in enumerate(zip(chunks, r.entities_per_chunk, strict=True), 1):
            if i in chunk_results:
                continue
            if chunk_has_signals(chunk, ents, known_values):
                work.append((i, chunk, ents))
            elif select_skipped and i - 1 < len(r.ttp_candidates) and r.ttp_candidates[i - 1]:
                # No IoC and no known name, but retrieval found behaviour in a
                # gated passage: one selection call, no extraction (ADR-0072).
                select_only.append((i, chunk))
            else:
                skipped += 1
                logger.debug(f"[Stage 3] chunk {i}/{total} — skipped (no CTI signals)")

        t0 = time.monotonic()
        stats_before = llm_stats.snapshot()
        # The stage report speaks of the whole report, not of what this process had left to do (ADR-0158).
        resumed = checkpoint.tally if checkpoint is not None and chunk_results else {}
        parallelism = max(1, min(int(ENV_NUMBER_BOUNDS["LLM_PARALLELISM"].hi),
                                 self.opts.llm_parallelism))   # ceiling #1246
        logger.info(f"[Stage 3] {len(work)} chunks → LLM ({skipped} skipped, "
                    f"{len(select_only)} technique selection only, "
                    f"{len(chunk_results)} from checkpoint, parallelism={parallelism})")
        log_lock = threading.Lock()
        doubled = int(resumed.get("doubled", 0))

        def llm_counts() -> dict[str, int]:
            """What Stage 3 counted for this report, by this run and by the ones it resumes."""
            counted = llm_stats.delta(stats_before, llm_stats.snapshot())
            for key, n in resumed.get("counts", {}).items():
                counted[key] = counted.get(key, 0) + n
            return counted

        def dropped_by_3b() -> list[dict]:
            return [*resumed.get("dropped_by_3b", []), *stage3b_validate.dropped_trace()]

        def checkpoint_tally() -> dict:
            return {"counts": llm_counts(), "dropped_by_3b": dropped_by_3b(), "doubled": doubled}

        def save_checkpoint() -> None:
            if checkpoint is not None:
                checkpoint.save(fingerprint, total, chunk_results, checkpoint_tally())

        def process(idx: int, chunk: str, ents: list) -> tuple[int, LLMEnrichmentResult, bool, str | None]:
            # The last element is None when the model's answer was read, else why it was not (#969).
            with log_lock:
                logger.info(f"[Stage 3] chunk {idx}/{total} — {len(chunk)} chars "
                            f"[elapsed {time.monotonic() - t0:.0f}s]")
            t_chunk = time.monotonic()
            cands = r.ttp_candidates[idx - 1] if idx - 1 < len(r.ttp_candidates) else []

            def call(provider: str | None = None) -> LLMEnrichmentResult:
                return enrich_chunk(
                    chunk, ents,
                    gazetteer_entities=r.gazetteer,
                    cyner_entities=r.cyner,
                    semantic_ttp_entities=r.semantic_ttps,
                    doc_context=doc_context or None,
                    ner_allow_list=ner_allow_list,
                    provider=provider,
                    verify_rels=verify_rels,
                    verify_ttps_on=verify_ttps,
                    document_time=self._document_time,
                    ttp_mode=opts.ttp_mode,
                    ttp_candidates=cands,
                    rel_mode=rel_mode,
                )

            try:
                llm_stats.reset_last_call()
                res = call()
                # Read before the consensus call, which overwrites this thread's state.
                answered = last_chunk_answered()
                failure = None if answered else (
                    "provider request failed" if llm_stats.last_call_failed() else "no usable answer")
                # Stage 3e — cross-model consensus, only on chunks that produced
                # relationships (the highest hallucination-risk output).
                second_run = False
                if answered and res.relationships and consensus:
                    second_run = True
                    # Fail open: no answer, or a second pass that breaks, is not a
                    # disagreement (#323, #1648).  The primary result was read: it stays.
                    problem = "gave no usable answer"
                    try:
                        second = call(consensus_provider())
                        agreed = reconcile(res, second) if last_chunk_answered() else None
                    except Exception as exc:
                        if _is_control_exception(exc):
                            raise
                        agreed, problem = None, f"stopped on {type(exc).__name__}"
                    if agreed is not None:
                        res = agreed
                    else:
                        llm_stats.bump("consensus_unanswered")
                        with log_lock:
                            logger.warning(f"[Stage 3e] chunk {idx}/{total} — {consensus_provider()} "
                                           f"{problem}; the primary result is kept as is")
            except Exception as exc:
                # #1236: an unexpected exception while enriching one chunk makes that
                # chunk a failed chunk (#969: second try below, then a note in
                # failed_chunks), not a failed run.  Control flow still stops the run.
                if _is_control_exception(exc):
                    raise
                with log_lock:
                    logger.exception(f"[Stage 3] chunk {idx}/{total} — {type(exc).__name__} "
                                     f"after {time.monotonic() - t_chunk:.1f}s")
                return idx, LLMEnrichmentResult(), False, f"exception: {type(exc).__name__}"
            parts = [f"{n} {label}" for n, label in (
                (len(res.malware_families), "malware"), (len(res.threat_actors), "actors"),
                (len(res.tools), "tools"), (len(res.relationships), "rels")) if n]
            with log_lock:
                if failure is None:
                    logger.info(f"[Stage 3] chunk {idx}/{total} ✓ {time.monotonic() - t_chunk:.1f}s — "
                                f"{', '.join(parts) or 'nothing extracted'}")
                else:
                    logger.warning(f"[Stage 3] chunk {idx}/{total} ✗ {time.monotonic() - t_chunk:.1f}s — "
                                   f"{failure}")
            return idx, res, second_run, failure

        def selection_only(idx: int, chunk: str) -> tuple[int, LLMEnrichmentResult, bool, str | None]:
            from pipeline.stage3_llm import select_chunk_ttps
            try:
                return idx, select_chunk_ttps(chunk, r.ttp_candidates[idx - 1]), False, None
            except Exception as exc:
                # #1236: same as in process() — a crash in one chunk is a failed chunk,
                # not a failed run; control flow is re-raised.
                if _is_control_exception(exc):
                    raise
                with log_lock:
                    logger.exception(f"[Stage 3] chunk {idx}/{total} — selection only, "
                                     f"{type(exc).__name__}")
                return idx, LLMEnrichmentResult(), False, f"exception: {type(exc).__name__}"

        # #969: a chunk whose answer was not read is not an empty result: it stays out of
        # chunk_results (so out of the checkpoint) until its second try, below.
        chunk_of = {i: (c, e) for i, c, e in work}
        select_of = dict(select_only)
        failed_work: dict[int, tuple[str, list]] = {}
        # #1236: a selection-only chunk that crashed has no extraction to retry: its
        # note goes straight to failed_chunks.
        failed_chunks: list[dict] = []
        with ThreadPoolExecutor(max_workers=parallelism) as executor:
            futures = [executor.submit(process, i, c, e) for i, c, e in work]
            futures += [executor.submit(selection_only, i, c) for i, c in select_only]
            completed = since_ckpt = 0
            try:
                for future in as_completed(futures):
                    hooks.check_timeout()
                    idx, res, second_run, failure = future.result()
                    doubled += second_run
                    completed += 1
                    if failure is None:
                        chunk_results[idx] = res
                        since_ckpt += 1
                        totals["malware"] += len(res.malware_families)
                        totals["actors"] += len(res.threat_actors)
                        totals["tools"] += len(res.tools)
                        totals["relationships"] += len(res.relationships)
                    else:
                        if idx in chunk_of:
                            failed_work[idx] = chunk_of[idx]
                        else:
                            # A selection-only chunk (#1236): no extraction to retry.
                            chunk = select_of[idx]
                            start = r.text.find(chunk[:200])
                            failed_chunks.append({"chunk": idx, "chars": len(chunk),
                                                  "start": start if start >= 0 else None,
                                                  "reason": failure})

                    if since_ckpt >= self.opts.checkpoint_every:
                        save_checkpoint()
                        since_ckpt = 0

                    hooks.progress("stage", {
                        "stage": 3, "label": "LLM enrichment",
                        "chunk": completed, "total": len(work) + len(select_only), **totals,
                    })
                    hooks.progress("partial_graph", _partial_graph(res, self.scope))
            except BaseException:
                # Leaving the with-block alone would run every chunk still queued;
                # the calls already running still finish (at most llm_parallelism).
                executor.shutdown(wait=False, cancel_futures=True)
                raise

        # The passages since the last save, before the second tries, which can be slow.  The file outlives the stage:
        # until the result is stored, a run that stops would pay for every call again (ADR-0158).
        if since_ckpt:
            save_checkpoint()

        # #969: one second try, one chunk at a time, for each chunk whose answer was not read.
        retried = recovered = 0
        provider_down = False
        for idx in sorted(failed_work):
            chunk, ents = failed_work[idx]
            if provider_down:
                # A provider that failed a request on the second try is down:
                # one-at-a-time replays, each with its own retries, would only
                # run the job into its timeout.
                start = r.text.find(chunk[:200])
                failed_chunks.append({"chunk": idx, "chars": len(chunk),
                                      "start": start if start >= 0 else None,
                                      "reason": "provider request failed (second try not made)"})
                continue
            hooks.check_timeout()
            retried += 1
            _, res, second_run, failure = process(idx, chunk, ents)
            provider_down = failure == "provider request failed"
            if failure is None:
                recovered += 1
                chunk_results[idx] = res
                doubled += second_run
                totals["malware"] += len(res.malware_families)
                totals["actors"] += len(res.threat_actors)
                totals["tools"] += len(res.tools)
                totals["relationships"] += len(res.relationships)
            else:
                start = r.text.find(chunk[:200])
                failed_chunks.append({"chunk": idx, "chars": len(chunk),
                                      "start": start if start >= 0 else None, "reason": failure})

        if recovered:
            save_checkpoint()
        # ADR-0160: the passages still missing keep the answers of the others, for a re-run of those passages only.
        if checkpoint is not None:
            if failed_chunks:
                checkpoint.keep_answers(fingerprint, total, chunk_results, checkpoint_tally())
            else:
                checkpoint.drop_answers()      # a worker that died after this point may have left some

        logger.info(f"[Stage 3] done — {len(work)} LLM calls, {skipped} skipped, "
                    f"total elapsed {time.monotonic() - t0:.0f}s")
        logger.info(f"[Stage 3] totals: {totals['malware']} malware, {totals['actors']} actors, "
                    f"{totals['tools']} tools, {totals['relationships']} relationships")
        stats_after = llm_stats.snapshot()
        d = llm_counts()
        kinds = ("extraction_ok", "extraction_empty", "extraction_invalid", "extraction_provider_failed")
        counts = dict(llm_calls=len(work), selection_only_chunks=len(select_only),
                      provider_calls=d.get("provider_calls", 0),
                      provider_failures=d.get("provider_failures", 0),
                      provider_at_ceiling=d.get("provider_at_ceiling", 0),
                      **{k: d.get(k, 0) for k in kinds},
                      skipped_chunks=skipped,
                      from_checkpoint=total - len(work) - len(select_only) - skipped,
                      failed_chunks=len(failed_chunks), retried_chunks=retried,
                      recovered_chunks=recovered,
                      provider_retries=d.get("provider_retries", 0),   # #968
                      ioc_omitted=d.get("ioc_omitted", 0),             # #970
                      campaign_keyword_fallback=d.get("campaign_keyword_fallback", 0),   # #1610
                      **totals)
        # ADR-0160: a partial re-run judges its own calls.  The failures the parent recorded for the passages it is
        # asking again are history, not a passage still missing.
        judged = llm_stats.delta(stats_before, stats_after) if checkpoint is not None and checkpoint.only_missing else d
        attempted = sum(judged.get(k, 0) for k in kinds)
        unusable = attempted - judged.get("extraction_ok", 0)
        detail = (f"{judged.get('extraction_provider_failed', 0)} failed requests, "
                  f"{judged.get('extraction_empty', 0)} empty answers, "
                  f"{judged.get('extraction_invalid', 0)} unparseable answers")
        from pipeline.stage3_llm import _pair_cap
        details = {"egress": self.text_decision.record(), "failed_chunks": failed_chunks,
                   "dropped_by_3b": dropped_by_3b()}
        # #1381: where each passage is in the report, and what became of it.  The size is Stage 1's.
        details["passages"] = passage_record(
            r.text, chunks, passage_spans(r.text, chunks, chunk_size_for(len(r.text))), chunk_results,
            failed_chunks, [chunk_skip_reason(c, e, known_values)
                            for c, e in zip(chunks, r.entities_per_chunk, strict=True)])
        # Issue #964: the two-pass pair statistics (zeros in free mode).
        details["two_pass"] = {"rel_mode": rel_mode,
                               **{k: d.get(k, 0) for k in (
                                   "pair_candidates", "pair_over_cap", "pair_chunks_capped",
                                   "pair_calls", "pair_pairs",
                                   "pair_call_ok", "pair_call_unparsed", "pair_call_failed",
                                   "pair_call_empty", "pair_verdict_not_allowed",
                                   "pair_verdict_quote_not_in_text",
                                   "pair_relations")}}
        # #940: the pairs past the cap were never asked about.  A passage read again (consensus, retry) counts again.
        asked, capped = d.get("pair_candidates", 0), d.get("pair_chunks_capped", 0)
        cap = max(0, _pair_cap())
        pairs_cut = partial_read("two_pass_pair_cap", "two-pass relations", "candidate pairs", read=asked,
                                 total=asked + d.get("pair_over_cap", 0), limit=cap, env="TWO_PASS_PAIR_CAP",
                                 note=f"TWO_PASS_PAIR_CAP={cap} per passage, {capped} passage(s) cut, "
                                      "one read again counts again")
        partial_reads = [pairs_cut.as_dict()] if pairs_cut else None
        if attempted and unusable == attempted:
            # No usable answer at all (wrong model name, server down, a model
            # that answers nothing or no JSON): the empty result is not
            # "nothing found", and must not read as such.
            last = f" — last error: {stats_after['last_error']}" if d.get("provider_failures") else ""
            self.record("3", FAILED, f"no usable LLM answer in {attempted} extraction calls: "
                        f"{detail}{last}", time.monotonic() - t0, details=details,
                        partial_reads=partial_reads, **counts)
        else:
            notes = [f"{unusable} of {attempted} extraction calls unusable: {detail}"] if unusable else []
            if failed_chunks:
                numbers = ", ".join(str(c["chunk"]) for c in failed_chunks)
                notes.append(f"{len(failed_chunks)} passage(s) not analysed by the model (chunks {numbers})")
            if counts["provider_retries"]:
                notes.append(f"{counts['provider_retries']} provider call(s) retried")
            if counts["ioc_omitted"]:
                notes.append(f"{counts['ioc_omitted']} IoC(s) not offered to the model (30 per passage)")
            if counts["campaign_keyword_fallback"]:
                # Times, not names: a second pass or a second try counts again.
                notes.append(f"a campaign name kept on one word found in the report, not the whole name, "
                             f"{counts['campaign_keyword_fallback']} time(s)")
            self.record("3", RAN, "; ".join(notes), time.monotonic() - t0, details=details,
                        partial_reads=partial_reads, **counts)
        select = opts.ttp_mode == "select"
        from pipeline.stage3f_ttp_select import definitions_error
        for sid, on, prefix in (("3d", verify_rels, "rel_verification"),
                                ("3f", verify_ttps, "ttp_selection" if select else "ttp_verification")):
            ok, unparsed, failed = (d.get(f"{prefix}_ok", 0), d.get(f"{prefix}_unparsed", 0),
                                    d.get(f"{prefix}_failed", 0))
            # Select mode only: answers cut off inside their list, whose
            # complete choices were validated (ADR-0072, amendment of 2026-10-19).
            cut = d.get("ttp_selection_truncated", 0) if sid == "3f" and select else 0
            # ...and answers the provider stopped at the selection call's
            # output ceiling, cut or not (amendment of 2026-10-20).
            ceiling = d.get("ttp_selection_at_ceiling", 0) if sid == "3f" and select else 0
            # Select mode keeps nothing it could not check (ADR-0072), nor does
            # 3d since ADR-0082, nor does 3f's verify mode.
            lost = ("their candidates sent to review, none kept" if sid == "3f" and select
                    else "those claims held for review")
            # Techniques the model proposed under an id ATT&CK does not hold (#1241).
            no_id = d.get("ttp_selection_proposals_without_id", 0) if sid == "3f" and select else 0
            extra = ({"rejected": d.get("ttp_selection_rejected", 0), "truncated": cut,
                      "at_ceiling": ceiling, "proposals_without_id": no_id}
                     if sid == "3f" and select
                     else {"held": d.get(f"{prefix}_held", 0)})
            answers = ok + cut + unparsed + failed
            notes = ([f"{unparsed + failed} of {answers} verifications unusable, {lost}"]
                     if unparsed + failed else [])
            if cut:
                notes.append(f"{cut} of {answers} selection answers cut off before their end, "
                             f"their complete choices validated and the other candidates sent to review")
            at = (f"{ceiling} of {answers} selection answers stopped at the output-token ceiling "
                  f"(TTP_SELECT_MAX_OUTPUT_TOKENS)" if ceiling else "")
            notes += [at] if at else []
            unknown = (f"{no_id} proposal(s) of the model left out, without an id the ATT&CK index holds"
                       if no_id else "")
            notes += [unknown] if unknown else []
            # #982: techniques selected without their ATT&CK definitions are degraded, not ran.
            # Only select mode reads the definitions (format_candidates); the error is
            # process-wide, so a verify-mode run must not inherit an earlier one.
            defs_error = definitions_error() if sid == "3f" and select else None
            defs_note = (f"{defs_error}: techniques were selected without their ATT&CK definitions"
                         if defs_error else "")
            if sid == "3f" and scope_off_3f:
                self.record(sid, SKIPPED, SCOPE_REASON)
            elif not on:
                self.record(sid, SKIPPED, "disabled" + (": the LLM's techniques ship unchecked"
                                                        if sid == "3f" and select else ""))
            elif answers == 0:
                # Nothing was selected, so no definition was needed (nor read).
                self.record(sid, RAN, "; ".join(filter(None, ["nothing to verify", unknown])), 0.0,
                            ok=0, unparsed=0, failed=0, **extra)
            elif ok + cut == 0:
                # A verification that never answers checked nothing — the
                # stage was requested and did nothing.
                self.record(sid, FAILED, f"no usable verification answer ({unparsed} unparseable, "
                            f"{failed} failed): " + ("every candidate sent to review" if sid == "3f"
                                                     and select else "every claim held for review"
                                                     if sid == "3d" else "every claim kept unverified")
                            + (f"; {at}" if at else ""),
                            0.0, ok=ok, unparsed=unparsed, failed=failed, **extra)
            else:
                self.record(sid, DEGRADED if defs_error else RAN,
                            "; ".join(filter(None, [*notes, defs_note])),
                            0.0, ok=ok, unparsed=unparsed, failed=failed, **extra)
        if consensus:
            unanswered = d.get("consensus_unanswered", 0)
            self.record("3e", RAN,
                        f"{unanswered} chunks without a usable second answer, kept as is" if unanswered else "",
                        0.0, chunks=doubled, unanswered=unanswered)
        else:
            # The environment asked for consensus and it was refused: say why (#998).
            refused = None if "3e" in self.opts.disabled else consensus_disabled_reason()
            self.record("3e", SKIPPED, consensus_refusal or refused or "disabled")
        # Results in chunk order; a skipped chunk contributes an empty result.
        return [chunk_results.get(i, LLMEnrichmentResult()) for i in range(1, total + 1)]

    def _document_relations_on(self) -> bool:
        """The 3doc switch: off when disabled, else the run's option, else the environment's."""
        from pipeline.stage3_llm import document_level_relations_enabled
        return self.opts.switch("3doc", self.opts.document_relations, document_level_relations_enabled)

    def _document_relations(self, results: list) -> None:
        """ADR-0057 (opt-in): one call over the whole report for relationships
        whose two facts sit in different chunks.  Its result is appended to the
        per-chunk ones, so the existing merge dedups it.  A pass without a usable
        answer is recorded as such (#1403) and leaves the chunks' results alone."""
        from pipeline.stage3_llm import (
            DOC_PROVIDER_NOT_READY,
            LLMEnrichmentResult,
            document_partial_read,
            document_pass_outcome,
            enrich_document_relations,
        )
        from pipeline.stage3d_verify import verify_enabled as rel_verify_enabled

        if not self._document_relations_on():
            self.record("3doc", SKIPPED, "disabled")
            return
        t0 = time.monotonic()
        from pipeline import stage3b_validate
        trace_from = stage3b_validate.trace_mark()     # #967: only this pass's removals below
        from pipeline.host_artifacts import has_literal_value

        known = [e for e in self.r.entities if not has_literal_value(e)]
        keys = {(e.value.lower(), e.entity_type) for e in known}
        # #966: the verbatim citation the LLM was asked for each named entity
        # (entity_quotes), so the RawEntity carries its evidence and its
        # mentions are located in the report's original text like any other's.
        from pipeline.object_mentions import MentionIndex, entity_mentions
        index = MentionIndex(self.r.text)
        quotes = {q.name.lower(): (q.evidence_text or "").strip()
                  for res in results for q in getattr(res, "entity_quotes", []) if q.name}
        for res in results:
            for name, etype in ([(n, EntityType.THREAT_ACTOR) for n in res.threat_actors]
                                + [(n, EntityType.MALWARE) for n in res.malware_families]
                                + [(n, EntityType.TOOL) for n in res.tools]):
                if (name.lower(), etype) not in keys:
                    _quote = quotes.get(name.lower()) or None
                    _e = RawEntity(value=name, entity_type=etype, source="llm",
                                   evidence_text=_quote)
                    _e.mentions = entity_mentions(self.r.text, name, entity_type=etype.value,
                                                  quote=_quote, index=index)
                    known.append(_e)
                    keys.add((name.lower(), etype))
        logger.info(f"[Stage 3 doc-relations] {len(known)} known entities, "
                    f"{len(self.r.text)} chars of report text")
        crash = ""
        try:
            doc_result = enrich_document_relations(
                self.r.text, known,
                document_time=getattr(self, "_document_time", None)
                or DocumentTime.build(self.r.text, self.r.anchor),
                # The same 3d switch the chunks got — it used to read the
                # environment only, ignoring a run that asked for 3d.
                verify_rels=self.opts.switch("3d", self.opts.verify_relationships, rel_verify_enabled))
        except Exception as exc:
            # As for a chunk (#1236): the passages already read are worth keeping.
            if _is_control_exception(exc):
                raise
            logger.exception(f"[Stage 3 doc-relations] {type(exc).__name__}")
            doc_result, crash = LLMEnrichmentResult(), type(exc).__name__
        logger.info(f"[Stage 3 doc-relations] {len(doc_result.relationships)} relationships found")
        results.append(doc_result)
        # #940: the LLM_DOC_MAX_PROMPT_LENGTH cut of the whole report, when it cut.
        doc_cut = document_partial_read()
        outcome = None if crash else document_pass_outcome()
        status, reason = RAN, outcome.reason if outcome else ""
        details: dict[str, Any] = {"dropped_by_3b": stage3b_validate.dropped_trace(since=trace_from)}
        if crash:
            status, reason, details["outcome"] = FAILED, f"exception: {crash}", "exception"
        elif outcome is None:   # an exit that sets none must not read as a search that ran
            status, reason = FAILED, "the pass did not record its outcome"
        else:
            details |= {"outcome": outcome.kind, "answer_cut": outcome.answer_cut}
            if outcome.kind == DOC_PROVIDER_NOT_READY:
                status = SKIPPED
            elif outcome.made_a_call and not outcome.answered:
                status = FAILED
        if status == FAILED:
            reason += ": relationships between distant passages were not looked for, those of each passage are kept"
        self.record("3doc", status, reason, time.monotonic() - t0, details=details,
                    # Without an answer, no part of the report was read.
                    partial_reads=[doc_cut.as_dict()] if doc_cut and status == RAN else None,
                    relationships=len(doc_result.relationships),
                    proposed=outcome.proposed if outcome else 0)

    def map_to_stix(self) -> None:
        from pipeline.stage2f_cve_enrichment import enrichment_enabled
        from pipeline.stage4_stix_mapping import verify_ioc_coverage

        if not self.gate("4"):
            for sid in ("2f", "4b", "4c", "5"):
                self.record(sid, SKIPPED, "Stage 4 did not run")
            return
        # #995: without its warning lists the bundle would publish the benign values
        # as Indicators, so an unreadable list stops the run before the bundle is built.
        from pipeline import benign
        benign_error = benign.load_error() if benign.enabled() else None
        if benign_error is not None:
            self.record("4", FAILED, f"benign warning lists unreadable: {benign_error}")
            raise StageRequired(self.r.stages[-1])   # the outcome just recorded
        r = self.r
        r.policy = self.hooks.policy()
        self.hooks.policy_used(r.policy)

        cve_meta: dict = {}
        if self.gate("2f"):
            t0 = time.monotonic()
            cve_count = sum(1 for e in r.entities if e.entity_type == EntityType.CVE)
            try:
                cve_meta = lookup_cves(r.entities)
                self.record("2f", RAN, "" if enrichment_enabled() else "cache only (CVE_ENRICHMENT off)",
                            time.monotonic() - t0, cves=cve_count, described=len(cve_meta))
            except Exception as exc:
                # The cache lives in the job store; the CLI runs without one.
                # A CVE without a description is still a CVE.
                self.record("2f", FAILED, f"CVE cache unavailable: {exc}", time.monotonic() - t0)

        t0 = time.monotonic()
        source_hash, source_bytes = load_file_bytes(self.doc.file_path)
        if r.llm_result is None:   # enrich() always sets it
            raise RuntimeError("Stage 4 reached without a Stage 3 result")
        from pipeline.baseline_stix import MATCHED, BaselineBuild
        from pipeline.bundle_ledger import MappingLedger
        from pipeline.mitre_db import revoked_error
        from pipeline.named_entities import with_named_entities
        from pipeline.object_aliases import DENIED, withheld_mapping
        from pipeline.overrides import denied_keys, without_denied_listed
        from pipeline.stage4b_graph_completion import HELD_FOR_REVIEW, RefusedRelationship, attack_pairs_error
        ledger = MappingLedger()
        # Enrich mode (ADR-0090 lot 4): the baseline is merged into Stage 4's
        # output.  Nothing is rejected at run time, so no exclusion; the rows
        # Stage 3r found in the text join the run's entities, as a finalize
        # builds them from the stored rows.
        build = None
        entities = r.entities
        if self.doc.baseline is not None:
            build = BaselineBuild(index=self.doc.baseline, objects=self.doc.baseline_objects or {})
            r.baseline_build = build
            if r.reconciliation is not None:
                entities = r.entities + r.reconciliation.in_text_entities()
        # What Stage 3d could not decide, or Stage 3i found no evidence of, does not ship, and graph completion
        # may not add it back (ADR-0013, amendment 2026-10-26), as finalize
        # refuses the job store's held rows.
        held = [RefusedRelationship(h.source_value, h.relationship_type, h.target_value, HELD_FOR_REVIEW)
                for h in r.llm_result.rel_review]
        # Stage 4 maps malware / actors / tools from the LLM's lists; the
        # gazetteer's and NER's names join them here, as the worker's
        # finalisation already did from the job store — the CLI dropped them
        # (audit B 8.1.2).  A name typed several ways keeps its best-ranked
        # source's type (ADR-0092): the types left out are recorded in the
        # ledger, and their raw entities do not reach Stage 4.  The types Stage 2
        # already resolved away (`r.resolved_away`, #397) are recorded too, while
        # the bundle is built from `entities` alone, as before.  A name the
        # analyst's baseline holds under a type is the analyst's, as its row's
        # origin `baseline_stix` says on a finalize.  `r.llm_result` itself is
        # left as Stage 3 made it.  The analyst's deny rows (ADR-0052) come off
        # the LLM's lists here, as the worker's `_save_entities` takes them off
        # the stored rows: the same names are dropped on both paths, and each
        # one is recorded in the ledger as `dropped / denied`.
        rec = r.reconciliation
        llm_kept, denied = without_denied_listed(r.llm_result)
        named = with_named_entities(
            llm_kept, entities,
            baseline_holds=None if rec is None else lambda t, v: rec.entity(t, v)[0] == MATCHED,
            resolved_away=r.resolved_away,
        )
        named.record(ledger)
        for name, etype in denied:
            ledger.entity(name, etype, "dropped", reason="denied")
        # #949 — Stage 3t held every named-entity candidate it could not type
        # with a citation located in the report: one ledger entry each, with
        # its reason (the worker stores it pending with held_reason, ADR-0082).
        # A retyped candidate leaves its claimed type here, with the verified one.
        for h in r.llm_result.entity_review:
            ledger.entity(h.name, h.entity_type, "held", reason=h.reason,
                          source=h.source, quote=h.quote)
        for value, claimed, verified, source in r.type_retyped:
            ledger.entity(value, claimed, "dropped", reason="type_retyped",
                          verified_type=verified, source=source)
        ledger.type_checks.extend(c.model_dump() for c in r.llm_result.entity_checks)
        # The names that do not ship keep no alias (#975): the ones Stage 3t held, and every
        # active deny row, whether the LLM returned the name or only the text holds it (the
        # deny list is read whole, not only the names it met above).  Complete, never None.
        withheld_names = withheld_mapping([
            *((h.name, HELD_FOR_REVIEW) for h in r.llm_result.entity_review),
            *((name, DENIED) for name, _etype in denied_keys()),
        ])
        from pipeline import llm_stats
        ld_before = llm_stats.snapshot()   # for the 4c record (#998)
        indicators = self.scope is None or "indicator" in self.scope
        from pipeline.generic_relations import GenericReview
        decided = self.hooks.decided_relationships()

        def is_decided(rel: Any) -> bool:
            triple = (rel.source_value, rel.relationship_type, rel.target_value)
            return triple in decided or (rec is not None and rec.relation(*triple)[0] == MATCHED)

        generic = GenericReview(decided=frozenset(
            i for i, rel in enumerate(named.llm_result.relationships) if is_decided(rel)))
        r.bundle = build_bundle(
            [e for e in entities if named.keeps(e)], named.llm_result,
            report_name=self.doc.report_name,
            report_text=r.text,
            original_filename=self.doc.name,
            source_hash=source_hash,
            source_bytes=source_bytes,
            policy=r.policy,
            tlp_level=self.doc.tlp_level,
            pap_level=self.doc.pap_level,
            cve_metadata=cve_meta,
            graph_completion="4b" not in self.opts.disabled,
            long_distance="4c" not in self.opts.disabled and "4c" not in self.scope_skips,
            ledger=ledger,
            document_anchor=r.anchor,
            baseline=build,
            refused_relationships=held,
            indicators=indicators,
            withheld_entity_names=withheld_names,
            generic_review=generic,
            report_source=self.doc.report_source,
        )
        if generic.held:
            self._hold_generic(generic.held)
        r.ledger = ledger.to_dict()
        n_objects = len(list(r.bundle.objects))
        logger.info(f"[Stage 4] STIX mapping complete — {n_objects} objects")

        # Every regex/defang-extracted IoC must have become an SCO + Indicator.
        cov = verify_ioc_coverage(r.entities, r.bundle, report_text=r.text, indicators=indicators)
        r.ioc_coverage = cov
        if cov["benign"]:
            logger.info(f"[Stage 4] {len(cov['benign'])} IoCs shipped as observables without an "
                        "Indicator: named without being accused (reference links, popular "
                        "domains, non-routable addresses)")
        if cov.get("held_by_role"):
            logger.info(f"[Stage 4] {len(cov['held_by_role'])} IoCs held back from an Indicator "
                        "by their role in the report (#958): victim, sinkholed, reference, "
                        "legitimate abused")
        if cov["ok"]:
            logger.info(f"[Stage 4] IoC coverage OK — all {cov['total_iocs']} regex/defang "
                        f"IoCs have a STIX observable, and an Indicator unless benign")
        else:
            logger.warning(f"[Stage 4] IoC coverage gaps — "
                           f"{len(cov['missing_indicator'])}/{cov['total_iocs']} IoCs without an "
                           f"Indicator, {len(cov['missing_sco'])} without an SCO")
            for m in cov["missing_indicator"][:10]:
                logger.warning(f"    no indicator: [{m['type']}] {m['value']}")

        # Read back off the Report SDO, so the progress channel consumes the
        # same record that ships inside the bundle (ADR-0026).
        r.synthesis = synthesis_stats(r.bundle)
        pin = (r.synthesis or {}).get("pin") or {}
        if pin.get("rules"):
            logger.info("[Stage 4] policy pins — %d of %d candidate edges emitted across "
                        "%d rules (budget %d, mode %s)",
                        pin.get("total_emitted", 0), pin.get("total_candidates", 0),
                        len(pin["rules"]), pin.get("budget", 0), pin.get("mode", ""))
        # #995: revoked ids that could not be replaced stay in the bundle: degraded, said.
        revoked_problem = revoked_error()
        scope_details = None if self.scope is None else {"extraction_scope": {
            "types": sorted(self.scope), "removed": dict(sorted(r.scope_removed.items())),
            "relationships_removed": r.scope_relationships_removed}}
        self.record("4", DEGRADED if revoked_problem else RAN,
                    f"revoked ATT&CK ids not replaced: {revoked_problem}" if revoked_problem else "",
                    time.monotonic() - t0, details=scope_details, objects=n_objects,
                    iocs=cov["total_iocs"], with_indicator=cov["with_indicator"])
        comp = (r.synthesis or {}).get("completion") or {}
        if "4b" in self.opts.disabled:
            self.record("4b", SKIPPED, "disabled")
        else:
            # #995: without the ATT&CK reference pairs, 4b ran and added no reference edge.
            pairs_problem = attack_pairs_error()
            self.record("4b", DEGRADED if pairs_problem else RAN,
                        f"ATT&CK reference pairs unreadable, no reference edge added: {pairs_problem}"
                        if pairs_problem else "", 0.0,
                        aliases_merged=comp.get("aliases_merged", 0),
                        reference_added=comp.get("reference_added", 0),
                        reference_withheld=comp.get("reference_withheld", 0),
                        transitive_added=comp.get("transitive_added", 0))
        ld_policy = ((r.policy or {}).get("completion") or {}).get("long_distance")
        if "4c" in self.opts.disabled:
            self.record("4c", SKIPPED, "disabled")
        elif "4c" in self.scope_skips:
            self.record("4c", SKIPPED, SCOPE_REASON)
        elif not ld_policy:
            self.record("4c", SKIPPED, "not enabled by the relationship policy")
        elif not self.text_decision.allowed:
            self.record("4c", SKIPPED, self.text_decision.reason)
        else:
            # Read per answer during build_bundle (#998): an unreadable answer is not "no link".
            # llm_stats is process-wide; the worker runs one job per subprocess, so the
            # delta is this job's.  A caller running jobs concurrently in one process
            # (none does) would mix them.
            ld = llm_stats.delta(ld_before, llm_stats.snapshot())
            unparsed, answered = ld.get("long_distance_unparsed", 0), ld.get("long_distance_answered", 0)
            unanswered = ld.get("long_distance_unanswered", 0)     # failed request or empty answer
            asked = unparsed + answered + unanswered
            notes = [f"{unparsed} of {asked} answers unreadable, read as no link" if unparsed else "",
                     f"{unanswered} of {asked} questions got no answer" if unanswered else ""]
            self.record("4c", DEGRADED if asked and answered == 0 else RAN,
                        "; ".join(filter(None, notes)),
                        0.0, long_distance_added=comp.get("long_distance_added", 0),
                        long_distance_answered=answered, long_distance_unparsed=unparsed,
                        long_distance_unanswered=unanswered)
        self.hooks.progress("stage", {
            "stage": 4, "label": "STIX mapping", "objects": n_objects,
            "ioc_coverage": {"total": cov["total_iocs"],
                             "with_indicator": cov["with_indicator"], "benign": len(cov["benign"]),
                             "held_by_role": len(cov.get("held_by_role", [])),
                             "ok": cov["ok"]},
            "synthesis": r.synthesis,
        })

    def _hold_generic(self, held: dict[int, str]) -> None:
        """Move the relationships Stage 4 held (position -> reason) to `rel_review`: what the
        run reports, stores and evaluates is what the bundle holds."""
        from pipeline.stage3_llm import RelationshipReview
        r = self.r
        if r.llm_result is None:
            return
        rels = r.llm_result.relationships
        r.generic_held = [RelationshipReview(**rels[i].model_dump(), reason=reason) for i, reason in held.items()]
        r.llm_result = r.llm_result.model_copy(update={
            "relationships": [rel for i, rel in enumerate(rels) if i not in held],
            "rel_review": [*r.llm_result.rel_review, *r.generic_held]})
        logger.info(f"[Stage 4] {len(held)} generic related-to relationships held for review")

    def validate(self) -> None:
        if self.r.bundle is None:
            return   # Stage 4 already recorded Stage 5 as skipped
        if not self.gate("5"):
            return
        if not self.doc.output_path:
            self.record("5", SKIPPED, "no output path")
            return
        from pipeline.stage5_validation import validate_and_export

        t0 = time.monotonic()
        Path(self.doc.output_path).parent.mkdir(parents=True, exist_ok=True)
        build = self.r.baseline_build
        if build is None:
            result = validate_and_export(self.r.bundle, self.doc.output_path)
        else:
            result = validate_and_export(self.r.bundle, self.doc.output_path,
                                         verbatim=build.verbatim, trusted=build.trusted)
        self.r.valid, self.r.validation = result.ok, result.status
        self.r.validation_errors = result.errors
        logger.info(f"[Stage 5] Validation complete — {result.status}, "
                    f"{len(result.warnings)} warning(s)")
        reason = {"invalid": "bundle failed schema validation",
                  "unverified": "JSON schemas missing: not schema-validated"}.get(result.status, "")
        self.record("5", RAN, reason, time.monotonic() - t0, valid=int(result.ok),
                    unverified=int(result.status == "unverified"), warnings=len(result.warnings))
        self.hooks.progress("stage", {"stage": 5, "label": "Validation", "valid": result.ok,
                                      "validation": result.status})


def _partial_graph(res, types: frozenset[str] | None = None) -> dict:
    """What one chunk found, streamed so the graph draws as it fills.  Preview
    only: these nodes carry no evidence and never reach the bundle.  Under an
    extraction scope (ADR-0117) only the nodes of its types are drawn, no
    "unknown" end, and the links between two drawn nodes."""
    nodes: list[dict] = []
    nodes += [{"id": a, "type": "threat_actor", "name": a} for a in res.threat_actors]
    nodes += [{"id": m, "type": "malware", "name": m} for m in res.malware_families]
    nodes += [{"id": t, "type": "tool", "name": t} for t in res.tools]
    nodes += [{"id": t.technique_name, "type": "ttp", "name": t.technique_name} for t in res.ttps]
    for rel in res.relationships:
        # An endpoint may not have been extracted as an entity of its own.
        nodes.append({"id": rel.source_value, "type": "unknown", "name": rel.source_value})
        nodes.append({"id": rel.target_value, "type": "unknown", "name": rel.target_value})
    links = [{"source": x.source_value, "target": x.target_value, "type": x.relationship_type}
             for x in res.relationships]
    if types is not None:
        stix = {"threat_actor": "threat-actor", "malware": "malware", "tool": "tool", "ttp": "attack-pattern"}
        nodes = [n for n in nodes if stix.get(n["type"]) in types]
        drawn = {n["id"] for n in nodes}
        links = [x for x in links if x["source"] in drawn and x["target"] in drawn]
    return {"nodes": nodes, "links": links}


def run_document(document: Document, options: RunOptions | None = None,
                 hooks: Hooks | None = None) -> RunResult:
    """Run Stages 1 → 5 on one document.  See the module docstring."""
    run = _Run(document, options or RunOptions.from_env(), hooks or Hooks())
    # Stage 3's module loads .env, where ATTACK_RELEASE may be set: imported
    # first, the release fixed here is the one every stage reads.
    from pipeline import stage3_llm  # noqa: F401
    attack_data.current()      # an unknown ATTACK_RELEASE stops the run before any stage (ADR-0087)
    run.ingest()
    run.hooks.check_timeout()
    run.extract()
    run.hooks.check_timeout()
    run.enrich()
    if run.r.llm_result is None:   # enrich() always sets it
        raise RuntimeError("Stage 3 left no result")
    run.attribute_iocs()
    run.reconcile()
    run.apply_scope()
    run.hooks.type_conflicts_resolved(run.r.resolved_away)
    run.hooks.extraction_ready(run.r.entities, run.r.llm_result, run.r.text)
    run.map_to_stix()
    run.validate()
    return run.r
