"""Response models of api/routes/jobs.py.

The bundle, the ledger's per-object `origin` extras and the intake's report
fields are read through `Response` (extra="allow"): a key a model does not
declare is still returned unchanged.  The routes that serve a model with
optional keys (`get_job`, `get_bundle_ledger`) exclude the unset ones, so a
key absent from the stored data is absent from the response, as it was.
"""
from typing import Literal

from pydantic import Field, JsonValue

from api.response_models import Response as ApiResponse

# Every status a job row holds: the values the code writes to `jobs.status` (set_job_status, _finalize_job,
# the queue loop and the worker, the cancel route). The metrics route emits one series per value
# (api/routes/metrics.py).
JobStatus = Literal["uploaded", "queued", "processing", "for_review", "reviewing", "completed", "failed",
                    "cancelled"]


class ExtractionScope(ApiResponse):
    """The STIX types a report extracts (ADR-0117), as chosen when it was imported."""

    preset: str = Field(description="iocs, technical, threat-profile or custom.")
    types: list[str] = Field(description="The STIX types, sorted.")


_SCOPE_DESCRIPTION = "The STIX types the report extracts (ADR-0117); null = every type."


JobPriority = Literal["low", "normal", "high"]
_PRIORITY_DESCRIPTION = "The job's place in the queue (#683): low, normal or high."


class PriorityResult(ApiResponse):
    """PUT /api/jobs/{id}/priority."""

    job_id: str
    priority: JobPriority


class ReportSource(ApiResponse):
    """GET and PUT /api/jobs/{id}/source-info (#978): what the Report of the bundle says about its source.
    Each value is null when nobody stated it."""

    publisher: str | None = Field(description="The publisher of the source document: the page's og:site_name, "
                                              "or the analyst's own value.")
    url: str | None = Field(description="The address the source document was read from. A value for the "
                                        "Report, not a link: the review page does not make it one.")
    reliability: Literal["A", "B", "C", "D", "E", "F"] | None = Field(
        description="The reliability the analyst gives the source, on OpenCTI's A to F scale.")
    origin: Literal["page", "analyst"] | None = Field(
        description="Who set the values: the captured page (page), or the analyst (analyst).")


class JobSummary(ApiResponse):
    """One entry of GET /api/jobs."""

    id: str
    original_filename: str
    status: JobStatus = Field(description="uploaded, queued, processing, for_review, reviewing, completed, failed "
                                         "or cancelled.")
    tlp_level: str | None
    pap_level: str | None
    pipeline_mode: str = Field(description="full, or enrich when the job was created from a baseline (ADR-0090).")
    extraction_scope: ExtractionScope | None = Field(description=_SCOPE_DESCRIPTION)
    created_at: str
    updated_at: str
    # #1361: the same counters GET /api/jobs/{id} returns — the number of rows of the
    # report, 0 when it has none, never null.  Declared so the list schema and the
    # versioned contract carry them, not only the detail's.
    entity_count: int
    relationship_count: int
    priority: JobPriority = Field(default="normal", description=_PRIORITY_DESCRIPTION)


class ExcludedObject(ApiResponse):
    """A baseline object the intake left out, and why."""

    id: str
    type: str
    reason: str
    detail: str


class BaselineReport(ApiResponse):
    """A Report of the baseline bundle, as the intake lists it."""

    id: str
    name: str
    published: str | None
    refs: int = Field(description="How many object references the report holds.")


class BaselineIntake(ApiResponse):
    """What the intake made of a baseline: `Intake` of pipeline/baseline_stix.py,
    stored as job_baselines.intake_json."""

    sha256: str
    bundle_id: str
    counts: dict[str, int] = Field(description="Objects imported, by STIX type; plus out_of_scope and dangling_refs.")
    excluded: list[ExcludedObject]
    warnings: list[str]
    reports: list[BaselineReport]
    scope_report_id: str | None
    needs_report_choice: bool
    min_tlp: str | None
    min_pap: str | None
    excluded_total: int | None = Field(
        default=None, description="Set by the route: how many objects were excluded, before the list is cut.")


class EnrichmentSummary(ApiResponse):
    """The enrich-mode part of GET /api/jobs/{id}."""

    intake: BaselineIntake | None
    validated: bool = Field(description="Whether the worker has checked the baseline against the JSON schemas.")
    counts: dict[str, dict[str, int]] = Field(
        description="Per table (entities, relationships): the number of rows by enrichment_status. "
                    "Empty until Stage 3r writes them.")


class StageRecord(ApiResponse):
    """One entry of the stage report the worker stores (ADR-0059): what a stage did.
    Stored values pass through; `label` is added from the stage id."""

    stage: JsonValue = None
    label: JsonValue = Field(default=None, description="The stage's name, from its id.")
    status: JsonValue = Field(default=None, description="ran, skipped, failed or degraded. degraded: the stage ran "
                                                       "and its output is usable, but incomplete; reason says why.")
    reason: JsonValue = Field(default=None, description="Why a stage was skipped or failed.")
    egress: JsonValue = Field(
        default=None, description="Present when the stage sends the report out (ADR-0097): "
                                  "tlp, provider, host, local and allowed.")
    partial_reads: JsonValue = Field(
        default=None, description="Present when a bound made this stage read the document only in part "
                                  "(#940, ADR-0110): one entry per bound that cut, with bound, label, unit, "
                                  "read, total, limit, env and a readable message.")
    language: JsonValue = Field(
        default=None, description="Stage 1 only (#685): the report's language (a code, `mixed` or `unknown`), "
                                  "confidence, method, shares per language, other_passages (offsets of the report's "
                                  "text), warnings to show and notes that are not.")


class JobDetail(ApiResponse):
    """GET /api/jobs/{id}.  `enrichment` is present only in enrich mode; `stages` only when
    the worker stored a stage report, and `run_config` (the same record without the stage
    report: the allow-listed env, the manifest, the stage availability — ADR-0094 item 13)
    only when the worker stored a run config."""

    id: str
    original_filename: str
    status: JobStatus
    report_text: str | None
    tlp_level: str | None
    pap_level: str | None
    created_at: str
    updated_at: str
    pipeline_mode: str
    extraction_scope: ExtractionScope | None = Field(description=_SCOPE_DESCRIPTION)
    entity_count: int
    relationship_count: int
    priority: JobPriority = Field(default="normal", description=_PRIORITY_DESCRIPTION)
    enrichment: EnrichmentSummary | None = None
    stages: list[StageRecord] | None = None
    run_config: JsonValue | None = None
    parent_job_id: str | None = Field(
        default=None,
        description="The job this one re-runs (POST /api/jobs/{id}/rerun, #690); null for an original import.")
    run_label: str | None = Field(default=None, description="The label of this rerun; null when none was given.")
    run_config_overrides: JsonValue | None = Field(
        default=None,
        description="The allow-listed run_config_overrides the rerun applied (api/run_config_overrides.py); "
                    "null when it changed nothing.")


class StatusResult(ApiResponse):
    """PATCH /api/jobs/{id}: the status that was set."""

    status: Literal["for_review", "reviewing", "completed", "failed"]


class FinalizeResult(ApiResponse):
    """POST /api/jobs/{id}/finalize?sync=1 — the rebuild ran in the request."""

    status: JobStatus = Field(description="The job's status after the rebuild.")
    bundle_size: int = Field(description="The length of the rebuilt bundle JSON.")
    validation: str = Field(description="validated, unverified (JSON schemas missing), unknown, or the stored verdict.")
    export_mode: str = Field(description="The export mode of the rebuilt bundle (ADR-0111): all, reviewed_only or "
                                         "human_only.")


class FinalizeAccepted(ApiResponse):
    """POST /api/jobs/{id}/finalize answered 202: the rebuild is queued in `rebuild_jobs`,
    a worker runs it (#1063) — the request did not wait for it."""

    status: JobStatus = Field(description="The job's status when the rebuild was queued.")
    review_revision: int = Field(description="The job's review_revision: every write to its entity and "
                                            "relationship rows bumps it (ADR-0086).")
    bundle_review_revision: int | None = Field(description="The review_revision the stored bundle was built at; "
                                                             "null when no bundle is stored yet.")
    bundle_stale: bool = Field(description="True when the stored bundle is not built from the current rows "
                                          "(review_revision differs from bundle_review_revision) or a rebuild is "
                                          "pending, running or failed — poll GET /bundle/status or wait for the "
                                          "bundle_ready SSE event.")


class BundleStatus(ApiResponse):
    """GET /api/jobs/{id}/bundle/status (#1063): is the stored bundle the one the current rows build?"""

    review_revision: int = Field(description="The job's review_revision now (ADR-0086).")
    bundle_review_revision: int | None = Field(description="The review_revision the stored bundle was built at; "
                                                             "null when no bundle is stored yet.")
    bundle_stale: bool = Field(description="review_revision differs from bundle_review_revision, or a rebuild "
                                          "is pending, running or failed in rebuild_jobs.")


class DeleteResult(ApiResponse):
    """DELETE /api/jobs/{id}."""

    deleted: str = Field(description="The id of the deleted job.")
    files_pending: int | None = Field(
        default=None,
        description="Present only when files of the deleted job are still on disk after the DELETE: how many. "
                    "They are retried at start-up, on each retention sweep and by a DELETE of the same id.",
    )


class CancelResult(ApiResponse):
    """POST /api/jobs/{id}/cancel answered 200 (#1150): a queued or processing job was
    cancelled — its run stops, the source document is kept, and the job can be run
    again (POST /api/jobs/{id}/rerun)."""

    job_id: str = Field(description="The id of the cancelled job.")
    status: Literal["cancelled"] = Field(description="Always 'cancelled': the job's status when the answer "
                                                     "was written.")


# The ledger is stored inside each bundle, written by every release since
# ADR-0061, and its keys and value shapes changed across ADRs (a `changes`
# entry became an object with from/to/kind/reason).  Every value is any JSON
# value and every key optional, so a GET returns an older ledger as stored.

class LedgerObject(ApiResponse):
    """Why one object or edge of the bundle exists.  `origin` is always present; the other
    keys depend on the origin (status, upsert, changes, ...) and pass through unchanged."""

    origin: JsonValue = None


class LedgerEntity(ApiResponse):
    """What Stage 4 did with one entity row."""

    value: JsonValue = None
    entity_type: JsonValue = None
    outcome: JsonValue = Field(default=None, description="emitted, merged or dropped.")
    stix_id: JsonValue = None
    stix_type: JsonValue = None
    stix_name: JsonValue = None
    reason: JsonValue = None


class LedgerRelationship(ApiResponse):
    """What Stage 4 did with one relationship row."""

    source_value: JsonValue = None
    relationship_type: JsonValue = None
    target_value: JsonValue = None
    outcome: JsonValue = Field(default=None, description="emitted, merged or dropped.")
    changes: JsonValue = Field(
        default=None,
        description="What the mapping rewrote: objects with from, to, kind and reason "
                    "(older ledgers: property names).",
    )
    stix_id: JsonValue = None
    final_type: JsonValue = None
    source_ref: JsonValue = None
    target_ref: JsonValue = None
    reason: JsonValue = None
    merged_with: JsonValue = None


class LedgerRemoved(ApiResponse):
    """An object or edge that is not shipped, and why."""

    stix_id: JsonValue = None
    kind: JsonValue = Field(default=None, description="object or relationship.")
    reason: JsonValue = None
    replaced_by: JsonValue = None
    name: JsonValue = None


class LedgerTypeCheck(ApiResponse):
    """A named entity whose type was checked against the report and kept (Stage 3t, #949)."""

    name: JsonValue = None
    claimed_type: JsonValue = None
    entity_type: JsonValue = Field(default=None, description="The type it ships under.")
    source: JsonValue = None
    quote: JsonValue = Field(default=None, description="The report's sentence that establishes the type.")


class LedgerRefused(ApiResponse):
    """An edge Stage 4 would have built and did not, because its triple was rejected or held."""

    source_ref: JsonValue = None
    relationship_type: JsonValue = None
    target_ref: JsonValue = None
    origin: JsonValue = None
    reason: JsonValue = None


class ReviewCounts(ApiResponse):
    """Row counts per review state, of one table (entities or relationships)."""

    accepted: int = Field(description="accepted = 1: ships in the modes all and reviewed_only; in human_only "
                                      "only when an analyst accepted it.")
    rejected: int = Field(description="accepted = 0: ships in neither.")
    pending: int = Field(description="accepted IS NULL, not held: ships only in mode all — the unreviewed ones.")
    held: int = Field(description="accepted IS NULL with a held_reason (ADR-0082): ships in neither until accepted.")


class BundleMeta(ApiResponse):
    """GET /api/jobs/{id}/bundle/meta (ADR-0111, #929/#930): what the download will
    carry, before the analyst chooses an export."""

    validation: str = Field(description="The stored bundle's Stage 5 verdict: validated, unverified, "
                                        "unknown (no verdict stored) or invalid (not served: 409 on the bundle route).")
    export_mode: str = Field(description="The stored bundle's export mode: all, reviewed_only or human_only.")
    counts: dict[str, ReviewCounts] = Field(description="Per-state row counts, keyed 'entities' and 'relationships'.")
    unreviewed: dict[str, int] = Field(description="Rows that ship in mode all but not in reviewed_only "
                                                 "(the pending ones), per table.")
    signed_export: bool | None = Field(None, description="True when a signing key is configured: GET "
                                       "/bundle/signed answers (#692). Absent otherwise.")


class BundleLintFinding(ApiResponse):
    """One consistency finding of GET /bundle/lint (#963): its rule (L01-L09), severity,
    message and the ids of the objects it names (each cut past 256 characters)."""
    rule: str
    severity: Literal["warning", "info"]
    message: str
    object_ids: list[str]


class BundleLint(ApiResponse):
    """Informative consistency checks on the stored bundle."""

    findings: list[BundleLintFinding]
    counts: dict[str, int] = Field(description="Exact finding count by rule, including omitted findings.")
    truncated: dict[str, bool] = Field(description="Whether each rule had more findings than returned.")
    not_evaluated: dict[str, str] = Field(description="Rules that could not run, with their reasons.")
    skipped_objects: int
    unparsable_dates: int
    bundle_error: str | None = Field(
        default=None, description="Why the bundle could not be checked, if unreadable.",
    )


class UnlinkedMalware(ApiResponse):
    """GET /api/jobs/{id}/review/unlinked-malware (#1394): the malware rows no relationship of the stored
    bundle cites, or `suspended` with the reason that signal is not reliable (`entity_ids` then empty)."""

    status: Literal["ok", "suspended"]
    reason: str | None = Field(description="Why the answer is suspended, a stable code; null when ok.")
    entity_ids: list[str] = Field(description="Ids of the malware rows not rejected that no relationship cites.")


class BundleLedger(ApiResponse):
    """GET /api/jobs/{id}/bundle/ledger (ADR-0061, pipeline/bundle_ledger.py).  Every key is
    optional: the route returns the stored ledger as it was written, and `refused` is
    present only when something was refused."""

    version: JsonValue = None
    objects: dict[str, LedgerObject] | JsonValue = None
    entities: list[LedgerEntity] | JsonValue = None
    relationships: list[LedgerRelationship] | JsonValue = None
    removed: list[LedgerRemoved] | JsonValue = None
    refused: list[LedgerRefused] | JsonValue = None
    type_checks: list[LedgerTypeCheck] | JsonValue = None


class StageVolume(ApiResponse):
    """One stage's funnel row (ADR-0109, pipeline/funnel.py): what the stage put out
    and what it removed, by reason, computed from the stored stage report and the
    mapping ledger."""

    stage: JsonValue = None
    label: JsonValue = None
    status: JsonValue = Field(default=None, description="ran, skipped, failed or degraded.")
    reason: JsonValue = None
    seconds: JsonValue = None
    out: JsonValue = Field(default=None, description="The stage's output count, when it records one.")
    removed: dict[str, int] | JsonValue = Field(default=None, description="Removals by reason.")
    counts: dict[str, int] | JsonValue = Field(default=None, description="The stage's own counts.")


class JobFunnel(ApiResponse):
    """GET /api/jobs/{id}/funnel: the per-stage volumes of one report (ADR-0109) —
    the no-gold half of the funnel, shown on the report page."""

    job_id: str
    stages: list[StageVolume]
    removal_audit: list[str] = Field(
        default_factory=list,
        description="Removals found without a recorded reason; empty when every removal has one.")


class RerunResult(ApiResponse):
    """POST /api/jobs/{id}/rerun answered 202 (#690): a child job was created and queued;
    the parent job is untouched and stays consultable."""

    job_id: str = Field(description="The id of the new child job.")
    parent_job_id: str = Field(description="The id of the job this one re-runs.")
    run_label: str | None = Field(description="The label the request gave this run; null when none.")
    status: JobStatus = Field(description="queued, or processing when a slot started it right away.")
    inherit_decisions: bool = Field(description="Whether the parent's review decisions are re-applied to this "
                                                 "run's rows (the request's explicit option, never the default).")
    overrides: list[str] = Field(description="The allow-listed run_config_overrides keys applied to this run; "
                                             "empty when the rerun changed nothing.")


class CompareField(ApiResponse):
    """One changed property of a matched pair of objects, in the direction A → B."""

    field: str
    a: JsonValue = Field(default=None, description="The value in job A's bundle (null when the field is absent there).")
    b: JsonValue = Field(default=None, description="The value in job B's bundle (null when the field is absent there).")


class CompareDifference(ApiResponse):
    """One difference between the two bundles, matched by semantic identity (#687)."""

    kind: Literal["added", "removed", "changed"] = Field(
        description="added: only in B; removed: only in A; changed: one object of each side, fields differ.")
    stix_type: JsonValue = Field(default=None, description="The STIX type of the matched objects.")
    match: str = Field(description="A short label of the matched identity (name, value or pattern).")
    id_a: str | None = Field(default=None, description="The technical id in A's bundle (removed/changed only).")
    id_b: str | None = Field(default=None, description="The technical id in B's bundle (added/changed only).")
    fields: list[CompareField] | None = Field(default=None, description="The differing fields (changed only).")


class CompareSummary(ApiResponse):
    """The counts of a comparison."""

    objects_a: int
    objects_b: int
    matched: int
    added: int
    removed: int
    changed: int


class ComparedJob(ApiResponse):
    """One side of a comparison, as the answer names it."""

    id: str
    run_label: str | None = None
    status: JobStatus
    bundle_validation: str | None = Field(default=None, description="The stored bundle's Stage 5 verdict.")


class JobComparison(ApiResponse):
    """GET /api/jobs/{a}/compare/{b} (#687): the directed diff of the two bundles, A → B,
    matched by semantic identity (api/bundle_compare.py) — never by technical STIX id."""

    job_a: ComparedJob
    job_b: ComparedJob
    direction: Literal["a_to_b"]
    ignored_fields: list[str] = Field(description="The generation fields the identity ignores, listed.")
    summary: CompareSummary
    differences: list[CompareDifference]
