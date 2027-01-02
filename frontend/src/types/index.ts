// Shapes of the JSON the API returns, and the constants the UI shares with it:
// the TLP and PAP marking levels, the detection formats, the ledger outcomes and
// the STIX colours and labels. The server models are in api/response_models/ and
// the schema snapshot is contract/openapi.json. A field marked optional (?) can be
// absent from the response.

export type JobStatus =
  | 'uploaded'
  | 'queued'
  | 'processing'
  | 'for_review'
  | 'reviewing'
  | 'completed'
  | 'failed'
  | 'cancelled'

export type JobPriority = 'low' | 'normal' | 'high'

/** OpenCTI's reliability scale (#978): A completely reliable to F cannot be judged. */
export type Reliability = 'A' | 'B' | 'C' | 'D' | 'E' | 'F'

/** GET and PUT /api/jobs/{id}/source-info (#978): what the Report says about its source. */
export interface ReportSource {
  publisher: string | null
  url: string | null
  reliability: Reliability | null
  origin: 'page' | 'analyst' | null
}

/** The body of PUT /api/jobs/{id}/source-info: the three values, null to clear one. */
export type ReportSourceChange = Pick<ReportSource, 'publisher' | 'url' | 'reliability'>

export interface Job {
  id: string
  original_filename: string
  status: JobStatus
  report_text?: string
  created_at: string
  updated_at: string
  entity_count?: number
  relationship_count?: number
  tlp_level?: string | null
  pap_level?: string | null
  /** The report's place in the queue (#683). */
  priority?: JobPriority
  pipeline_mode?: PipelineMode
  /** Only on enrich jobs (ADR-0090). */
  enrichment?: JobEnrichment
  /** What each stage did, when the worker stored a stage report (ADR-0059). */
  stages?: StageRecord[]
  /** The run's own config without the stage report (ADR-0094 item 13, ADR-0112): allow-listed env, manifest, stage availability. No secret. */
  run_config?: RunConfig
  /** #690: the job this one re-runs (POST /api/jobs/{id}/rerun); absent on an original import. */
  parent_job_id?: string | null
  /** #690: the label of this rerun, when the request gave one. */
  run_label?: string | null
  /** #690: the allow-listed run_config_overrides the rerun applied, as {env name: value}. */
  run_config_overrides?: Record<string, string> | null
}

/** The run config of one job, as GET /api/jobs/{id} returns it (ADR-0094 item 13). */
export interface RunConfig {
  recorded_at?: string
  git_rev?: string | null
  stages?: Record<string, boolean | null>
  env?: Record<string, string>
  manifest?: {
    llm?: { model?: string | null; prompt_fingerprint?: string | null; sampling?: unknown }
    models?: Record<string, string | null>
    [key: string]: unknown
  }
  [key: string]: unknown
}

/** The egress verdict a stage record carries (ADR-0097). */
export interface EgressRecord {
  tlp: string
  provider: string
  host: string | null
  local: boolean
  allowed: boolean
}

/** One bound that made a stage read the document only in part (#940, ADR-0110). */
export interface PartialRead {
  /** Machine id of the bound, e.g. "spacy_max_chars". */
  bound: string
  /** What reads, human label, e.g. "spaCy NER". */
  label: string
  /** What is counted: "characters", "figures", "chunks", "candidates", … */
  unit: string
  /** How much was read. */
  read: number
  /** How much there was. */
  total: number
  /** The bound's value. */
  limit: number
  /** The env var that sets the bound, when there is one. */
  env?: string | null
  /** A readable one-liner, e.g. "spaCy NER read 100,000 of 412,300 characters (SPACY_MAX_TEXT_CHARS=100000)". */
  message: string
}

export interface StageRecord {
  stage: string
  label?: string
  status: 'ran' | 'skipped' | 'failed' | 'degraded' | string
  reason?: string
  egress?: EgressRecord
  /** Bounds that cut this stage's read of the document; absent when nothing was cut (#940). */
  partial_reads?: PartialRead[]
  /** Stage 1 only: the language of the report (#685); absent on a report analysed before. */
  language?: ReportLanguage | null
  /** Stage 3 only: what became of each passage (#1381); absent on a report analysed before. */
  passages?: PassageRecord
  /** Stage 3doc only: what became of its call (#1403). */
  outcome?: string
  answer_cut?: boolean
}

export type PassageState = 'read' | 'read_empty' | 'not_sent' | 'techniques_only' | 'failed'
export type PassageReason = 'short' | 'no_signal' | 'provider_failed' | 'no_usable_answer' | 'exception'

/** The record of pipeline/passages.py: positions in code points of the report text, overlap included. */
export interface PassageRecord {
  version: number
  text_sha256: string
  items: Array<{
    chunk: number
    id: string
    start: number | null
    end: number | null
    state: PassageState
    reason?: PassageReason
  }>
}

/** What the language detector found in a report (#685). */
export interface ReportLanguage {
  /** A language code, `mixed` or `unknown`. */
  language: string
  confidence?: number
  method?: string | null
  warnings?: string[]
}

/** One stage's funnel row (ADR-0109): its output count and its removals by reason,
 *  computed from the stage report and the mapping ledger. */
export interface StageVolume {
  stage: string
  label?: string
  status?: string
  reason?: string
  seconds?: number
  out?: number | null
  removed?: Record<string, number>
  counts?: Record<string, number>
}

/** GET /api/jobs/{id}/funnel — the per-stage volumes of one report, without a gold. */
export interface JobFunnel {
  job_id: string
  stages: StageVolume[]
  removal_audit?: string[]
}

/** GET /api/llm/egress: may a report with this marking go to the configured providers? */
export interface EgressVerdict extends EgressRecord {
  reason: string
}
export interface EgressPreview {
  tlp: string
  text: EgressVerdict
  /** null when the vision setting names no backend: no figure is sent. */
  figures: EgressVerdict | null
}

/** GET /api/llm/diagnostic (ADR-0112): the install-level LLM state. No secret: no key, no base URL. */
export interface ModelProbe {
  probed: boolean
  reachable: boolean | null
  detail: string
  /** ok, not_probed, model_absent, empty_list, access_denied, timeout, unreachable, http_error,
   *  redirect_refused or invalid_response (#1443).  Absent on an older server. */
  status?: string
  /** The TOTAL budget the probe ran under, in seconds; null when not probed (#1443). */
  timeout_s?: number | null
  /** The model ids the server lists, redacted (#1443). */
  available_models?: string[]
  /** The one served id the configured name plausibly meant; never applied automatically (#1443). */
  suggestion?: ModelSuggestion | null
}

/** A copyable correction for the `.env` (#1443): `variable=value`, changed by the user, never applied. */
export interface ModelSuggestion {
  variable: string
  value: string
}

export interface VisionStatus {
  provider: string | null
  model: string | null
  /** VISION_MODEL, VLLM_MODEL (a vLLM server inherits it), `default`, or null (#1443). */
  model_source?: string | null
  image_probe: boolean | null
  probed: boolean
  waived: boolean
  reason: string
  /** The image probe's status: the probe statuses plus no_backend, waived, no_model, incompatible (#1443). */
  status?: string
  /** The TOTAL budget of the image probe, in seconds; null when not probed (#1443). */
  timeout_s?: number | null
  available_models?: string[]
  suggestion?: ModelSuggestion | null
}

export interface Stage3Status {
  would_run: boolean
  provider_ready: boolean
  egress_allowed: boolean
  reasons: string[]
}

/** One queue loop that runs now, and the state of the diagnostic it published (#1442). */
export interface WorkerDiagnostic {
  worker_id: string
  built_at: string | null
  state: 'current' | 'stale' | 'pending'
}

/** Who computed the diagnostic, and how fresh it is (#1442). */
export interface EvaluatedBy {
  /** `all` evaluates here; `api` serves the worker's published answer. */
  role: string
  state: 'current' | 'stale' | 'pending' | 'no_worker'
  /** When the served answer was computed; null when computed here. */
  built_at: string | null
  workers?: WorkerDiagnostic[]
  /** The fields whose values differ between the running workers, sorted. */
  divergent?: string[]
}

export interface LlmDiagnostic {
  provider: string
  model: string
  provider_configured: boolean
  /** NAMES of the missing settings (env var names), never their values. */
  missing: string[]
  model_probe: ModelProbe
  vision: VisionStatus
  /** Egress verdicts for the default marking (STIX_TLP). */
  egress: EgressPreview
  stage3: Stage3Status
  configuration_doc: string
  /** Absent on an older server (#1442). */
  evaluated_by?: EvaluatedBy
  /** The providers an administrator may choose (#1450); absent or empty on an older worker. */
  choices?: ChoiceProvider[]
  /** The OCR engine and the languages OCR_LANG asks for (#1452); null or absent on an older worker. */
  ocr?: OcrState | null
}

/** The OCR side of the worker (#1452): the engine, and OCR_LANG against the languages Tesseract has data for.
 *  Nothing is read or downloaded to get it. `status` is ok, engine_missing, languages_unknown, language_missing or
 *  not_probed (the API process has no engine and judges nothing). */
export interface OcrState {
  status: string
  /** The engine parts not found: tesseract, pdftoppm, pytesseract/pdf2image. */
  missing: string[]
  /** OCR_LANG as the environment gives it; `auto` when unset. */
  language: string
  /** The languages a page is read with; null when not probed or the engine is missing. */
  used: string | null
  missing_languages: string[]
  /** The languages Tesseract has data for, at most 200, sorted. */
  installed_languages: string[]
  /** OCR_MAX_PAGES as the code reads it; 0 is no limit. */
  max_pages: number
  reason: string
}

/** One provider an administrator may choose on the LLM settings page (#1450), as the worker sees it.
 *  The address stays in the deployment; `missing` gives names only. */
export interface ChoiceProvider {
  provider: string
  model: string
  host: string | null
  local: boolean
  configured: boolean
  missing: string[]
  model_probe: ModelProbe
}

/** One step of the inference test (#1445): a status and a fixed sentence, never the prompt, the image or the answer. */
export interface InferenceStep {
  /** ok, not_configured, egress_refused, disabled, not_allowed, timeout, unreachable, access_denied, model_absent,
   *  http_error, incompatible, empty_answer, truncated, invalid_answer, wrong_answer or failed. */
  status: string
  provider: string | null
  model: string | null
  duration_ms: number | null
  /** A fixed sentence for the status, plus an HTTP code or a budget. */
  detail: string
  /** json_schema when a schema was sent with the request, none otherwise. */
  structured: string
  /** Vision only: true when VISION_ASSUME_CAPABLE waives the probe; null for the text step. */
  probe_waived: boolean | null
}

/** POST /api/llm/inference-test: the request is recorded (202). */
export interface InferenceTestRequested {
  request_id: string
  requested_at: string
}

/** The provider and the model a test was asked for (#1450). */
export interface InferenceCandidate {
  provider: string
  model: string
}

/** GET /api/llm/inference-test: the last test and its two answers (#1445). `candidate` is absent on an older server (#1450). */
export interface InferenceTestStatus {
  state: 'none' | 'queued' | 'running' | 'done' | 'expired'
  request_id: string | null
  requested_at: string | null
  started_at: string | null
  finished_at: string | null
  worker_id: string | null
  candidate?: InferenceCandidate | null
  /** The figures' provider and model the test was asked for (#1452); absent or null when it asked for none. */
  vision_candidate?: InferenceCandidate | null
  text: InferenceStep | null
  vision: InferenceStep | null
}

// ── Enrich an existing STIX 2.1 bundle (ADR-0090) ────────────────────────────

export type PipelineMode = 'full' | 'enrich'
export type EnrichmentStatus = 'new' | 'matched' | 'baseline_in_text' | 'baseline_only'
/** What the analyst sees: three states for four stored values (ADR-0090). */
export type EnrichmentView = 'new' | 'in_stix' | 'stix_only'
export const enrichmentView = (s: EnrichmentStatus | null | undefined): EnrichmentView | null =>
  s == null ? null : s === 'new' ? 'new' : s === 'baseline_only' ? 'stix_only' : 'in_stix'
/** Rows the analyst's bundle supplied: the server answers 409 to any edit or delete (accept/reject stay allowed). */
export const isImported = (s: EnrichmentStatus | null | undefined): boolean => s === 'baseline_in_text' || s === 'baseline_only'

export interface BaselineReport {
  id: string
  name: string
  published: string | null
  refs: number
}

export interface BaselineExclusion {
  id: string
  type: string
  reason: string
  detail: string
}

export interface BaselineIntake {
  sha256: string
  bundle_id: string
  /** Imported objects by STIX type, plus "out_of_scope" and "dangling_refs". */
  counts: Record<string, number>
  /** Reason codes: baseline_invalid, baseline_older_version, baseline_rule_refused,
   *  rule_too_large, baseline_id_collision, baseline_refs_closure. */
  excluded: BaselineExclusion[]
  warnings: string[]
  reports: BaselineReport[]
  scope_report_id: string | null
  /** Several reports and none chosen: min_tlp / min_pap / scope are null then. */
  needs_report_choice: boolean
  min_tlp: TlpLevel | null
  min_pap: PapLevel | null
  /** Only in a job's `enrichment.intake`, where `excluded` is cut at 200. */
  excluded_total?: number
}

export interface BaselineStatus {
  enabled: boolean
  max_bytes: number
  max_objects: number
}

export interface JobEnrichment {
  intake: BaselineIntake | null
  validated: boolean
  counts: {
    entities: Partial<Record<EnrichmentStatus, number>>
    relationships: Partial<Record<EnrichmentStatus, number>>
  }
}

/** Human label for each reason code in BaselineExclusion.reason. */
export const BASELINE_REASON_LABEL: Record<string, string> = {
  baseline_invalid: 'invalid STIX object',
  baseline_older_version: 'older version of an id given twice',
  baseline_rule_refused: 'detection rule that does not parse',
  rule_too_large: 'detection rule too large to check',
  baseline_id_collision: 'id used by two objects of different types',
  baseline_refs_closure: 'references an excluded object',
}

// TLP / PAP marking levels offered at upload time — applied via
// object_marking_refs to every object in the generated STIX bundle.
// TLP uses the TLP 2.0 names (ADR-0073): CLEAR replaced WHITE, AMBER+STRICT
// sits between AMBER and RED; the API also accepts WHITE and a `TLP:` prefix
// and stores the canonical form.  PAP keeps its four levels.
export const TLP_LEVELS = ['RED', 'AMBER+STRICT', 'AMBER', 'GREEN', 'CLEAR'] as const
export const PAP_LEVELS = ['RED', 'AMBER', 'GREEN', 'WHITE'] as const
export type TlpLevel = typeof TLP_LEVELS[number]
export type PapLevel = typeof PAP_LEVELS[number]
export type MarkingLevel = TlpLevel | PapLevel

/** One occurrence of an entity in the report's original text (#966).
 *  `start`/`end` are offsets into `report_text` (both null when the mention
 *  could not be mapped into the document — `mapped` false). */
/** The passage an entity is created from, in the API's offsets (end excluded). */
export interface TextSelection {
  start: number
  end: number
  /** The passage as the report writes it. */
  text: string
}

export interface EntityMention {
  start: number | null
  end: number | null
  sentence: string
  mapped: boolean
}

export interface Entity {
  id: string
  job_id: string
  value: string
  entity_type: string
  context: string
  confidence: number
  mitre_id: string | null
  accepted: boolean | null
  source: string
  /** #966 — every mention of the entity as spans of the report's original
   *  text, served by the API; empty when the value is nowhere in the text. */
  mentions?: EntityMention[]
  /** Who decided `accepted` (ADR-0058): 'human' | 'human_bulk' | 'auto_policy'
   *  | 'default' | 'propagated' | 'legacy' | 'baseline_stix' (the analyst's own
   *  STIX bundle, ADR-0090), or null while nobody has. */
  decision_origin?: DecisionOrigin | null
  /** The report's sentence read to check the type of a malware, actor, tool or campaign (#949). */
  type_quote?: string | null
  /** Left pending by auto-accept so an analyst's verdict can measure it. */
  control_sample?: boolean
  /** Why the pipeline held this row back (ADR-0082): not in the bundle until
   *  an analyst accepts it, one card at a time. */
  held_reason?: string | null
  /** Enrich jobs only (ADR-0090): how the row stands against the supplied bundle. */
  enrichment_status?: EnrichmentStatus | null
  /** Enrich jobs only (ADR-0090): the id of the STIX object it came from. */
  baseline_stix_id?: string | null
}

export type DecisionOrigin =
  'human' | 'human_bulk' | 'auto_policy' | 'default' | 'propagated' | 'legacy' | 'baseline_stix'

/** The origins the client may send with a decision; the rest are the server's. */
export type ClientDecisionOrigin = 'human' | 'human_bulk'

export interface ThresholdsInfo {
  enabled: boolean
  auto_accept_level: number
  control_sample_rate: number
}

export type EvidenceLabel = 'observed' | 'reported' | 'assessed' | 'inferred' | 'gap'

/** The assertion status of a relationship (ADR-0119, #954): what KIND of claim
 *  the text makes — kept apart from evidence_label, which grades source solidity. */
export type AssertionPolarity = 'affirmed' | 'denied'
export type AssertionModality = 'certain' | 'probable' | 'hypothetical'
export type AssertionEpoch = 'current' | 'past'
export type AssertionSource = 'report' | 'named_third_party'

export interface AssertionStatus {
  polarity?: AssertionPolarity
  modality?: AssertionModality
  /** The exact word of the text that carries the modality ("may", "likely"); present in evidence_text. */
  modality_word?: string | null
  epoch?: AssertionEpoch
  source?: AssertionSource
  /** The named party when source is 'named_third_party' ("Vendor Z"). */
  source_name?: string | null
}

export interface Relationship {
  id: string
  job_id: string
  source_value: string
  relationship_type: string
  target_value: string
  confidence: number
  accepted: boolean | null
  evidence_text: string | null
  evidence_label?: EvidenceLabel
  /** ADR-0119 (#954): the assertion status; a denied relationship stays in the
   *  list, marked — the badge shows it. */
  assertion?: AssertionStatus | null
  // The start / end an analyst view shows (ADR-0063): the analyst's own entry,
  // else a verified one — at the precision the source gave ("2023", "2023-03",
  // "2023-03-12", or a timestamp).  Not the SRO's native bounds: the export
  // policy decides those, and the ledger says why.
  start_time?: string | null
  stop_time?: string | null
  /** Every date the source attaches to the relationship, as stored. */
  times?: TemporalAssertion[]
  decision_origin?: DecisionOrigin | null
  /** Why Stage 3d held this claim back (ADR-0082): not in the bundle until an
   *  analyst accepts it, one card at a time. */
  held_reason?: string | null
  /** Enrich jobs only (ADR-0090): how the row stands against the supplied bundle. */
  enrichment_status?: EnrichmentStatus | null
  /** Enrich jobs only (ADR-0090): the id of the STIX relationship it came from. */
  baseline_stix_id?: string | null
}

// ── Relationship dates (ADR-0063) ────────────────────────────────────────────
// pipeline/temporal.py.  The model names and places a date; the pipeline reads
// it and computes the status; an analyst's entry is verified by its origin.

export type TemporalRole = 'start' | 'end' | 'within' | 'throughout' | 'observed'
export type TemporalStatus = 'verified' | 'ambiguous' | 'unresolved' | 'conflict'

export interface TemporalAssertion {
  id: string
  role: TemporalRole
  /** The expression copied from the report; "" for an analyst or legacy date. */
  time_text?: string
  /** EDTF, never padded: "2023", "2023-03", "2023-03-12", a timestamp, "a/b". */
  value?: string
  precision?: 'year' | 'half' | 'quarter' | 'month' | 'day' | 'instant'
  qualifier?: 'none' | 'approx' | 'early' | 'mid' | 'late' | 'before' | 'after' | 'by'
  first_last?: 'first' | 'last'
  alternatives?: string[]
  anchor?: 'explicit' | 'document' | 'none'
  anchor_source?: string
  anchor_value?: string
  status: TemporalStatus
  reason?: string
  origin: 'llm' | 'analyst' | 'legacy'
}

/** Stage 4's decision for one date of one review row (ledger `times`). */
export interface LedgerTime {
  kind: 'time'
  id: string
  role: TemporalRole
  value?: string
  precision?: string
  status: TemporalStatus
  outcome: 'exported' | 'projected' | 'withheld'
  reason?: string
  /** exported / projected: the native property it filled */
  field?: 'start_time' | 'stop_time'
}

// ── ATT&CK index (ADR-0087) ──────────────────────────────────────────────────
/** One tactic or technique of `mitre_index.json` (scripts/build_indexes.py). */
export interface MitreEntry {
  id: string
  name: string
  /** `enterprise-attack`, `mobile-attack`, `ics-attack` or `capec` */
  domain: string
  /** A technique's tactics, by shortname */
  tactics?: string[]
  is_subtechnique?: boolean
  parent_id?: string | null
  description?: string
  shortname?: string
}

/** GET /api/attack/index: the index of the ATT&CK release the API runs. */
export interface AttackIndex {
  /** Its version (X-Attack-Release): "19.2", "20.0"; null without the header */
  release: string | null
  techniques: MitreEntry[]
  tactics: MitreEntry[]
}

// ── Detection coverage (ADR-0006) ───────────────────────────────────────────
// The three detection formats the store can hold, kept in step with
// DETECTION_FORMATS in pipeline/detection/coverage.py and _EXPORT_EXTENSIONS in
// api/routes/coverage.py. A format missing here is one the coverage UI cannot render.
export type DetectionFormat = 'sigma' | 'suricata' | 'yara'

// Display order for the format board, matrix ticks and drill-in columns —
// deliberate, not alphabetical.
export const DETECTION_FORMATS: readonly DetectionFormat[] = ['sigma', 'suricata', 'yara']

export interface CoverageFormatBreakdown {
  rule_count: number
  // Same first-seen-corpus attribution as the cell's own score, so a forked rule
  // contributes one corpus here exactly as it does to the score.
  corpora: string[]
}

export interface CoverageCell {
  technique_id: string
  score: number            // 0-3 readiness (NOT lab validation)
  corpora: string[]
  rule_count: number
  // Every format key is always present; a format with no rule is an explicit
  // zero, so the UI can render an absence rather than omitting the lane.
  by_format: Record<DetectionFormat, CoverageFormatBreakdown>
}

export interface CoverageResult {
  job_id: string
  techniques_total: number
  by_score: Record<string, number>
  validated: boolean
  cells: CoverageCell[]
}

/** One report value a rule holds verbatim — the evidence behind its proposal. */
export interface CoverageMatch {
  obs_class: string       // report side: hash | domain | ip | file | image | name …
  display: string         // the report's original spelling
  value: string           // normalized value that matched
  field: string           // rule side: the atom class that matched
  discriminating: boolean // false = ubiquitous (a LOLBin, a free-mail domain)
  /** "atom" = the rule HOLDS this value; "title" = the rule is ABOUT it
   *  (a brand mined from the campaign's own domains, ADR-0031). Title
   *  evidence admits a rule but never corroborates. */
  kind: 'atom' | 'title'
}

export interface CoverageRule {
  id: string
  corpus: string
  title: string
  severity: string
  license: string
  source_ref: string
  also_in?: string[]
  format: DetectionFormat  // source rule language — decides the export file extension
  bytes: number            // raw body length — powers the live archive-size figures
  /** ADR-0030 — the report values this rule holds verbatim. */
  matches: CoverageMatch[]
  /** How many of those are DISCRIMINATING; ubiquitous values never count. */
  evidence_count: number
  /** Brand/title matches (ADR-0031) — counted apart, never corroboration. */
  title_count: number
}

export interface CoverageRuleGroup {
  technique_id: string
  rules: CoverageRule[]
}

export interface CoverageReportRules {
  job_id: string
  /** A group whose technique_id is "(untagged)" holds rules reached by evidence
   *  alone — every YARA rule is in that case, none carries an ATT&CK tag. */
  techniques: CoverageRuleGroup[]
  technique_total: number
  rule_total: number
  /** What the unfiltered ATT&CK tag join WOULD have returned (ADR-0030). */
  tag_total: number
  /** Of `rule_total`, how many carry at least one match. */
  evidence_total: number
  evidence_only: boolean
}

// ── Observable-driven rule proposals (ADR-0014) ─────────────────────────────
export type ProposalTier = 'direct' | 'behavioural' | 'weak'

/** Why a rule was proposed: a report observable that matched a rule field. */
export interface ProposalMatch {
  obs_class: string   // report side: hash | domain | ip | file | image | registry | name | cve …
  field: string       // rule side: the atom class, or "title" for a text match
  value: string       // normalized value that matched
  display: string     // the report's original spelling
  exact: boolean      // false = substring match
  weight: number
  discriminating: boolean  // false = ubiquitous value; shown, never scored (ADR-0030)
}

export interface RuleProposal {
  id: string
  corpus: string
  title: string
  severity: string
  license: string
  source_ref: string
  platform: string
  format: DetectionFormat  // source rule language
  score: number
  tier: ProposalTier
  techniques: string[]
  matches: ProposalMatch[]
  evidence_count: number   // distinct DISCRIMINATING observables matched
  support_count: number    // distinct ubiquitous observables matched
}

export interface ProposalObservable {
  class: string
  value: string
  display: string
  entity_type: string
}

export interface DetectionProposals {
  job_id: string
  platform: string             // windows | linux | macos | multi | ""
  atom_index_built: boolean
  observables: ProposalObservable[]
  observables_total: number
  candidate_total: number
  counts: Record<ProposalTier, number>
  /** Proposals holding at least two distinct discriminating report values. */
  corroborated_total: number
  returned: number
  proposals: RuleProposal[]
}

export interface DetectionCorpus {
  corpus: string
  license: string
  rules: number
}

// Corpus registry entry as shown in the Settings panel (ADR-0007)
export interface CorpusConfig {
  name: string
  adapter: string
  path?: string
  git?: string
  tarball?: string
  subdir?: string
  license: string
  priority?: number
  private?: boolean
  enabled: boolean
  rules: number
  /** False when no parser for this format is compiled in — the repo is
   *  configured but will not ingest until its adapter ships (ADR-0019). */
  adapter_available: boolean
}

export interface FormatInfo {
  format: string
  available: boolean
  corpora: number
  rules: number
}

/** A file of a corpus the rebuild could not fully read (#373). `path` is relative to the corpus root. */
export interface CorpusFileError {
  path: string
  error: string
}

/** POST /settings/corpora/{name}/sync (#374): the download's detail, what the rebuild
 *  wrote for this corpus, and the files it could not read. A missing subdir is a 422. */
export interface CorpusSyncResult {
  ok: boolean
  detail: string
  rules: number
  file_errors: CorpusFileError[]
  corpora: CorpusConfig[]
}

/** POST /settings/corpora/rebuild (#374). Other fields of the summary are not read here. */
export interface CorpusRebuildSummary {
  total: number
  written: Record<string, number>
  skipped: string[]
  /** Why each skipped corpus was skipped, keyed by its name. */
  skip_reasons: Record<string, string>
  /** Per corpus whose files were not all read; a corpus absent from it read every file. */
  file_errors: Record<string, CorpusFileError[]>
}

/** Place of a pipeline stage on the 1..5 scale. A sub-stage id sorts between its
 *  stage and the next one: "1f" (figures, after Ingestion) is 1.5. An id it does
 *  not know is 0. */
export function stageOrder(stage: number | string): number {
  if (typeof stage === 'number') return stage
  const m = /^(\d+)([a-z]?)$/.exec(stage.trim())
  if (!m) return 0
  return Number(m[1]) + (m[2] ? 0.5 : 0)
}

export interface ProgressEvent {
  /** A stage number, or a sub-stage id such as "1f" (see stageOrder). */
  stage?: number | string
  label?: string
  chunk?: number
  total?: number
  entities?: number
  chars?: number
  chunks?: number
  objects?: number
  valid?: boolean
  status?: string
  error?: string
  /** Stage 2 sub-counts */
  gazetteer?: number
  semantic_ttps?: number
  cyner?: number
  gliner?: number
  /** Stage 3 running extraction totals (updated per chunk) */
  malware?: number
  actors?: number
  tools?: number
  relationships?: number
}

/** A `partial_graph` progress event: what one chunk found, streamed so the
 *  live graph fills in (pipeline/orchestrator.py `_partial_graph`). */
export interface PartialGraphEvent extends ProgressEvent {
  _type: 'partial_graph'
  nodes?: { id: string; type: string; name: string }[]
  links?: { source: string; target: string; type: string }[]
}

/** The `queued` SSE event, sent once when the job enters the worker queue (#1868). `position`
 *  is where the job stood when it was added, not where it stands now; null when the server
 *  sent no positive integer. */
export interface QueuedEvent {
  position: number | null
}

export interface StixObject {
  id: string
  type: string
  name?: string
  value?: string
  hashes?: Record<string, string>
  relationship_type?: string
  source_ref?: string
  target_ref?: string
  pattern?: string
  [key: string]: unknown
}

export interface StixBundle {
  id: string
  type: 'bundle'
  objects: StixObject[]
}

// ── Export meta (ADR-0111, #929/#930) ────────────────────────────────────────
// GET /api/jobs/{id}/bundle/meta: what the download will carry before the
// analyst chooses an export — Stage 5's verdict, the stored export mode, the
// job's rows per review state, and how many ship unreviewed in mode `all`.
export type BundleValidation = 'validated' | 'unverified' | 'unknown' | 'invalid'
export type ExportMode = 'all' | 'reviewed_only' | 'human_only'
export interface ReviewCounts { accepted: number; rejected: number; pending: number; held: number }
export interface BundleMeta {
  validation: BundleValidation
  export_mode: ExportMode
  counts: { entities: ReviewCounts; relationships: ReviewCounts }
  unreviewed: { entities: number; relationships: number }
  /** True when the server holds a signing key (#692); absent otherwise. */
  signed_export?: boolean | null
}

// ── Bundle status (#1063, async finalize) ────────────────────────────────────
// GET /api/jobs/{id}/bundle/status, and the 202 body of POST /finalize: is the
// stored bundle the one the current rows build?
export interface BundleStatus {
  review_revision: number
  bundle_review_revision: number | null
  bundle_stale: boolean
}
/** The 202 answer of POST /api/jobs/{id}/finalize (#1063): the rebuild is queued. */
export interface FinalizeAccepted extends BundleStatus {
  status: JobStatus
}
/** The 200 answer of POST /api/jobs/{id}/cancel (#1150): a queued or processing job
 *  was cancelled — its run stops, the source document is kept, and POST /rerun runs
 *  the report again. */
export interface CancelResult {
  job_id: string
  status: 'cancelled'
}
/** The data of the `bundle_building` / `bundle_ready` SSE events (#1063). */
export interface BundleBuildEvent {
  review_revision: number
  bundle_review_revision: number | null
}

// ── Rerun and compare (#690, #687) ───────────────────────────────────────────
/** The body of POST /api/jobs/{id}/rerun. `inherit_decisions` defaults to
 *  false — the parent's review decisions are never taken over silently. */
export interface RerunRequest {
  run_label?: string
  run_config_overrides?: Record<string, string | number | boolean>
  inherit_decisions?: boolean
}
/** The 202 answer of POST /api/jobs/{id}/rerun: a child job was created and queued. */
export interface RerunResult {
  job_id: string
  parent_job_id: string
  run_label: string | null
  status: JobStatus | 'queued'
  inherit_decisions: boolean
  overrides: string[]
}
/** One side of a comparison, as GET /api/jobs/{a}/compare/{b} names it. */
export interface ComparedJob {
  id: string
  run_label?: string | null
  status: JobStatus
  bundle_validation?: string | null
}
export interface CompareField {
  field: string
  a?: unknown
  b?: unknown
}
/** One difference, in the direction A → B: `added` is only in B, `removed`
 *  only in A, `changed` pairs one object of each side.  Values come from
 *  report content: render them as text, never as HTML. */
export interface CompareDifference {
  kind: 'added' | 'removed' | 'changed'
  stix_type?: unknown
  match: string
  id_a?: string | null
  id_b?: string | null
  fields?: CompareField[]
}
export interface CompareSummary {
  objects_a: number
  objects_b: number
  matched: number
  added: number
  removed: number
  changed: number
}
/** GET /api/jobs/{a}/compare/{b} (#687): the directed diff of the two bundles,
 *  matched by semantic identity, never by technical STIX id. */
export interface JobComparison {
  job_a: ComparedJob
  job_b: ComparedJob
  direction: 'a_to_b'
  ignored_fields: string[]
  summary: CompareSummary
  differences: CompareDifference[]
}

// ── Mapping ledger (ADR-0061) ────────────────────────────────────────────────
// What Stage 4 did with each review row when it built the stored bundle.
// Served by GET /api/jobs/{id}/bundle/ledger; see pipeline/bundle_ledger.py.

/** emitted: the row produced this object/edge; merged: it resolved to one that
 *  already existed; dropped: it is not in the bundle (`reason` says why). */
export type LedgerOutcome = 'emitted' | 'merged' | 'dropped'

export interface LedgerChange {
  /** direction: the row was written technique → observable and turned
   *  around; `from` is the original source, `to` the original target. */
  kind: 'verb' | 'reroute' | 'direction'
  from: string
  to: string
  /** verb: 'not_suggested' | 'policy_pin' | 'unknown_verb' */
  reason?: string
  /** reroute: which end was replaced by the observable's Indicator */
  end?: 'source' | 'target'
}

export interface LedgerRelationship {
  source_value: string
  relationship_type: string
  target_value: string
  outcome: LedgerOutcome
  stix_id?: string
  final_type?: string
  source_ref?: string
  target_ref?: string
  changes: LedgerChange[]
  /** ADR-0063: what the export did with each of this row's dates.  Kept apart
   *  from `changes`, which the Graph page reads as a rewrite of the row. */
  times?: LedgerTime[]
  reason?: string
  merged_with?: string
  /** self_loop: the one object both ends resolved to */
  stix_ref?: string
  /** ambiguous_name: every object each end could mean */
  source_candidates?: string[]
  target_candidates?: string[]
  detail?: string
}

export interface LedgerEntity {
  value: string
  entity_type: string
  outcome: LedgerOutcome
  stix_id?: string
  stix_type?: string
  stix_name?: string
  reason?: string
  /** Set when the input was an LLM list, not an entity row:
   *  'targeted_country' | 'targeted_sector' */
  input?: string
  mitre_id?: string
  /** reason 'attack_id_revoked' (#980): the revoked id the report wrote, the id that replaces it,
   *  and the ATT&CK release that revoked it */
  written?: string
  replaced_by?: string
  attack_release?: string
  /** reason 'type_conflict': what MITRE calls this name, in the other family */
  mitre_ids?: string[]
  mitre_types?: string[]
  /** reason 'ambiguous_name' (an IoC association): every object the malware name could mean */
  candidates?: string[]
  /** reason 'outranked_type': the sources of this type of the name, the types another source
   *  gives it that rank higher (kept), and the sources of those */
  sources?: string[]
  kept_types?: string[]
  kept_sources?: string[]
}

export interface LedgerObjectInfo {
  /** Why the object or SRO exists: 'entity', 'extracted', 'ioc_indicator',
   *  'ioc_based_on', 'ioc_association', 'targeted_location', 'policy_pin',
   *  'completion_reference', 'completion_transitive', … */
  origin: string
  /** baseline_report_upsert: how many references the re-issued report adds (ADR-0090). */
  added_refs?: number
  /** baseline_report_upsert: the ids of the analyst's references it drops. */
  removed_refs?: string[]
  [key: string]: unknown
}

export interface LedgerRemoval {
  stix_id: string
  /** 'baseline': an object of the analyst's STIX bundle that this bundle leaves out (ADR-0090). */
  kind: 'object' | 'relationship' | 'baseline'
  reason: string
  replaced_by?: string | null
  /** An absorbed object's name (it is no longer in the bundle to look up). */
  name?: string
  /** Why a quoted detection rule did not compile (ADR-0067). */
  error?: string
}

export interface LedgerWithheld {
  source_ref: string
  relationship_type: string
  target_ref: string
  /** 'completion_reference' for ATT&CK reference-grounding edges. */
  origin?: string
  /** The x_inference_rule the edge would have carried, e.g. 'attack-reference:G0016>S0002'. */
  rule?: string
  /** 'reference_policy_off': the export policy keeps ATT&CK's edges out of the bundle (ADR-0106). */
  reason?: string
}

export interface BundleLint {
  findings: {
    rule: string
    severity: 'warning' | 'info'
    message: string
    object_ids: string[]
  }[]
  counts: Record<string, number>
  truncated: Record<string, boolean>
  not_evaluated: Record<string, string>
  skipped_objects: number
  unparsable_dates: number
  bundle_error?: string | null
}

/** Why the unlinked-malware answer is suspended (#1394, pipeline/unlinked.py). */
export type UnlinkedReason =
  | 'bundle_missing' | 'bundle_invalid' | 'bundle_stale' | 'ledger_unavailable'
  | 'relations_disabled' | 'relations_degraded' | 'relations_unknown'

/** GET /review/unlinked-malware (#1394): the malware rows no relationship of the stored bundle cites. */
export interface UnlinkedMalware {
  status: 'ok' | 'suspended'
  reason: UnlinkedReason | null
  entity_ids: string[]
}

export interface BundleLedger {
  version: number
  objects: Record<string, LedgerObjectInfo>
  entities: LedgerEntity[]
  relationships: LedgerRelationship[]
  removed: LedgerRemoval[]
  /** Present only when non-empty: reference-grounding edges withheld by the export
   *  policy (ADR-0106) — candidates drawn as ghosts in the graph, not refusals. */
  withheld?: LedgerWithheld[]
}

// STIX 2.1 object type → brand color (used in STIX graph nodes and badges).
// Covers all 18 SDOs, 18 SCOs, 2 SROs, and pipeline-internal names.
export const STIX_COLORS: Record<string, string> = {
  // ── SDOs ─────────────────────────────────────────────────────────────────
  'attack-pattern':   '#c2410c',  // orange-700
  'campaign':         '#a21caf',  // fuchsia-700
  'course-of-action': '#0f766e',  // teal-700
  'grouping':         '#4338ca',  // indigo-700
  'identity':         '#0369a1',  // sky-700
  'incident':         '#be123c',  // rose-700
  'indicator':        '#1d4ed8',  // blue-700
  'infrastructure':   '#0e7490',  // cyan-700
  'intrusion-set':    '#b91c1c',  // red-700
  'location':         '#15803d',  // green-700
  'malware':          '#c2410c',  // orange-700
  'malware-analysis': '#92400e',  // amber-800
  'note':             '#6b7280',  // gray-500
  'observed-data':    '#166534',  // green-800
  'opinion':          '#5b21b6',  // violet-800
  'report':           '#374151',  // gray-700
  'threat-actor':     '#dc2626',  // red-600
  'tool':             '#16a34a',  // green-600
  'vulnerability':    '#ca8a04',  // yellow-600
  // ── SROs ─────────────────────────────────────────────────────────────────
  'relationship':     '#475569',
  'sighting':         '#6d28d9',
  // ── SCOs ─────────────────────────────────────────────────────────────────
  'artifact':         '#78716c',
  'autonomous-system':'#0284c7',
  'directory':        '#a16207',
  'domain-name':      '#7c3aed',
  'email-addr':       '#db2777',
  'email-message':    '#be185d',
  'file':             '#0891b2',
  'ipv4-addr':        '#2563eb',
  'ipv6-addr':        '#1d4ed8',
  'mac-addr':         '#0369a1',
  'mutex':            '#7e22ce',
  'network-traffic':  '#0891b2',
  'process':          '#0e7490',
  'software':         '#15803d',
  'url':              '#2563eb',
  'user-account':     '#9d174d',
  'windows-registry-key': '#6d28d9',
  'x509-certificate': '#0f766e',
  // ── Pipeline-internal short-name aliases (different from STIX canonical) ──
  // Types identical to STIX canonical (malware, tool, campaign, identity,
  // infrastructure, location, incident, vulnerability, file, url, mutex,
  // software, process) are already covered above.
  threat_actor:    '#dc2626',   // → threat-actor
  intrusion_set:   '#b91c1c',   // → intrusion-set
  ipv4:            '#2563eb',   // → ipv4-addr
  ipv6:            '#1d4ed8',   // → ipv6-addr
  domain:          '#7c3aed',   // → domain-name
  email:           '#db2777',   // → email-addr
  sha512:          '#0891b2',   // → file
  sha256:          '#0891b2',   // → file
  md5:             '#0891b2',   // → file
  sha1:            '#0891b2',   // → file
  cve:             '#ca8a04',   // → vulnerability
  technique:       '#c2410c',   // → attack-pattern
  tactic:          '#a16207',   // → attack-pattern (tactic phase)
  procedure:       '#166534',   // → attack-pattern (sub-technique)
  ttp:             '#c2410c',   // → attack-pattern
  asn:             '#0284c7',   // → autonomous-system
  mac_addr:        '#0369a1',   // → mac-addr
  registry_key:    '#6d28d9',   // → windows-registry-key
  command_line:    '#0e7490',   // → process
  user_account:    '#9d174d',   // → user-account
  network_traffic: '#0891b2',   // → network-traffic
}

export const ENTITY_HIGHLIGHT: Record<string, string> = {
  // Network SCOs
  ipv4:             'bg-blue-100 text-blue-900 border-b-2 border-blue-400',
  ipv6:             'bg-blue-100 text-blue-900 border-b-2 border-blue-400',
  domain:           'bg-purple-100 text-purple-900 border-b-2 border-purple-400',
  url:              'bg-indigo-100 text-indigo-900 border-b-2 border-indigo-400',
  email:            'bg-pink-100 text-pink-900 border-b-2 border-pink-400',
  mac_addr:         'bg-sky-100 text-sky-900 border-b-2 border-sky-400',
  asn:              'bg-sky-100 text-sky-900 border-b-2 border-sky-500',
  network_traffic:  'bg-cyan-100 text-cyan-900 border-b-2 border-cyan-400',
  // File / hash SCOs
  md5:              'bg-amber-100 text-amber-900 border-b-2 border-amber-400',
  sha1:             'bg-amber-100 text-amber-900 border-b-2 border-amber-400',
  sha512:           'bg-amber-100 text-amber-900 border-b-2 border-amber-400',
  sha256:           'bg-amber-100 text-amber-900 border-b-2 border-amber-400',
  file:             'bg-amber-100 text-amber-900 border-b-2 border-amber-500',
  // System SCOs
  registry_key:     'bg-violet-100 text-violet-900 border-b-2 border-violet-500',
  mutex:            'bg-purple-100 text-purple-900 border-b-2 border-purple-500',
  command_line:     'bg-cyan-100 text-cyan-900 border-b-2 border-cyan-600',
  user_account:     'bg-rose-100 text-rose-900 border-b-2 border-rose-400',
  // Vulnerability
  cve:              'bg-red-100 text-red-900 border-b-2 border-red-400',
  vulnerability:    'bg-red-100 text-red-900 border-b-2 border-red-400',
  // ATT&CK
  ttp:              'bg-orange-100 text-orange-900 border-b-2 border-orange-400',
  technique:        'bg-amber-100 text-amber-900 border-b-2 border-amber-500',
  tactic:           'bg-yellow-100 text-yellow-900 border-b-2 border-yellow-500',
  procedure:        'bg-lime-100 text-lime-900 border-b-2 border-lime-500',
  // Named SDOs
  malware:          'bg-orange-200 text-orange-950 border-b-2 border-orange-500',
  threat_actor:     'bg-red-200 text-red-950 border-b-2 border-red-500',
  intrusion_set:    'bg-red-100 text-red-900 border-b-2 border-red-400',
  tool:             'bg-green-100 text-green-900 border-b-2 border-green-400',
  campaign:         'bg-fuchsia-100 text-fuchsia-900 border-b-2 border-fuchsia-400',
  infrastructure:   'bg-teal-100 text-teal-900 border-b-2 border-teal-400',
  identity:         'bg-sky-100 text-sky-900 border-b-2 border-sky-400',
  location:         'bg-green-100 text-green-900 border-b-2 border-green-500',
  incident:         'bg-rose-200 text-rose-950 border-b-2 border-rose-500',
}

export const ENTITY_TYPE_LABELS: Record<string, string> = {
  // Network SCOs
  ipv4: 'IPv4', ipv6: 'IPv6', domain: 'Domain', url: 'URL',
  email: 'Email', mac_addr: 'MAC', asn: 'ASN', network_traffic: 'Net Traffic',
  // File / hash SCOs
  md5: 'MD5', sha1: 'SHA-1', sha256: 'SHA-256', sha512: 'SHA-512', file: 'File',
  // System SCOs
  registry_key: 'Registry Key', mutex: 'Mutex', command_line: 'Command line', user_account: 'User Account',
  // Vulnerability
  cve: 'CVE', vulnerability: 'Vulnerability',
  // ATT&CK
  ttp: 'TTP', technique: 'Technique', tactic: 'Tactic', procedure: 'Procedure',
  // Named SDOs
  malware: 'Malware', threat_actor: 'Threat Actor', intrusion_set: 'Intrusion Set',
  tool: 'Tool', campaign: 'Campaign', infrastructure: 'Infrastructure',
  identity: 'Identity', location: 'Location', incident: 'Incident',
  // STIX canonical names
  'attack-pattern': 'Attack Pattern', 'threat-actor': 'Threat Actor',
  'intrusion-set': 'Intrusion Set', 'course-of-action': 'Course of Action',
  'malware-analysis': 'Malware Analysis', 'observed-data': 'Observed Data',
  'grouping': 'Grouping', 'note': 'Note', 'opinion': 'Opinion', 'report': 'Report',
  'sighting': 'Sighting', 'domain-name': 'Domain', 'ipv4-addr': 'IPv4',
  'ipv6-addr': 'IPv6', 'email-addr': 'Email', 'mac-addr': 'MAC',
  'autonomous-system': 'ASN', 'network-traffic': 'Net Traffic',
  'windows-registry-key': 'Registry Key', 'user-account': 'User Account',
  'x509-certificate': 'X.509 Cert', 'software': 'Software',
  'directory': 'Directory', 'artifact': 'Artifact',
  'email-message': 'Email Message', 'process': 'Process',
}

export interface ExportFacet {
  value: string
  rules: number
  bytes: number
}

export interface ExportFacets {
  total: number
  bytes: number
  format: ExportFacet[]
  corpus: ExportFacet[]
  license: ExportFacet[]
  severity: ExportFacet[]
}

export type ExportAxis = 'format' | 'corpus' | 'license' | 'severity'

export type ExportSelection = Record<ExportAxis, string[]>

// ── Edge-synthesis accounting (ADR-0026) ─────────────────────────────────────
// Carried on the bundle's report SDO as `x_synthesis_stats` and served by
// GET /api/relationship-policy/last-run.

export type PinBudgetMode = 'fair-share' | 'sequential'

export interface PinRuleStat {
  /** "<src> <verb> <tgt>", e.g. "malware uses attack-pattern" — join key. */
  rule: string
  /** Pairs that survived the evidence gate, before the budget was applied. */
  candidates: number
  emitted: number
  /** Cut by the budget. */
  truncated: number
  /** Refused by the ADR-0027 evidence gate — the report never links the pair.
   *  Deliberately distinct from `truncated`: "the budget ran out" and "the
   *  document does not support this" read differently to an analyst. */
  blocked?: number
}

export interface PinStats {
  budget: number
  mode: string
  total_candidates: number
  total_emitted: number
  total_truncated: number
  total_blocked?: number
  rules: PinRuleStat[]
}

export interface CompletionStats {
  aliases_merged: number
  reference_added: number
  /** ATT&CK reference edges withheld because completion.reference is off (ADR-0106);
   *  absent from bundles built before that change. */
  reference_withheld?: number
  transitive_added: number
  long_distance_added: number
  skipped_not_suggested: number
  capped: boolean
  notes: string[]
}

/** `pin`/`completion` are null when the newest bundle predates ADR-0026. */
export interface LastRun {
  job_id: string | null
  filename: string | null
  created_at: string | null
  available: boolean
  pin: PinStats | null
  completion: CompletionStats | null
}

/** One rule returned by POST /api/rules/lookup. `raw` is "" unless the lookup
 *  asked for the body — bodies are large (219 MB for one real report). */
export interface RuleLookupEntry {
  id: string
  corpus: string
  title: string
  description: string
  severity: string
  license: string
  source_ref: string
  platform: string
  format: DetectionFormat
  bytes: number
  techniques: string[]
  raw: string
}

export interface RuleLookupResult {
  rules: RuleLookupEntry[]
  requested: number
}

// ── Search across reports (ADR-0115, #688) ─────────────────────────────────

/** One place the query matched inside one report (GET /api/search). */
export interface SearchMatch {
  source: 'report' | 'filename' | 'entity' | 'relationship'
  field: string
  /** 'exact_ioc': the query equals the stored value, defanged or not; 'text': it appears in the text. */
  match: 'exact_ioc' | 'text'
  value: string | null
  entity_type: string | null
  /** Plain-text excerpt of the stored text around the match — render it as text, never as HTML. */
  snippet: string
}

/** One report that matched the search query. */
export interface SearchHit {
  job_id: string
  filename: string
  status: JobStatus
  tlp_level?: string | null
  pap_level?: string | null
  created_at: string
  matches: SearchMatch[]
}

/** One page of GET /api/search, with the cursor of the next page when more follow. */
export interface SearchPage {
  hits: SearchHit[]
  nextCursor: string | null
}

// ── OpenCTI export (issue #1142, lot 2) ──────────────────────────────────────
// GET /api/export/opencti-destinations: the short list an analyst may choose
// from.  POST /api/jobs/{id}/export/opencti and its preview share the body
// `{"destination": "opencti"}`; the preview adds `bundle_sha256` and the push
// may repeat it to refuse a bundle that changed since the preview.

export interface DestinationChoice {
  name: string
  max_tlp: string
  max_pap: string
}

export type PreviewState = 'new' | 'joins' | 'ambiguous' | 'unverified'

export interface ExportPreviewObject {
  stix_id: string
  type: string
  name: string
  state: PreviewState
  opencti_id: string | null
  opencti_name: string | null
  reason: string | null
}

export interface ExportPreviewCounts {
  new: number
  joins: number
  ambiguous: number
  unverified: number
}

export interface ExportPreview {
  destination: string
  bundle_sha256: string
  checked_at: string
  objects: ExportPreviewObject[]
  counts: ExportPreviewCounts
}

/** The ledger row of a push: what the analyst sees after an export. */
export interface ExportResult {
  job_id: string
  destination: string
  status: 'pending' | 'sending' | 'delivered' | 'failed'
  idempotency_key: string
  attempts: number
  result: unknown | null
  error: string | null
}
