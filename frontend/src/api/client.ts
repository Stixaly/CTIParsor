// HTTP client for the API under /api. Each endpoint is one exported function, and
// all of them go through apiFetch: the session cookie, the CSRF token on a write,
// and a 401 ends the session (api/session.ts). A non-2xx answer throws: a bundle the
// STIX schemas refused becomes BundleRefusedError, any other status an Error whose
// message starts with the status code. Job and entity ids in paths are URL-encoded here.

import type { Job, JobPriority, ReportSource, ReportSourceChange, Entity, TextSelection, Relationship, StixBundle, BundleLedger, BundleLint, BundleMeta, BundleStatus, UnlinkedMalware, FinalizeAccepted, CancelResult, ExportMode, JobFunnel, CoverageResult, CoverageRule, CoverageReportRules, DetectionProposals, DetectionCorpus, CorpusConfig, CorpusRebuildSummary, CorpusSyncResult, FormatInfo, ExportFacets, ExportSelection, ExportAxis, LastRun, RuleLookupResult, ThresholdsInfo, AttackIndex, MitreEntry, BaselineIntake, BaselineStatus, EgressPreview, InferenceTestRequested, InferenceTestStatus, LlmDiagnostic, SearchPage, RerunRequest, RerunResult, JobComparison, DestinationChoice, ExportPreview, ExportResult } from '../types'

import { sessionEnded, withCsrf } from './session'
import { cacheBundle, dropBundle, cachedBundle, bundleEpoch } from './bundleCache'

const BASE = '/api'

/** `fetch` for the API: sends the session cookie, adds the CSRF token to a write,
 *  and sends the browser to the sign-in page on a 401 (src/api/session.ts). */
export async function apiFetch(input: string, init: RequestInit = {}): Promise<Response> {
  const headers = withCsrf(init.method, init.headers)
  const res = await fetch(input, { ...init, ...(headers ? { headers } : {}), credentials: 'same-origin' })
  if (res.status === 401) sessionEnded()
  return res
}

/** The STIX 2.1 schemas refused the bundle (409 from GET /bundle, POST /finalize
 *  and PATCH /jobs/{id}).  It exists, so it is not "not built yet"; and it is
 *  not served, so it is not a server fault either. */
export class BundleRefusedError extends Error {
  readonly errors: string[]

  constructor(status: number, errors: string[]) {
    super(`${status}: ${refusalText(errors)}`)
    this.name = 'BundleRefusedError'
    this.errors = errors
  }

  /** What to tell the analyst: the verdict and the first errors. */
  summary(max = 3): string {
    const shown = this.errors.slice(0, max)
    const more = this.errors.length - shown.length
    return [
      'The STIX 2.1 schemas refused this bundle:',
      ...shown.map(e => `• ${e}`),
      ...(more > 0 ? [`… and ${more} more`] : []),
    ].join('\n')
  }
}

export type OnDuplicate = 'ask' | 'create'

export interface ImportSettings {
  tlp_level: string | null
  pap_level: string | null
  extraction_scope: { preset: string; types: string[] } | null
  pipeline_mode: 'full' | 'enrich'
}

export interface DuplicateImportDetail {
  reason: 'duplicate'
  total: number
  requested: ImportSettings
  reports: (ImportSettings & { id: string; filename: string; created_at: string; status: string })[]
}

export class DuplicateImportError extends Error {
  constructor(readonly detail: DuplicateImportDetail) {
    super('Identical report content already exists.')
    this.name = 'DuplicateImportError'
  }
}

function duplicateDetail(body: string): DuplicateImportDetail | null {
  const validSettings = (value: ImportSettings | undefined) => {
    if (!value || !['full', 'enrich'].includes(value.pipeline_mode)) return false
    const scope = value.extraction_scope
    return (value.tlp_level === null || typeof value.tlp_level === 'string') &&
      (value.pap_level === null || typeof value.pap_level === 'string') &&
      (scope === null || (scope && typeof scope.preset === 'string' &&
        Array.isArray(scope.types) && scope.types.every(type => typeof type === 'string')))
  }
  try {
    const detail = (JSON.parse(body) as { detail?: DuplicateImportDetail } | null)?.detail
    if (detail?.reason === 'duplicate' && validSettings(detail.requested) &&
      Array.isArray(detail.reports) && detail.reports.length > 0 && detail.reports.length <= 5 &&
      Number.isSafeInteger(detail.total) && detail.total >= detail.reports.length &&
      detail.reports.every(report => validSettings(report) &&
        [report.id, report.filename, report.created_at, report.status].every(field => typeof field === 'string'))) {
      return detail
    }
  } catch {
    // Not JSON — an ordinary error.
  }
  return null
}

function refusalText(errors: string[]): string {
  return `the STIX 2.1 schemas refused this bundle${errors.length > 0 ? ` — ${errors[0]}` : ''}`
}

/** The errors of a `{"detail": {"validation": "invalid", "errors": [...]}}` body, or null. */
function refusedErrors(body: string): string[] | null {
  try {
    const detail: unknown = (JSON.parse(body) as { detail?: unknown } | null)?.detail
    if (detail !== null && typeof detail === 'object' && (detail as { validation?: unknown }).validation === 'invalid') {
      const errors = (detail as { errors?: unknown }).errors
      return Array.isArray(errors) ? errors.filter((e): e is string => typeof e === 'string') : []
    }
  } catch {
    // Not JSON — an ordinary error
  }
  return null
}

/** The error a non-2xx answer throws: the refusal body becomes BundleRefusedError,
 *  any other status an Error whose message starts with the status code.  `req`
 *  and the bundle revalidation (fetchBundle, #1064) share it. */
async function throwAnswerError(res: Response): Promise<never> {
  const msg = await res.text().catch(() => res.statusText)
  const duplicate = res.status === 409 ? duplicateDetail(msg) : null
  if (duplicate) throw new DuplicateImportError(duplicate)
  const refused = refusedErrors(msg)
  if (refused) throw new BundleRefusedError(res.status, refused)
  throw new Error(`${res.status}: ${msg}`)
}

export async function req<T>(path: string, init?: RequestInit): Promise<T> {
  // The caller's headers add to the JSON Content-Type; they must not replace it (#822).
  const { headers, ...rest } = init ?? {}
  const res = await apiFetch(`${BASE}${path}`, {
    ...rest,
    headers: { 'Content-Type': 'application/json', ...headers },
  })
  if (!res.ok) await throwAnswerError(res)
  return res.json()
}

/** Ask the server whether the session still holds; a 401 sends the browser to /login.
 *  For a stream (EventSource) that was refused and tells nothing else. */
export async function checkSession(): Promise<void> {
  try {
    await apiFetch(`${BASE}/auth/me`)
  } catch {
    // Unreachable server: nothing to learn
  }
}

// Jobs
/** Every job, newest first.  The server answers in pages of 500 (#1233): they are read to the last (#1666). */
export async function fetchJobs(): Promise<Job[]> {
  const jobs: Job[] = []
  let cursor: string | null = null
  do {
    const query: string = cursor === null ? '' : `?${new URLSearchParams({ limit: '500', cursor })}`
    const res = await apiFetch(`${BASE}/jobs${query}`)
    if (!res.ok) await throwAnswerError(res)
    jobs.push(...await res.json() as Job[])
    cursor = res.headers.get('X-Next-Cursor')
  } while (cursor)
  return jobs
}

/** One page of GET /api/search (ADR-0115, #688): the reports matching `q`, and the
 *  X-Next-Cursor of the next page when more follow (null on the last one). */
export async function searchReports(q: string, limit = 20, cursor?: string): Promise<SearchPage> {
  const params = new URLSearchParams({ q, limit: String(limit) })
  if (cursor) params.set('cursor', cursor)
  const res = await apiFetch(`${BASE}/search?${params}`)
  if (!res.ok) throw new Error(`${res.status}: ${await res.text().catch(() => res.statusText)}`)
  return { hits: await res.json() as SearchPage['hits'], nextCursor: res.headers.get('X-Next-Cursor') }
}
export const fetchJob = (id: string) => req<Job>(`/jobs/${encodeURIComponent(id)}`)

type RelatedStrength = 'strong' | 'medium' | 'weak'

export interface RelatedReports {
  state: 'matches' | 'no_matches' | 'nothing_to_compare'
  reports: {
    job_id: string
    filename: string
    counts: Record<RelatedStrength, number>
    evidence: { entity_type: string; value: string; strength: RelatedStrength }[]
  }[]
  truncated: boolean
  source_limited: boolean
  compared_values: number
  excluded: {
    benign: number
    common: number
    oversized: number
    blank: number
    probe_limited: number
    reruns: number
    identical_imports: number
  }
}

/** The report id is unknown: a state to show, not a failure to retry (#694). */
export class ReportNotFoundError extends Error {}

/** Related evidence for an analysed report; null means the analysis is not ready. */
export async function fetchRelatedReports(id: string, signal?: AbortSignal): Promise<RelatedReports | null> {
  const res = await apiFetch(`${BASE}/jobs/${encodeURIComponent(id)}/related`, { signal })
  if (res.status === 409) return null
  if (res.status === 404) throw new ReportNotFoundError('Report not found')
  if (!res.ok) await throwAnswerError(res)
  return res.json()
}

export const updateJobStatus = (id: string, status: string) =>
  req<{ status: string }>(`/jobs/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ status }) })
/** Full finalize — Stages 4-5, then the job is completed.  Used by the manual Finalize
 *  button.  Async (#1063): the request queues the rebuild and answers 202; call
 *  waitForBundleCurrent to know when the worker published the new bundle. */
export const finalizeJob = (id: string) =>
  req<FinalizeAccepted>(`/jobs/${encodeURIComponent(id)}/finalize`, { method: 'POST' })

/** Quick finalize — Stages 4-5 without completing the job, used by the debounced
 *  auto-finalize.  Keeps the bundle up-to-date after every entity/relationship
 *  change; the report keeps its status.  Async (#1063) as finalizeJob: 202. */
export const finalizeJobQuick = (id: string) =>
  req<FinalizeAccepted>(`/jobs/${encodeURIComponent(id)}/finalize?quick=true`, { method: 'POST' })

/** GET /api/jobs/{id}/bundle/status (#1063): the job's revisions and whether the stored
 *  bundle is the one the current rows build — stale while a rebuild is pending,
 *  running or failed, or the rows moved past the built bundle.  `signal` aborts the
 *  request itself (#1231). */
export const fetchBundleStatus = (id: string, signal?: AbortSignal) =>
  req<BundleStatus>(`/jobs/${encodeURIComponent(id)}/bundle/status`, { signal })

/** The DOMException `fetch` rejects with when a signal aborts — same name, same shape. */
function abortError(): DOMException {
  return new DOMException('The operation was aborted.', 'AbortError')
}

/** Stops an async loop that takes a `signal`: called before every turn, so an aborted
 *  wait never sends the next request (#1231). */
function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw abortError()
}

/** `setTimeout` as a promise, but one a `signal` can cut short: on abort the timer is
 *  cleared and the promise rejects with an AbortError instead of resolving late (#1231). */
function abortableDelay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(abortError()); return }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    const onAbort = () => { clearTimeout(timer); reject(abortError()) }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

/** Poll /bundle/status until the stored bundle is current (the async finalize's rebuild
 *  published it), or `timeoutMs` passes.  Resolves false on timeout — a `bundle_ready`
 *  SSE event says the same then.  The finalize request itself never waits on the rebuild.
 *  `signal` (#1231) stops the wait where it stands and the promise rejects with an
 *  AbortError: the signal is checked before every request (an aborted wait sends nothing
 *  more), passed to each fetch (an in-flight request aborts), and cuts the wait between
 *  two polls short.  Callers that do not care already `.catch(() => false)`. */
export async function waitForBundleCurrent(
  id: string,
  { timeoutMs = 120_000, intervalMs = 1_000, signal }: { timeoutMs?: number; intervalMs?: number; signal?: AbortSignal } = {},
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    throwIfAborted(signal)
    if (!(await fetchBundleStatus(id, signal)).bundle_stale) return true
    if (Date.now() >= deadline) return false
    await abortableDelay(intervalMs, signal)
  }
}
export const deleteJob = (id: string) =>
  req<{ deleted: string }>(`/jobs/${encodeURIComponent(id)}`, { method: 'DELETE' })

/** POST /api/jobs/{id}/cancel (#1150): stop a queued or processing job.  Its status
 *  becomes `cancelled` and its run leaves without writing anything — the source
 *  document is kept, so rerunJob runs the report again.  409 when the job is not
 *  queued or processing (its own terminal state stands). */
export const cancelJob = (id: string) =>
  req<CancelResult>(`/jobs/${encodeURIComponent(id)}/cancel`, { method: 'POST' })

/** PUT /api/jobs/{id}/priority (#683): change the place of a waiting report in the queue.
 *  409 once a worker has started it. */
export const setJobPriority = (id: string, priority: JobPriority) =>
  req<{ job_id: string; priority: JobPriority }>(`/jobs/${encodeURIComponent(id)}/priority`,
    { method: 'PUT', body: JSON.stringify({ priority }) })

/** GET /api/jobs/{id}/source-info (#978): the source of the report, as its Report states it. */
export const fetchSourceInfo = (id: string) =>
  req<ReportSource>(`/jobs/${encodeURIComponent(id)}/source-info`)

/** PUT /api/jobs/{id}/source-info (#978): replace the publisher, address and reliability; null clears one.
 *  409 while the job is uploaded, queued or processing. */
export const setSourceInfo = (id: string, body: ReportSourceChange) =>
  req<ReportSource>(`/jobs/${encodeURIComponent(id)}/source-info`, { method: 'PUT', body: JSON.stringify(body) })

/** POST /api/jobs/{id}/rerun (#690): re-run the report as a child job — the parent
 *  stays consultable.  Answers 202 with the child's id; `body` carries the optional
 *  run label, the allow-listed run_config_overrides (a key outside the allow-list is
 *  a 400 naming the rejected keys) and the explicit inherit_decisions. */
export const rerunJob = (id: string, body: RerunRequest = {}) =>
  req<RerunResult>(`/jobs/${encodeURIComponent(id)}/rerun`, { method: 'POST', body: JSON.stringify(body) })

/** GET /api/jobs/{a}/compare/{b} (#687): the directed diff of the two stored bundles,
 *  matched by semantic identity (type + normalized values, refs resolved), never by
 *  technical STIX id.  409 with a reason when either bundle is absent or invalid. */
export const compareJobs = (a: string, b: string) =>
  req<JobComparison>(`/jobs/${encodeURIComponent(a)}/compare/${encodeURIComponent(b)}`)
/** GET /api/jobs/{id}/bundle (#1064): the stored bundle, revalidated in memory.
 *  For display: it comes without the bytes of its attached files (#1405), each
 *  replaced by its size.  A download reads fetchBundleWithVerdict instead.
 *  The server answers `Cache-Control: no-store` — a bundle can be TLP:RED, so
 *  the browser keeps no copy on disk — and the page holds the last bundle it
 *  fetched (one entry, src/api/bundleCache.ts) and sends `If-None-Match`
 *  itself: a 304 answers with the cached object, a 200 replaces the entry.
 *  A response that crosses a session end (sign-out, a 401) is returned to its
 *  caller but never cached: the cache's epoch moves on with the session, and
 *  cacheBundle stores only while the epoch read before the request is current.
 *  With a `mode` the export is built on demand and never stored: no cache, no
 *  `If-None-Match`.  The errors are the ones `req` throws. */
export async function fetchBundle(id: string, mode?: ExportMode): Promise<StixBundle> {
  const path = `/jobs/${encodeURIComponent(id)}/bundle?${mode ? `mode=${mode}` : 'attachments=omit'}`
  if (mode) return req<StixBundle>(path)
  // The epoch before the request (#1064, security review): a session end bumps it
  // and drops the entry, so a response that crosses one is returned to its caller
  // but never cached — cacheBundle stores it only while this epoch is current.
  const epoch = bundleEpoch()
  const cached = cachedBundle(id)
  const res = await apiFetch(`${BASE}${path}`, cached ? { headers: { 'If-None-Match': cached.etag } } : {})
  if (res.status === 304) {
    // A 304 vouches for the entry the page holds — but the entry may be gone: the
    // session ended during the call (the epoch moved on) or another call dropped
    // it.  Then re-fetch once without the tag, like a first fetch; a second 304
    // answers a request that named nothing.
    if (bundleEpoch() !== epoch || !cachedBundle(id)) {
      const retry = await apiFetch(`${BASE}${path}`)
      if (retry.status === 304) throw new Error('304 without a cached bundle')
      // Cached under the epoch read before the first request: when the session
      // ended during the call, the retry's answer reaches its caller but not the cache.
      return serveFreshBundle(retry, id, epoch)
    }
    if (!cached) throw new Error('304 without a cached bundle')
    return cached.bundle
  }
  return serveFreshBundle(res, id, epoch)
}

/** The first-fetch handling of a bundle answer: a 200 replaces the entry, tagged
 *  with *epoch* — the generation read before the request, so a late answer across
 *  a session end is returned but not cached (#1064) — and an error drops the entry
 *  and throws, as `req` does. */
async function serveFreshBundle(res: Response, id: string, epoch: number): Promise<StixBundle> {
  if (!res.ok) {
    dropBundle(id)
    await throwAnswerError(res)
  }
  const bundle = await res.json() as StixBundle
  const etag = res.headers.get('etag')
  if (etag) cacheBundle(id, etag, bundle, epoch)
  else dropBundle(id)   // no tag to revalidate with: not a session end
  return bundle
}

/** GET /api/jobs/{id}/bundle with the `X-Bundle-Validation` / `X-Export-Mode`
 *  headers (ADR-0111, #930): the verdict the UI shows next to the download.
 *  `mode` asks for the other export (built on demand, never stored).  The whole
 *  bundle, attached files included. */
export async function fetchBundleWithVerdict(
  id: string, mode?: ExportMode,
): Promise<{ bundle: StixBundle; validation: string; exportMode: string }> {
  const res = await apiFetch(`${BASE}/jobs/${encodeURIComponent(id)}/bundle${mode ? `?mode=${mode}` : ''}`)
  if (!res.ok) {
    const msg = await res.text().catch(() => res.statusText)
    const refused = refusedErrors(msg)
    if (refused) throw new BundleRefusedError(res.status, refused)
    throw new Error(`${res.status}: ${msg}`)
  }
  return {
    bundle: await res.json(),
    validation: res.headers.get('x-bundle-validation') ?? 'unknown',
    exportMode: res.headers.get('x-export-mode') ?? 'all',
  }
}

/** GET /api/jobs/{id}/bundle/signed (#692): the export and its signature in one ZIP, kept as the
 *  server wrote it — a file written again here would no longer match its signature. */
export async function downloadSignedBundle(id: string): Promise<{ blob: Blob; filename: string }> {
  const res = await apiFetch(`${BASE}/jobs/${encodeURIComponent(id)}/bundle/signed`)
  if (!res.ok) await throwAnswerError(res)
  const filename = /;\s*filename="([^"]+)"/i.exec(res.headers.get('content-disposition') ?? '')?.[1]
  return { blob: await res.blob(), filename: filename ?? 'bundle_stix_signed.zip' }
}

/** GET /api/jobs/{id}/bundle/meta (ADR-0111): the verdict, the stored export
 *  mode and the review counts, before the analyst chooses an export. */
export const fetchBundleMeta = (id: string) => req<BundleMeta>(`/jobs/${encodeURIComponent(id)}/bundle/meta`)
/** What Stage 4 did with each review row (ADR-0061).  Resolves to null when the
 *  stored bundle has no ledger (built before it existed) or there is no bundle. */
export const fetchBundleLedger = async (id: string): Promise<BundleLedger | null> => {
  try {
    return await req<BundleLedger>(`/jobs/${encodeURIComponent(id)}/bundle/ledger`)
  } catch (e) {
    if (e instanceof Error && e.message.startsWith('404')) return null
    throw e
  }
}
export const fetchBundleLint = (id: string) => req<BundleLint>(`/jobs/${encodeURIComponent(id)}/bundle/lint`)
/** The malware rows no relationship of the stored bundle cites, or why that is not known (#1394). */
export const fetchUnlinkedMalware = (id: string) =>
  req<UnlinkedMalware>(`/jobs/${encodeURIComponent(id)}/review/unlinked-malware`)

/** Per-stage volumes of one report (ADR-0109): sorties et retraits par raison par
 *  étape, sans gold — shown on the report page.  Resolves to null when the job has
 *  no stage report yet. */
export const fetchJobFunnel = async (id: string): Promise<JobFunnel | null> => {
  try {
    return await req<JobFunnel>('/jobs/' + encodeURIComponent(id) + '/funnel')
  } catch (e) {
    if (e instanceof Error && e.message.startsWith('404')) return null
    throw e
  }
}
/** Returns the URL to stream the original uploaded file (PDF, DOCX, …). */
export const sourceUrl  = (id: string) => `/api/jobs/${encodeURIComponent(id)}/source`

/** The readable summary of a report (ADR-0114): `markdown` (default) or `html`.
 *  A plain URL, like detectionsExportUrl: the session cookie rides along, so an
 *  <a download> or a window.open can use it directly. */
export const summaryUrl = (jobId: string, format: 'markdown' | 'html' = 'markdown') =>
  `/api/jobs/${encodeURIComponent(jobId)}/summary?format=${format}`

/** Download name of the Markdown summary: `<report>_summary.md`, ASCII — the
 *  same rule as the server's `filename=` in Content-Disposition (a header is
 *  latin-1, so a Unicode report name cannot go there as it is; the UTF-8 form
 *  travels in `filename*`, #922/ADR-0103). A blank or extension-only name falls
 *  back to "report" (#630). */
export function summaryFilename(originalFilename?: string | null): string {
  const stem = (originalFilename ?? '').trim().replace(/\.[^.]+$/, '').replace(/^\.+/, '')
  const folded = stem.normalize('NFKD').replace(/[\u0300-\u036f]/g, '')
  const base = folded.replace(/[^A-Za-z0-9_-]/g, '_').replace(/^_+|_+$/g, '').slice(0, 80)
  return `${base || 'report'}_summary.md`
}

export const NAVIGATOR_DOMAINS = {
  'enterprise-attack': 'Enterprise',
  'mobile-attack': 'Mobile',
  'ics-attack': 'ICS',
} as const

export type NavigatorDomain = keyof typeof NAVIGATOR_DOMAINS

export const navigatorUrl = (jobId: string, domain: NavigatorDomain) =>
  `/api/jobs/${encodeURIComponent(jobId)}/navigator?domain=${domain}`

export const navigatorFilename = (domain: NavigatorDomain, originalFilename?: string | null) =>
  summaryFilename(originalFilename).replace(/_summary\.md$/, `_${domain}_layer.json`)

export async function downloadNavigatorLayer(
  jobId: string, domain: NavigatorDomain, originalFilename?: string | null,
): Promise<{ blob: Blob; filename: string; empty: boolean; skipped: number }> {
  const res = await apiFetch(navigatorUrl(jobId, domain))
  if (!res.ok) await throwAnswerError(res)
  const disposition = res.headers.get('content-disposition') ?? ''
  let filename = /;\s*filename="([^"]+)"/i.exec(disposition)?.[1] ?? navigatorFilename(domain, originalFilename)
  const encoded = /;\s*filename\*=UTF-8''([^;]+)/i.exec(disposition)?.[1]
  if (encoded) {
    try {
      filename = decodeURIComponent(encoded)
    } catch {
      // Retain the ASCII filename if the extended value is malformed.
    }
  }
  return {
    blob: await res.blob(),
    filename,
    empty: res.headers.get('X-Navigator-Techniques') === '0',
    // A decimal count only: anything else (absent, '1.5', '0x10', 'Infinity') shows no count.
    skipped: /^[0-9]+$/.test(res.headers.get('X-Navigator-Skipped') ?? '')
      ? Number(res.headers.get('X-Navigator-Skipped'))
      : 0,
  }
}

// Upload
export interface UploadOptions {
  tlpLevel?: string
  papLevel?: string
  onDuplicate?: OnDuplicate
  /** Enrich mode (ADR-0090): the analyst's STIX 2.1 bundle, and the report to scope it to. */
  baselineStix?: File
  baselineReportId?: string
}

export async function uploadFile(file: File, options?: UploadOptions): Promise<{ job_id: string; filename: string }> {
  const form = new FormData()
  form.append('file', file)
  if (options?.tlpLevel) form.append('tlp_level', options.tlpLevel)
  if (options?.papLevel) form.append('pap_level', options.papLevel)
  if (options?.baselineStix) form.append('baseline_stix', options.baselineStix)
  if (options?.baselineReportId) form.append('baseline_report_id', options.baselineReportId)
  if (options?.onDuplicate) form.append('on_duplicate', options.onDuplicate)
  const res = await apiFetch(`${BASE}/upload`, { method: 'POST', body: form })
  if (!res.ok) await throwAnswerError(res)
  return res.json()
}

// Enrich mode (ADR-0090) — the analyst's STIX 2.1 bundle, read before a job exists.
// Multipart, so not req(): it would force a JSON content type.

/** What an import of this bundle would keep and drop.  `reportId` picks one of
 *  the bundle's reports when it holds several (`needs_report_choice`). */
export async function inspectBaseline(file: File, reportId?: string): Promise<BaselineIntake> {
  const form = new FormData()
  form.append('file', file)
  if (reportId) form.append('report_id', reportId)
  const res = await apiFetch(`${BASE}/baselines/inspect`, { method: 'POST', body: form })
  if (!res.ok) throw new Error(`${res.status}: ${await res.text()}`)
  return res.json()
}

export const fetchBaselineStatus = () => req<BaselineStatus>('/baselines/status')
/** What the TLP egress policy allows for `tlp` (absent = the default marking), without sending anything. */
export const fetchEgress = (tlp: string | null) =>
  req<EgressPreview>(`/llm/egress${tlp ? `?tlp=${encodeURIComponent(tlp)}` : ''}`)
/** The install-level LLM diagnostic (ADR-0112): provider, probes, egress, whether Stage 3 would run. No secret. */
export const fetchLlmDiagnostic = () => req<LlmDiagnostic>('/llm/diagnostic')
/** POST /api/llm/diagnostic/refresh (#1442): asks the worker that runs the probes to evaluate them again.
 *  Answers 202 with the time of the request; 429 beyond 10 a minute. */
export const refreshLlmDiagnostic = () => req<{ requested_at: string }>('/llm/diagnostic/refresh', { method: 'POST' })

/** A test the server refused to start: `status` 403 (not an administrator), 409 (no worker, or a test is
 *  under way), 429 (the last one ended under 30 s ago, `retryAfter` seconds), or another. */
export class InferenceTestError extends Error {
  readonly status: number
  readonly retryAfter: number | null

  constructor(status: number, message: string, retryAfter: number | null = null) {
    super(message)
    this.name = 'InferenceTestError'
    this.status = status
    this.retryAfter = retryAfter
  }
}

/** POST /api/llm/inference-test (#1445): asks a worker to test the text and the vision model now.
 *  With `candidate` (#1450), it tests that provider and model before they are saved; without it, the active settings.
 *  With `figures` (#1452), it tests the figures' provider and model too: the server keeps only the last test, and a
 *  proof counts only for the pair it asked for.  Answers 202 with the request id; the answer comes from GET /llm/inference-test. */
export async function requestInferenceTest(candidate?: { provider: string; model: string },
  figures?: { provider: string; model: string }): Promise<InferenceTestRequested> {
  const res = candidate === undefined
    ? await apiFetch(`${BASE}/llm/inference-test`, { method: 'POST' })
    : await apiFetch(`${BASE}/llm/inference-test`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        provider: candidate.provider,
        model: candidate.model,
        ...(figures === undefined ? {} : { vision_provider: figures.provider, vision_model: figures.model }),
      }),
    })
  if (!res.ok) {
    const msg = await res.text().catch(() => res.statusText)
    const retry = Number.parseInt(res.headers.get('Retry-After') ?? '', 10)
    throw new InferenceTestError(res.status, errorDetail(new Error(`${res.status}: ${msg}`)),
      Number.isFinite(retry) && retry > 0 ? retry : null)
  }
  return res.json()
}
/** The state of the last inference test and its two answers (#1445). Starts nothing. */
export const fetchInferenceTest = () => req<InferenceTestStatus>('/llm/inference-test')
export const fetchBaselineIntake = (jobId: string) => req<BaselineIntake>(`/jobs/${encodeURIComponent(jobId)}/baseline/intake`)

// NER cutoffs and the server's auto-accept level (ADR-0051, ADR-0058)
export const fetchThresholds = () => req<ThresholdsInfo>('/thresholds')

// Entities
export const fetchEntities = (jobId: string) =>
  req<Entity[]>(`/jobs/${encodeURIComponent(jobId)}/entities`)
export const updateEntity = (jobId: string, entityId: string, patch: object) =>
  req<Entity>(`/jobs/${encodeURIComponent(jobId)}/entities/${encodeURIComponent(entityId)}`, {
    method: 'PATCH', body: JSON.stringify(patch),
  })
export const createEntity = (jobId: string, body: {
  value: string; entity_type: string; context?: string; confidence?: number; source?: string; mitre_id?: string | null
  /** The passage it was read in (#1396): refused with a 409 when the report holds something else there. */
  selection?: TextSelection
}) =>
  req<Entity>(`/jobs/${encodeURIComponent(jobId)}/entities`, { method: 'POST', body: JSON.stringify(body) })
export const acceptAllPendingEntities = (jobId: string) =>
  req<{ accepted: number }>(`/jobs/${encodeURIComponent(jobId)}/entities/accept-pending`, { method: 'POST' })

/**
 * Bulk accept / reject / reset all entities of a given type in one request.
 *
 * action : 'accept' | 'reject' | 'reset'
 * scope  : 'pending' (default — only NULL rows) | 'all' (every row of that type)
 */
export const bulkUpdateEntities = (
  jobId: string,
  entity_type: string,
  action: 'accept' | 'reject' | 'reset',
  scope: 'pending' | 'all' = 'pending',
) =>
  req<{ updated: number; entity_type: string; action: string; scope: string }>(
    `/jobs/${encodeURIComponent(jobId)}/entities/bulk`,
    { method: 'POST', body: JSON.stringify({ entity_type, action, scope }) },
  )

// Relationships
export const fetchRelationships = (jobId: string) =>
  req<Relationship[]>(`/jobs/${encodeURIComponent(jobId)}/relationships`)
export const createRelationship = (jobId: string, body: {
  source_value: string; relationship_type: string; target_value: string; confidence?: number; evidence_text?: string | null
  evidence_label?: 'observed' | 'reported' | 'assessed' | 'inferred' | 'gap'
}) =>
  req<Relationship>(`/jobs/${encodeURIComponent(jobId)}/relationships`, { method: 'POST', body: JSON.stringify(body) })
export const updateRelationship = (jobId: string, relId: string, patch: object) =>
  req<Relationship>(`/jobs/${encodeURIComponent(jobId)}/relationships/${encodeURIComponent(relId)}`, {
    method: 'PATCH', body: JSON.stringify(patch),
  })
export const deleteRelationship = (jobId: string, relId: string) =>
  req<{ deleted: string }>(`/jobs/${encodeURIComponent(jobId)}/relationships/${encodeURIComponent(relId)}`, { method: 'DELETE' })
/** Decide many relationships in one call — a review group (ADR-0065).  Stored
 *  as `human_bulk`, which calibration does not read. */
export const bulkUpdateRelationships = (
  jobId: string,
  ids: string[],
  action: 'accept' | 'reject' | 'reset',
) =>
  req<{ updated: number; action: string }>(`/jobs/${encodeURIComponent(jobId)}/relationships/bulk`, {
    method: 'POST', body: JSON.stringify({ ids, action }),
  })

/** The ATT&CK index of the release the API runs (ADR-0087): the selected
 *  track's mitre_index.json, its version in the X-Attack-Release header. */
export async function fetchAttackIndex(): Promise<AttackIndex> {
  const res = await apiFetch(`${BASE}/attack/index`)
  if (!res.ok) throw new Error(`${res.status}: ${await res.text().catch(() => res.statusText)}`)
  const body = await res.json() as { techniques?: MitreEntry[]; tactics?: MitreEntry[] }
  return {
    release: res.headers.get('X-Attack-Release'),
    techniques: body.techniques ?? [],
    tactics: body.tactics ?? [],
  }
}

// Detection coverage (ADR-0006)
export const fetchCoverage = (jobId: string) =>
  req<CoverageResult>(`/jobs/${encodeURIComponent(jobId)}/coverage`)
export const fetchCoverageRules = (jobId: string, techniqueId: string) =>
  req<{ technique_id: string; rules: CoverageRule[] }>(`/jobs/${encodeURIComponent(jobId)}/coverage/${encodeURIComponent(techniqueId)}/rules`)
/** Every rule linkable to a report, in every format, grouped by technique — the
 *  unranked tag join. Backs the coverage page's selection set (ADR-0022). */
export const fetchCoverageReportRules = (jobId: string) =>
  req<CoverageReportRules>(`/jobs/${encodeURIComponent(jobId)}/coverage/rules`)
/** Rules ranked by the report's own observables, with match evidence (ADR-0014) —
 *  backs the Review "Detections" tab. */
export const fetchDetectionProposals = (jobId: string, limit = 200) =>
  req<DetectionProposals>(`/jobs/${encodeURIComponent(jobId)}/detections/proposals?limit=${limit}`)
/** URL that streams a ZIP of every detected rule (bodies) for a report, in every
 *  format. For an arbitrary subset use `downloadExportSelection` (ADR-0022). */
export const detectionsExportUrl = (jobId: string) =>
  `/api/jobs/${encodeURIComponent(jobId)}/detections/export`
export const fetchDetectionCorpora = () =>
  req<{ corpora: DetectionCorpus[] }>(`/detection-corpora`)

// Settings — detection-corpora management (ADR-0007)
export const fetchCorpora = () =>
  req<{ corpora: CorpusConfig[] }>('/settings/corpora')
export const fetchFormats = () =>
  req<{ formats: FormatInfo[] }>('/settings/formats')
export const addCorpus = (body: { name: string; adapter: string; git?: string; tarball?: string; subdir?: string; license?: string; priority?: number; private?: boolean }) =>
  req<{ ok: boolean; warning: string | null; corpora: CorpusConfig[] }>('/settings/corpora', { method: 'POST', body: JSON.stringify(body) })
export const setCorpusEnabled = (name: string, enabled: boolean) =>
  req<{ ok: boolean; corpora: CorpusConfig[] }>(`/settings/corpora/${encodeURIComponent(name)}`, { method: 'PATCH', body: JSON.stringify({ enabled }) })
export const removeCorpus = (name: string) =>
  req<{ ok: boolean; corpora: CorpusConfig[] }>(`/settings/corpora/${encodeURIComponent(name)}`, { method: 'DELETE' })
export const syncCorpus = (name: string) =>
  req<CorpusSyncResult>(`/settings/corpora/${encodeURIComponent(name)}/sync`, { method: 'POST' })
export const rebuildCorpora = () =>
  req<CorpusRebuildSummary>('/settings/corpora/rebuild', { method: 'POST' })

// ── Relationship Policy ───────────────────────────────────────────────────────
export const getRelationshipPolicy = () =>
  req<Record<string, unknown>>('/relationship-policy')

export const putRelationshipPolicy = (policy: Record<string, unknown>) =>
  req<Record<string, unknown>>('/relationship-policy', {
    method: 'PUT',
    body: JSON.stringify(policy),
  })

// Per-rule synthesis accounting from the most recent bundle (ADR-0026) — what
// each pinned rule actually produced on the last run.
export const getPolicyLastRun = () =>
  req<LastRun>('/relationship-policy/last-run')


export function fetchExportFacets(jobId: string): Promise<ExportFacets> {
  return req<ExportFacets>(`/jobs/${encodeURIComponent(jobId)}/detections/export/facets`)
}

// Returns a full URL rather than calling req() because the browser must handle
// the ZIP download natively (via <a download>), not parse a JSON response.
export function buildExportUrl(jobId: string, sel: ExportSelection): string {
  const params = new URLSearchParams()
  for (const axis of Object.keys(sel) as ExportAxis[]) {
    for (const value of sel[axis]) {
      params.append(axis, value)
    }
  }
  const qs = params.toString()
  return `${BASE}/jobs/${encodeURIComponent(jobId)}/detections/export${qs ? `?${qs}` : ''}`
}

/** POST the selected rule ids and hand back the ZIP as a blob.
 *  Unlike the axis-filtered GET (buildExportUrl), an arbitrary rule set cannot
 *  ride on <a href> query params — 9k ids exceed any URL limit — so the caller
 *  triggers the download itself from the returned blob (ADR-0022). */
export async function downloadExportSelection(
  jobId: string,
  ruleIds: string[],
): Promise<{ blob: Blob; filename: string }> {
  const res = await apiFetch(`${BASE}/jobs/${encodeURIComponent(jobId)}/detections/export`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ rule_ids: ruleIds }),
  })
  if (!res.ok) {
    const msg = await res.text().catch(() => res.statusText)
    throw new Error(`${res.status}: ${msg}`)
  }
  const disposition = res.headers.get('content-disposition') ?? ''
  const match = disposition.match(/filename="([^"]+)"/)
  const filename = match ? match[1] : 'detection_rules.zip'
  return { blob: await res.blob(), filename }
}

// Alternative ingestion — pasted text and captured web pages (ADR-0029).
// Both land in the same job queue as an uploaded file.

export interface IngestResponse {
  job_id: string
  filename: string
  status: string
}

export interface UrlIngestResponse extends IngestResponse {
  source_url: string
  blocked_requests: number
}

export const ingestText = (body: {
  text: string
  title?: string | null
  tlp_level?: string | null
  pap_level?: string | null
  on_duplicate?: OnDuplicate
  /** Enrich mode (ADR-0090): the text of the analyst's STIX 2.1 bundle. */
  baseline_bundle?: string | null
  baseline_report_id?: string | null
}) => req<IngestResponse>('/ingest/text', { method: 'POST', body: JSON.stringify(body) })

export const ingestUrl = (body: {
  url: string
  enable_js?: boolean
  tlp_level?: string | null
  pap_level?: string | null
  on_duplicate?: OnDuplicate
  baseline_bundle?: string | null
  baseline_report_id?: string | null
}) => req<UrlIngestResponse>('/ingest/url', { method: 'POST', body: JSON.stringify(body) })

/**
 * Pull the human-readable message out of an Error thrown by `req`.
 *
 * `req` throws `Error("<status>: <raw body>")` and FastAPI's body is
 * `{"detail": "..."}`, so a raw message reaches the user as
 * `400: {"detail":"Port 11434 is not allowed."}`.  This unwraps both layers and
 * falls back to the original message when the body is not FastAPI JSON.  A
 * bundle the schemas refused carries an object `detail`: it reads as the
 * refusal and its first error.
 */
export function errorDetail(err: unknown): string {
  if (!(err instanceof Error)) {
    return String(err)
  }
  if (err instanceof BundleRefusedError) {
    return refusalText(err.errors)
  }
  const idx = err.message.indexOf(': ')
  if (idx === -1) {
    return err.message
  }
  const body = err.message.slice(idx + 2)
  const refused = refusedErrors(body)
  if (refused) {
    return refusalText(refused)
  }
  try {
    const parsed: unknown = JSON.parse(body)
    if (
      parsed !== null &&
      typeof parsed === 'object' &&
      'detail' in parsed &&
      typeof (parsed as { detail: unknown }).detail === 'string' &&
      (parsed as { detail: string }).detail.length > 0
    ) {
      return (parsed as { detail: string }).detail
    }
  } catch {
    // Not JSON — fall through to raw body
  }
  // An empty body (the dev proxy's answer when the API is down) left "500: ".
  return body.trim().length > 0 ? body : `HTTP ${err.message.slice(0, idx)}`
}

/** Metadata for arbitrary canonical rule ids — and their bodies on demand.
 *  Not scoped to a job: the proposals panel shows rules outside the report's
 *  ATT&CK tag join by construction. At most 500 ids per call. */
export const lookupRules = (ruleIds: string[], includeBody = false) =>
  req<RuleLookupResult>('/rules/lookup', {
    method: 'POST',
    body: JSON.stringify({ rule_ids: ruleIds, include_body: includeBody }),
  })

// ── OpenCTI export (issue #1142, lot 2) ──────────────────────────────────────
// GET /api/export/opencti-destinations: the short list an analyst may choose
// from.  The preview and the push of POST /api/jobs/{id}/export/opencti both
// take the body { destination } (the push may add bundle_sha256).

/** The administered destinations an analyst may export to: name, max_tlp and max_pap,
 *  sorted by name (analyst, open). */
export const listOpenCtiDestinations = () =>
  req<DestinationChoice[]>('/export/opencti-destinations')

/** Read candidate OpenCTI matches for the named objects of a validated bundle
 *  (analyst, 10/minute).  Returns the preview the UI shows the analyst before
 *  exporting. */
export const previewOpenCtiExport = (jobId: string, destination: string) =>
  req<ExportPreview>(`/jobs/${encodeURIComponent(jobId)}/export/opencti/preview`, {
    method: 'POST',
    body: JSON.stringify({ destination }),
  })

/** Push the stored, validated bundle to an administered destination (analyst,
 *  10/minute).  `bundleSha256` is the value the preview returned for the exact
 *  stored bytes: when provided and it differs, the server refuses the push with
 *  409 before any network call.  Absent, no check (backwards compatible). */
export const exportToOpenCti = (jobId: string, destination: string, bundleSha256?: string) => {
  const body: { destination: string; bundle_sha256?: string } = { destination }
  if (bundleSha256) body.bundle_sha256 = bundleSha256
  return req<ExportResult>(`/jobs/${encodeURIComponent(jobId)}/export/opencti`, {
    method: 'POST',
    body: JSON.stringify(body),
  })
}
