// The "Installation" page (route /install, ADR-0112, issue #939): reads
// GET /api/llm/diagnostic and says what runs, what is skipped and why — the
// provider, whether its model answers, whether the image probe passes, whether
// the default marking may leave the machine — then the qualified configuration
// of ADR-0159 to copy, and the link to docs/configuration.md.  The route never
// returns a secret, so the page shows it as it is.  Refresh asks the worker that
// runs the probes to evaluate them again, and waits for its answer (#1442).  An administrator can also
// run the inference test on demand: a worker calls the text and vision models once, and both answers
// are shown apart (#1445).

import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { Activity, AlertTriangle, CheckCircle2, Loader2, XCircle } from 'lucide-react'
import { fetchLlmDiagnostic, refreshLlmDiagnostic, errorDetail, fetchInferenceTest, requestInferenceTest, InferenceTestError } from '../api/client'
import { useAuth } from '../context/AuthContext'
import type { EvaluatedBy, InferenceStep, InferenceTestRequested, InferenceTestStatus, LlmDiagnostic, ModelProbe, ModelSuggestion, VisionStatus } from '../types'

const SERIF = "'Source Serif 4', Georgia, serif"
const MONO = "'JetBrains Mono', ui-monospace, monospace"

// After Refresh on a role `api` page: poll the diagnostic every 2 s, 20 s at most (#1442).
const WORKER_POLL_MS = 2_000
const WORKER_WAIT_MS = 20_000

// While the inference test is queued or running: read it every 2 s; the reads stop after 3 failures in a row (#1445).
const INFERENCE_POLL_MS = 2_000
const INFERENCE_MAX_READ_ERRORS = 3

// The qualified configuration of ADR-0159 — the one documented place is
// docs/configuration.md#qualified-for-10; this block is the copy of it.
const QUALIFIED_ENV = `LLM_PROVIDER=vllm
VLLM_BASE_URL=http://<server>:8000
VLLM_MODEL=mistral-5-nano
VLLM_ENABLE_THINKING=true
LLM_TEMPERATURE=0.6
LLM_SEED=13
LLM_TIMEOUT=600
LLM_MAX_OUTPUT_TOKENS=16384
LLM_MAX_RESPONSE_LENGTH=100000
LLM_PARALLELISM=4
VISION_PROVIDER=vllm
VISION_TIMEOUT_S=600
VISION_CONCURRENCY=4
WORKER_JOB_TIMEOUT=3600`

const CONFIG_DOC_URL = 'https://github.com/Stixaly/CTIParsor/blob/main/docs/configuration.md#qualified-for-10'

const alertStyle: React.CSSProperties = { padding: '12px 14px', borderRadius: 10, fontSize: 13, color: 'var(--ink-2)', background: 'color-mix(in oklab, var(--no) 8%, var(--bg-elev))', border: '1px solid color-mix(in oklab, var(--no) 30%, var(--rule))' }

function Row({ label, children, tone }: { label: string; children: React.ReactNode; tone?: string }) {
  return (
    <div style={{ display: 'flex', gap: 12, padding: '7px 0', borderBottom: '1px solid var(--rule-soft)', fontSize: 13, alignItems: 'baseline' }}>
      <span style={{ width: 190, flexShrink: 0, fontSize: 11.5, fontWeight: 600, letterSpacing: '.04em', textTransform: 'uppercase', color: 'var(--ink-3)' }}>
        {label}
      </span>
      <span style={{ flex: 1, color: tone ?? 'var(--ink-2)' }}>{children}</span>
    </div>
  )
}

const ok = (text: string) => (
  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--ok)' }}>
    <CheckCircle2 size={13} /> {text}
  </span>
)
const bad = (text: string) => (
  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--no)' }}>
    <XCircle size={13} /> {text}
  </span>
)
const unknown = (text: string) => (
  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--ink-3)' }}>
    <AlertTriangle size={13} /> {text}
  </span>
)
const warn = (text: string) => (
  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, color: 'var(--warn)' }}>
    <AlertTriangle size={13} /> {text}
  </span>
)

// What a probe's status says, in words; the server's detail follows it (#1443).
const PROBE_LABELS: Record<string, string> = {
  model_absent: 'the server answers but does not serve this model',
  empty_list: 'the server answers but lists no model',
  access_denied: 'the server refused the access (HTTP 401 or 403)',
  unreachable: 'the server cannot be reached',
  http_error: 'the server answered with an HTTP error',
  redirect_refused: 'the server redirected the request, and the redirect was refused',
  invalid_response: 'the server answered with something that is not a model list',
}
// The image probe adds what a model may still not do, whatever it lists (#1443).
const IMAGE_LABELS: Record<string, string> = {
  ...PROBE_LABELS,
  incompatible: 'the model does not read images',
  no_model: 'no vision model is configured',
  no_backend: 'no vision backend is configured',
}
// Where the vision model comes from (#1443).
const MODEL_SOURCE_LABELS: Record<string, string> = {
  VISION_MODEL: 'set by VISION_MODEL',
  VLLM_MODEL: 'inherited from VLLM_MODEL',
  default: "the provider's default",
}

/** The label of a probe status; null when there is none (an older server, or a status not listed). */
function statusLabel(status: string | undefined, timeoutS: number | null | undefined, labels: Record<string, string>): string | null {
  if (!status) return null
  if (status === 'timeout') return timeoutS != null ? `no answer within ${timeoutS} s` : 'no answer in time'
  return labels[status] ?? null
}

const withDetail = (label: string, detail: string) => (detail ? `${label} — ${detail}` : label)

/** The text probe's reason when it is not reachable; an older server gets the old text. */
const probeMsg = (p: ModelProbe): string => {
  const label = statusLabel(p.status, p.timeout_s, PROBE_LABELS)
  return label ? withDetail(label, p.detail) : `unreachable — ${p.detail}`
}

/** The image probe's reason; the server's own reason when no status names one. */
const imageMsg = (v: VisionStatus): string => {
  const label = statusLabel(v.status, v.timeout_s, IMAGE_LABELS)
  return label ? withDetail(label, v.reason) : v.reason
}

const localTime = (iso: string | null | undefined): string | null => (iso ? new Date(iso).toLocaleString() : null)

/** The models the server lists, folded; nothing when it lists none.  Listed is not capable (#1443). */
function ServedModels({ models }: { models: string[] }) {
  if (models.length === 0) return null
  return (
    <details style={{ margin: '6px 0 0', fontSize: 12.5, color: 'var(--ink-3)' }}>
      <summary style={{ cursor: 'pointer' }}>Models the server lists ({models.length})</summary>
      <ul style={{ margin: '4px 0 0', paddingLeft: 18, fontFamily: MONO, fontSize: 12 }}>
        {models.map(m => <li key={m}>{m}</li>)}
      </ul>
    </details>
  )
}

/** A copyable `.env` correction (#1443).  Nothing is applied: the user copies it. */
function Suggestion({ s }: { s: ModelSuggestion }) {
  const text = `${s.variable}=${s.value}`
  const [note, setNote] = useState<string | null>(null)
  const copy = async () => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('clipboard unavailable')
      await navigator.clipboard.writeText(text)
      setNote('Copied.')
    } catch {
      // No silent failure: the line is shown so it can be copied by hand.
      setNote(`Clipboard unavailable — copy by hand: ${text}`)
    }
  }
  return (
    <span style={{ display: 'block', marginTop: 4, color: 'var(--ink-2)' }}>
      Suggestion: <code style={{ fontFamily: MONO, fontSize: 12 }}>{text}</code>{' '}
      <button className="btn-ghost" style={{ fontSize: 11.5 }} onClick={copy}>Copy</button>
      <span style={{ display: 'block', color: 'var(--ink-3)' }}>Change it in .env, then restart the worker.</span>
      {note && <span role="status" style={{ display: 'block', color: 'var(--ink-3)' }}>{note}</span>}
    </span>
  )
}

/** Who evaluated the diagnostic, and whether its answer is current (#1442). */
function EvaluatedByBlock({ e }: { e: EvaluatedBy }) {
  const at = localTime(e.built_at)
  const workers = e.workers ?? []
  const divergent = e.divergent ?? []
  let answer: React.ReactNode
  if (e.role !== 'api') answer = ok('this process')
  else if (e.state === 'current') answer = ok(at ? `the worker, ${at}` : 'the worker')
  else if (e.state === 'stale') answer = warn(`${at ? `the worker, ${at}` : 'the worker'} — this answer is old: the worker has not published a newer one`)
  else if (e.state === 'pending') answer = unknown('a worker is running, its diagnostic is not published yet')
  else answer = bad('no worker is running: queued reports wait')
  return (
    <section style={{ background: 'var(--bg-elev)', border: '1px solid var(--rule)', borderRadius: 12, padding: '14px 18px' }}>
      <h2 style={{ margin: '0 0 6px', fontFamily: SERIF, fontSize: 17, fontWeight: 700, color: 'var(--ink)' }}>
        Evaluated by
      </h2>
      <Row label="Answer">{answer}</Row>
      {workers.length > 1 && (
        <Row label="Workers">
          <ul style={{ margin: 0, paddingLeft: 18 }}>
            {workers.map(w => (
              <li key={w.worker_id}>
                <code style={{ fontFamily: MONO, fontSize: 12 }}>{w.worker_id}</code> — {w.state}
                {localTime(w.built_at) ? `, ${localTime(w.built_at)}` : ''}
              </li>
            ))}
          </ul>
        </Row>
      )}
      {divergent.length > 0 && (
        <Row label="Divergence">{warn(`The running workers disagree on: ${divergent.join(', ')}`)}</Row>
      )}
    </section>
  )
}

function Stage3Block({ d }: { d: LlmDiagnostic }) {
  const s = d.stage3
  return (
    <section style={{ background: 'var(--bg-elev)', border: '1px solid var(--rule)', borderRadius: 12, padding: '14px 18px' }}>
      <h2 style={{ margin: '0 0 6px', fontFamily: SERIF, fontSize: 17, fontWeight: 700, color: 'var(--ink)' }}>
        LLM enrichment (Stage 3)
      </h2>
      <Row label="Provider">
        <code style={{ fontFamily: MONO, fontSize: 12 }}>{d.provider}</code>
        {' / '}
        <code style={{ fontFamily: MONO, fontSize: 12 }}>{d.model}</code>
        {' — '}
        {d.provider_configured ? ok('configured') : bad('not configured')}
        {d.missing.length > 0 && (
          <span style={{ color: 'var(--ink-3)' }}> — missing: {d.missing.join(', ')}</span>
        )}
      </Row>
      <Row label="Model probe">
        {!d.model_probe.probed
          ? unknown(`not probed — ${d.model_probe.detail}`)
          : d.model_probe.reachable
            ? ok('the server lists this model')
            : bad(probeMsg(d.model_probe))}
        {d.model_probe.suggestion && <Suggestion s={d.model_probe.suggestion} />}
      </Row>
      <ServedModels models={d.model_probe.available_models ?? []} />
      <Row label="Would run">
        {s.would_run ? ok('yes') : bad('no')}
        {s.reasons.length > 0 && (
          <ul style={{ margin: '4px 0 0', paddingLeft: 18, color: 'var(--ink-3)' }}>
            {s.reasons.map(r => <li key={r}>{r}</li>)}
          </ul>
        )}
      </Row>
    </section>
  )
}

function VisionBlock({ d }: { d: LlmDiagnostic }) {
  const v = d.vision
  return (
    <section style={{ background: 'var(--bg-elev)', border: '1px solid var(--rule)', borderRadius: 12, padding: '14px 18px' }}>
      <h2 style={{ margin: '0 0 6px', fontFamily: SERIF, fontSize: 17, fontWeight: 700, color: 'var(--ink)' }}>
        Figure reading (Stage 1f)
      </h2>
      <Row label="Provider">
        {v.provider === null
          ? <span>none named — no figure is sent</span>
          : <>
            <code style={{ fontFamily: MONO, fontSize: 12 }}>{v.provider}</code>{v.model ? ` / ${v.model}` : ''}
            {v.model && v.model_source && (
              <span style={{ color: 'var(--ink-3)' }}> ({MODEL_SOURCE_LABELS[v.model_source] ?? v.model_source})</span>
            )}
          </>}
      </Row>
      <Row label="Image probe">
        {v.waived
          ? unknown('waived by VISION_ASSUME_CAPABLE')
          : v.image_probe === null
            ? unknown(`not run — ${imageMsg(v)}`)
            : v.image_probe
              ? ok('passed')
              : <>
                {bad(`did not pass — ${imageMsg(v)}`)}
                {v.suggestion && <Suggestion s={v.suggestion} />}
              </>}
      </Row>
      <ServedModels models={v.available_models ?? []} />
    </section>
  )
}

/** The OCR engine of the worker and the languages it has (#1452), on its own block: an OCR state is not a figures
 *  state, and the reverse.  A worker of an earlier version publishes none. */
function OcrBlock({ d }: { d: LlmDiagnostic }) {
  const o = d.ocr
  const engine = (): React.ReactNode => {
    if (!o) return unknown('the worker is of an earlier version: its OCR state is not known')
    switch (o.status) {
      case 'ok':
        return ok('ready')
      case 'engine_missing':
        return bad(`missing: ${o.missing.join(', ')}`)
      case 'language_missing':
        return bad(`Tesseract has no data for the deployment's ${o.missing_languages.join(', ')}`)
      case 'languages_unknown':
        return warn(`the languages cannot be listed${o.reason ? ` — ${o.reason}` : ''}`)
      case 'not_probed':
        return unknown('not checked: the API process has no OCR engine')
      default:
        return unknown(o.reason || o.status)
    }
  }
  return (
    <section style={{ background: 'var(--bg-elev)', border: '1px solid var(--rule)', borderRadius: 12, padding: '14px 18px' }}>
      <h2 style={{ margin: '0 0 6px', fontFamily: SERIF, fontSize: 17, fontWeight: 700, color: 'var(--ink)' }}>
        Scanned-page OCR (Stage 1)
      </h2>
      <Row label="Engine">{engine()}</Row>
      {o && (
        <>
          {/* What the worker's environment gives: a saved revision may set another value (#1452). */}
          <Row label="Deployment language">
            <code style={{ fontFamily: MONO, fontSize: 12 }}>{o.language}</code>
            {o.used && <span style={{ color: 'var(--ink-3)' }}> (read in: {o.used})</span>}
          </Row>
          <Row label="Deployment page limit">{o.max_pages === 0 ? 'no limit' : `${o.max_pages} pages`}</Row>
        </>
      )}
    </section>
  )
}

function EgressBlock({ d }: { d: LlmDiagnostic }) {
  const e = d.egress
  const verdict = (allowed: boolean, reason: string) =>
    allowed ? ok('allowed') : bad(`refused — ${reason}`)
  return (
    <section style={{ background: 'var(--bg-elev)', border: '1px solid var(--rule)', borderRadius: 12, padding: '14px 18px' }}>
      <h2 style={{ margin: '0 0 6px', fontFamily: SERIF, fontSize: 17, fontWeight: 700, color: 'var(--ink)' }}>
        Network egress for the default marking (TLP:{e.tlp})
      </h2>
      <Row label="Report text (Stage 3)">
        {verdict(e.text.allowed, e.text.reason)}
        <span style={{ color: 'var(--ink-3)' }}> — {e.text.provider}{e.text.host ? ` (${e.text.host})` : ''}{e.text.local ? ', local' : ', external'}</span>
      </Row>
      <Row label="Figures (Stage 1f)">
        {e.figures === null
          ? <span>no vision backend named — nothing is sent</span>
          : <>{verdict(e.figures.allowed, e.figures.reason)}
            <span style={{ color: 'var(--ink-3)' }}> — {e.figures.provider}{e.figures.host ? ` (${e.figures.host})` : ''}</span></>}
      </Row>
    </section>
  )
}

// The inference test (#1445): what each step status says, in words; the server's detail follows it.
const STEP_STATUS_LABELS: Record<string, string> = {
  ok: 'the step answered as expected',
  not_configured: 'the provider is not configured',
  egress_refused: 'the TLP policy forbids sending the test to this provider',
  disabled: 'this step is disabled in the settings',
  not_allowed: 'this deployment does not allow this provider',
  timeout: 'no answer in time',
  unreachable: 'the server cannot be reached',
  access_denied: 'the server refused the access (HTTP 401 or 403)',
  model_absent: 'the server does not serve this model',
  http_error: 'the server answered with an HTTP error',
  incompatible: 'the model does not read images',
  empty_answer: 'the model answered with nothing',
  truncated: 'the answer was cut at the token limit',
  invalid_answer: 'the answer is not the structured output that was asked for',
  wrong_answer: 'the answer is not the one that was expected',
  failed: 'the step failed',
}
// `disabled`, `egress_refused` and `not_allowed` are not run at all: neither a success nor a failure.
const NOT_RUN_STATUSES = ['disabled', 'egress_refused', 'not_allowed']
const stepOutcome = (status: string): 'ok' | 'failed' | 'not_run' =>
  status === 'ok' ? 'ok' : NOT_RUN_STATUSES.includes(status) ? 'not_run' : 'failed'
const OUTCOME_LABELS = { ok: 'Succeeded', failed: 'Failed', not_run: 'Not run' }
const TEST_STATE_TEXT: Record<string, string> = {
  none: 'No test has run on this installation yet.',
  queued: 'Queued: the test waits for a worker to take it.',
  running: 'Running: a worker is making the two calls.',
  done: 'The test is finished.',
  expired: 'The test expired: no worker took it, or the worker stopped before it finished. You can run it again.',
}

const formatDuration = (ms: number | null): string => (ms == null ? 'unknown' : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`)

/** Is this the test asked for, or a later one (another administrator's)?  An older answer does not count (#1445).
 *  Both times come from the database clock, in one format. */
const answersRequest = (t: InferenceTestStatus, asked: InferenceTestRequested | null): boolean =>
  asked === null || t.request_id === asked.request_id || (t.requested_at ?? '') > asked.requested_at

/** Is a test queued or running, or asked for and not read yet? (#1445) */
function testInFlight(t: InferenceTestStatus | undefined, asked: InferenceTestRequested | null): boolean {
  if (asked !== null && !(t && answersRequest(t, asked))) return true
  return t?.state === 'queued' || t?.state === 'running'
}

/** Does the page keep reading the test: one is in flight, and the reads have not failed in a row (#1445). */
const keepsAsking = (t: InferenceTestStatus | undefined, asked: InferenceTestRequested | null, failures: number): boolean =>
  testInFlight(t, asked) && failures < INFERENCE_MAX_READ_ERRORS

/** Why the test was not started, in words; the last answer stays on screen (#1445). */
function startErrorText(err: unknown): string {
  // The message of an InferenceTestError is already the server's detail (requestInferenceTest unwraps it).
  if (err instanceof InferenceTestError) {
    if (err.status === 403) return 'The test was not started: only an administrator can run it.'
    const retry = err.status === 429 && err.retryAfter ? ` — try again in ${err.retryAfter} s` : ''
    return `The test was not started (${err.message})${retry}.`
  }
  return `The test was not started (${errorDetail(err)}).`
}

/** One of the two answers of the inference test: a result in words, then the facts of the step (#1445). */
function InferenceStepBlock({ title, step, pending, vision = false }: { title: string; step: InferenceStep | null; pending: string; vision?: boolean }) {
  if (step === null) {
    return (
      <div style={{ padding: '8px 0 0' }}>
        <h3 style={{ margin: '0 0 4px', fontFamily: SERIF, fontSize: 15, fontWeight: 700, color: 'var(--ink)' }}>{title}</h3>
        <div style={{ fontSize: 13 }}>{unknown(pending)}</div>
      </div>
    )
  }
  const outcome = stepOutcome(step.status)
  const text = `${OUTCOME_LABELS[outcome]} — ${STEP_STATUS_LABELS[step.status] ?? step.status}`
  return (
    <div style={{ padding: '8px 0 0' }}>
      <h3 style={{ margin: '0 0 4px', fontFamily: SERIF, fontSize: 15, fontWeight: 700, color: 'var(--ink)' }}>{title}</h3>
      <Row label="Result">{outcome === 'ok' ? ok(text) : outcome === 'failed' ? bad(text) : unknown(text)}</Row>
      <Row label="Provider">{step.provider ?? 'unknown'}</Row>
      <Row label="Model">{step.model ? <code style={{ fontFamily: MONO, fontSize: 12 }}>{step.model}</code> : 'unknown'}</Row>
      <Row label="Duration">{formatDuration(step.duration_ms)}</Row>
      {outcome !== 'ok' && <Row label="Cause">{step.detail || '—'}</Row>}
      {outcome !== 'not_run' && (
        <Row label="Output">{step.structured === 'json_schema' ? 'structured (JSON schema)' : 'free text'}</Row>
      )}
      {vision && step.probe_waived === true && (
        <p style={{ margin: '6px 0 0', fontSize: 12.5, color: 'var(--ink-3)' }}>
          The probe is waived by VISION_ASSUME_CAPABLE: this result comes from a real read of the image.
        </p>
      )}
    </div>
  )
}

export default function InstallStatus() {
  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ['llmDiagnostic'],
    queryFn: fetchLlmDiagnostic,
    refetchInterval: 30_000,
    retry: false,
  })
  const [posting, setPosting] = useState(false)
  const [refreshError, setRefreshError] = useState<string | null>(null)
  // The answer a role `api` page waits for: the built_at it showed before the click (#1442).
  const [awaiting, setAwaiting] = useState<{ before: string | null } | null>(null)
  const [workerSilent, setWorkerSilent] = useState(false)
  const auth = useAuth()
  // The inference test (#1445): read on load (GET only); the POST is asked for by the button, never on load.
  // `asked` is the request this page got from its POST: an older answer is not shown as its result.
  const [asked, setAsked] = useState<InferenceTestRequested | null>(null)
  const [startingTest, setStartingTest] = useState(false)
  const [startError, setStartError] = useState<string | null>(null)
  // Failed reads in a row: react-query's own failure count restarts with each read, so the page counts them itself.
  const readErrors = useRef(0)
  const inference = useQuery({
    queryKey: ['inferenceTest'],
    queryFn: async () => {
      try {
        const status = await fetchInferenceTest()
        readErrors.current = 0
        return status
      } catch (err) {
        readErrors.current += 1
        throw err
      }
    },
    refetchInterval: query => (keepsAsking(query.state.data, asked, readErrors.current) ? INFERENCE_POLL_MS : false),
    // Every read re-renders the page, so the failure count shown is the current one, even when the error is the same.
    notifyOnChangeProps: 'all',
    retry: false,
  })
  const test = inference.data && answersRequest(inference.data, asked) ? inference.data : undefined
  const testState = test ? test.state : asked !== null ? 'queued' : inference.data ? 'none' : null
  const testBusy = startingTest || keepsAsking(inference.data, asked, readErrors.current)
  const pendingStep = test && (test.state === 'done' || test.state === 'expired') ? 'no result was stored' : 'not known yet'

  // Poll until the worker publishes: the timers go on unmount, and when the wait ends.
  useEffect(() => {
    if (!awaiting) return
    const poll = setInterval(() => { void refetch() }, WORKER_POLL_MS)
    const giveUp = setTimeout(() => {
      setAwaiting(null)
      setWorkerSilent(true)
    }, WORKER_WAIT_MS)
    return () => {
      clearInterval(poll)
      clearTimeout(giveUp)
    }
  }, [awaiting, refetch])

  // A new answer: its built_at differs from the one before the click.
  useEffect(() => {
    if (awaiting && data && data.evaluated_by?.built_at !== awaiting.before) setAwaiting(null)
  }, [awaiting, data])

  const onRefresh = async () => {
    setRefreshError(null)
    setWorkerSilent(false)
    setPosting(true)
    try {
      await refreshLlmDiagnostic()
    } catch (err) {
      // The page keeps the data it shows: the error is said beside it.
      setRefreshError(errorDetail(err))
      return
    } finally {
      setPosting(false)
    }
    if (data?.evaluated_by?.role === 'api') setAwaiting({ before: data.evaluated_by.built_at })
    else await refetch()
  }
  const busy = posting || awaiting !== null || isFetching

  // Asks a worker for the test; the answer is read by the polling above (#1445).
  const onRunTest = async () => {
    setStartError(null)
    setStartingTest(true)
    try {
      setAsked(await requestInferenceTest())
    } catch (err) {
      // The last answer stays on screen: the reason is said beside it.
      setStartError(startErrorText(err))
    } finally {
      setStartingTest(false)
    }
    // Read it now, after a refusal too: a 409 may mean that another administrator's test is running.
    readErrors.current = 0
    void inference.refetch()
  }

  return (
    <div style={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
      {/* ── Top bar ── */}
      <div style={{
        borderBottom: '1px solid var(--rule)', padding: '11px 26px',
        display: 'flex', alignItems: 'center', justifyContent: 'space-between',
        background: 'var(--bg-elev)', flexShrink: 0,
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span style={{ fontSize: 14, fontWeight: 700, color: 'var(--ink)' }}>Installation</span>
          <span style={{ fontSize: 13, color: 'var(--ink-4)' }}>/</span>
          <span style={{ fontSize: 14, fontWeight: 500, color: 'var(--ink-2)' }}>Status</span>
        </div>
        <button className="btn-ghost" style={{ fontSize: 11.5 }} onClick={onRefresh} disabled={busy}>
          {busy ? 'Refreshing…' : 'Refresh'}
        </button>
      </div>

      {/* ── Body ── */}
      <div style={{ flex: 1, overflowY: 'auto', padding: '26px 30px 60px', display: 'flex', flexDirection: 'column', gap: 18, maxWidth: 900 }}>
        <div>
          <h1 style={{ margin: '0 0 5px', fontFamily: SERIF, fontSize: 26, fontWeight: 700, letterSpacing: '-0.015em', lineHeight: 1.1, color: 'var(--ink)' }}>
            Installation status
          </h1>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--ink-3)' }}>
            What runs on this installation, what is skipped and why — read live from{' '}
            <code style={{ fontFamily: MONO, fontSize: 12 }}>GET /api/llm/diagnostic</code>. The route answers no
            secret: no API key, no base URL.
          </p>
        </div>

        {isLoading ? (
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, color: 'var(--ink-4)', padding: '24px 0' }}>
            <Loader2 size={18} className="animate-spin" /> Loading…
          </div>
        ) : isError && !data ? (
          <div role="alert" style={alertStyle}>
            The diagnostic could not be read ({errorDetail(error)}).
          </div>
        ) : data ? (
          <>
            {refreshError && (
              <div role="alert" style={alertStyle}>
                The refresh was not requested ({refreshError}).
              </div>
            )}
            {isError && (
              <div role="alert" style={alertStyle}>
                The diagnostic could not be read again ({errorDetail(error)}). The figures below are the last ones read.
              </div>
            )}
            {workerSilent && (
              <p role="status" style={{ margin: 0, fontSize: 12.5, color: 'var(--ink-3)' }}>The worker has not answered yet.</p>
            )}
            {data.evaluated_by && <EvaluatedByBlock e={data.evaluated_by} />}
            <Stage3Block d={data} />
            <VisionBlock d={data} />
            <OcrBlock d={data} />
            <EgressBlock d={data} />

            {/* ── the qualified configuration, to copy (ADR-0159) ── */}
            <section style={{ background: 'var(--bg-elev)', border: '1px solid var(--rule)', borderRadius: 12, padding: '14px 18px' }}>
              <h2 style={{ margin: '0 0 6px', fontFamily: SERIF, fontSize: 17, fontWeight: 700, color: 'var(--ink)' }}>
                Qualified configuration (ADR-0159)
              </h2>
              <p style={{ margin: '0 0 8px', fontSize: 12.5, color: 'var(--ink-3)' }}>
                The qualified LLM configuration is a local server with an OpenAI-compatible API serving{' '}
                <code style={{ fontFamily: MONO, fontSize: 12 }}>mistral-5-nano</code>, for the text and the
                figures. Copy these variables into <code style={{ fontFamily: MONO, fontSize: 12 }}>.env</code> —{' '}
                <code style={{ fontFamily: MONO, fontSize: 12 }}>VLLM_BASE_URL</code> is your server's address. The one
                documented place is{' '}
                <a href={CONFIG_DOC_URL} target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>
                  docs/configuration.md#qualified-for-10
                </a>
                {' '} ({data.configuration_doc} in the repository).
              </p>
              <pre style={{
                margin: 0, padding: 12, borderRadius: 8, fontFamily: MONO, fontSize: 12, lineHeight: 1.6,
                background: 'var(--bg)', color: 'var(--ink-2)', border: '1px solid var(--rule-soft)',
                overflowX: 'auto',
              }}>{QUALIFIED_ENV}</pre>
            </section>
          </>
        ) : null}

        {/* ── the inference test (#1445): asked on demand by an administrator ── */}
        <section style={{ background: 'var(--bg-elev)', border: '1px solid var(--rule)', borderRadius: 12, padding: '14px 18px' }}>
          <h2 style={{ margin: '0 0 6px', fontFamily: SERIF, fontSize: 17, fontWeight: 700, color: 'var(--ink)' }}>
            Inference test
          </h2>
          <p style={{ margin: '0 0 8px', fontSize: 12.5, color: 'var(--ink-3)' }}>
            The test sends one short fixed instruction and one image generated for the test to the text and vision
            providers the settings name. No report is sent. A provider the TLP policy refuses is not called.
          </p>
          {startError && (
            <div role="alert" style={{ ...alertStyle, marginBottom: 8 }}>{startError}</div>
          )}
          {inference.isError && (
            <div role="alert" style={{ ...alertStyle, marginBottom: 8 }}>
              The test state could not be read ({errorDetail(inference.error)}).
              {readErrors.current >= INFERENCE_MAX_READ_ERRORS && ' The page has stopped asking; the last answer stays.'}
            </div>
          )}
          {auth.can('admin') ? (
            <button className="btn-ghost" style={{ fontSize: 11.5 }} onClick={onRunTest} disabled={testBusy}>
              Run the test
            </button>
          ) : auth.status !== 'loading' && (
            <p style={{ margin: 0, fontSize: 12.5, color: 'var(--ink-3)' }}>
              Only an administrator can run this test. The last result is shown below.
            </p>
          )}
          <div aria-live="polite" style={{ margin: '8px 0 0', fontSize: 12.5, color: 'var(--ink-3)' }}>
            {testState !== null && TEST_STATE_TEXT[testState]}
          </div>
          {test && (
            <>
              <InferenceStepBlock title="Text" step={test.text} pending={pendingStep} />
              <InferenceStepBlock title="Image" step={test.vision} pending={pendingStep} vision />
            </>
          )}
        </section>

        <p style={{ fontSize: 11.5, color: 'var(--ink-4)' }}>
          <Activity size={12} style={{ verticalAlign: '-2px', marginRight: 4 }} />
          A report's own run configuration (the allow-listed environment and models it ran with, ADR-0094 item 13)
          is on its review page, under “Run details”.{' '}
          <Link to="/dashboard" style={{ color: 'var(--accent)' }}>Back to the dashboard</Link>
        </p>
      </div>
    </div>
  )
}
