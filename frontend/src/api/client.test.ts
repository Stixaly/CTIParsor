import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest'
import {
  BundleRefusedError, bulkUpdateEntities, bulkUpdateRelationships,
  createEntity, createRelationship, acceptAllPendingEntities,
  deleteJob, deleteRelationship, detectionsExportUrl, downloadExportSelection, errorDetail, fetchAttackIndex,
  cancelJob,
  fetchBaselineIntake, fetchBaselineStatus, fetchBundle, fetchBundleWithVerdict, fetchBundleLedger, fetchCoverage, fetchCoverageReportRules,
  fetchCoverageRules, fetchDetectionProposals, fetchEntities, fetchJob, fetchRelationships, finalizeJob, finalizeJobQuick,
  fetchBundleStatus, waitForBundleCurrent, compareJobs, rerunJob,
  ingestText, ingestUrl, inspectBaseline, req, sourceUrl, updateEntity, updateJobStatus, updateRelationship, uploadFile,
  listOpenCtiDestinations, previewOpenCtiExport, exportToOpenCti,
} from './client'
import { enrichmentView, isImported, type ExportPreview, type ExportResult } from '../types'
import { clearBundleCache } from './bundleCache'
import { resetSession, sessionEnded, setSessionEndedHandler, setCsrfToken } from './session'

describe('errorDetail', () => {
  it('unwraps a FastAPI detail', () => {
    expect(errorDetail(new Error('400: {"detail":"Port 11434 is not allowed."}')))
      .toBe('Port 11434 is not allowed.')
  })

  it('keeps a plain-text body', () => {
    expect(errorDetail(new Error('502: Bad Gateway'))).toBe('Bad Gateway')
  })

  it('names the status when the body is empty (the dev proxy, API down)', () => {
    expect(errorDetail(new Error('500: '))).toBe('HTTP 500')
  })
})

// The schemas refused the bundle: the API answers 409 with an object `detail`.
const REFUSED = JSON.stringify({ detail: { validation: 'invalid', errors: ['bad id', 'bad ref', 'bad type', 'bad date'] } })

function answer(status: number, body: string) {
  vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({
    ok: false, status, statusText: 'Error', text: () => Promise.resolve(body),
  })))
}

const failure = (p: Promise<unknown>) => p.catch((e: unknown) => e) as Promise<Error>

describe('identical imports', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('sends ask and decodes the structured 409 on all three import routes', async () => {
    const requested = { tlp_level: 'GREEN', pap_level: 'WHITE', extraction_scope: null, pipeline_mode: 'full' }
    const detail = {
      reason: 'duplicate', total: 1, requested,
      reports: [{ ...requested, id: 'existing', filename: 'report.txt', created_at: '2026-01-01', status: 'failed' }],
    }
    answer(409, JSON.stringify({ detail }))
    const file = new File(['report body'], 'report.txt')
    const errors = await Promise.all([
      uploadFile(file, { onDuplicate: 'ask' }),
      ingestText({ text: 'report body', on_duplicate: 'ask' }),
      ingestUrl({ url: 'https://example.com/report', on_duplicate: 'ask' }),
    ].map(failure))
    for (const error of errors) {
      expect(error).toHaveProperty('name', 'DuplicateImportError')
      expect(error).toHaveProperty('detail', detail)
    }
    const [[, upload], [, text], [, url]] = vi.mocked(fetch).mock.calls
    expect((upload?.body as FormData).get('on_duplicate')).toBe('ask')
    expect(JSON.parse(text?.body as string)).toHaveProperty('on_duplicate', 'ask')
    expect(JSON.parse(url?.body as string)).toHaveProperty('on_duplicate', 'ask')
  })
})

describe('a bundle the STIX schemas refused', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('is a BundleRefusedError with its errors and a message that starts with the status', async () => {
    answer(409, REFUSED)
    const err = await failure(fetchBundle('j1'))
    expect(err).toBeInstanceOf(BundleRefusedError)
    expect((err as BundleRefusedError).errors).toEqual(['bad id', 'bad ref', 'bad type', 'bad date'])
    expect(err.message).toBe('409: the STIX 2.1 schemas refused this bundle — bad id')
  })

  it('is the same whichever route refuses it', async () => {
    answer(409, REFUSED)
    expect(await failure(finalizeJob('j1'))).toBeInstanceOf(BundleRefusedError)
  })

  it('leaves every other error as it was', async () => {
    answer(404, '{"detail":"Bundle not yet available"}')
    const missing = await failure(fetchBundle('j1'))
    expect(missing).not.toBeInstanceOf(BundleRefusedError)
    expect(missing.message).toBe('404: {"detail":"Bundle not yet available"}')

    answer(422, JSON.stringify({ detail: [{ msg: 'field required' }] }))
    expect(await failure(fetchBundle('j1'))).not.toBeInstanceOf(BundleRefusedError)

    answer(500, 'Internal Server Error')
    expect((await failure(fetchBundle('j1'))).message).toBe('500: Internal Server Error')
  })

  it('tells the analyst the verdict and the first three errors', () => {
    const err = new BundleRefusedError(409, ['bad id', 'bad ref', 'bad type', 'bad date'])
    expect(err.summary()).toBe(
      'The STIX 2.1 schemas refused this bundle:\n• bad id\n• bad ref\n• bad type\n… and 1 more')
    expect(new BundleRefusedError(409, []).summary()).toBe('The STIX 2.1 schemas refused this bundle:')
  })

  it('reads in errorDetail, as an error and as a raw body', () => {
    expect(errorDetail(new BundleRefusedError(409, ['bad id'])))
      .toBe('the STIX 2.1 schemas refused this bundle — bad id')
    expect(errorDetail(new Error(`409: ${REFUSED}`)))
      .toBe('the STIX 2.1 schemas refused this bundle — bad id')
  })
})

describe('fetchAttackIndex', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('reads the release from X-Attack-Release (ADR-0087)', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({
      ok: true, status: 200, headers: new Headers({ 'X-Attack-Release': '20.0' }),
      json: () => Promise.resolve({ tactics: [], techniques: [{ id: 'T1698', name: 'Indirect Prompt Injection', domain: 'enterprise-attack' }] }),
    })))
    const index = await fetchAttackIndex()
    expect(vi.mocked(fetch)).toHaveBeenCalledWith('/api/attack/index', { credentials: 'same-origin' })
    expect(index.release).toBe('20.0')
    expect(index.techniques.map(t => t.id)).toEqual(['T1698'])
  })

  it('throws on an error status, like every other call', async () => {
    answer(404, '{"detail":"ATT&CK 20.0 has no mitre_index.json"}')
    expect((await failure(fetchAttackIndex())).message)
      .toBe('404: {"detail":"ATT&CK 20.0 has no mitre_index.json"}')
  })
})

describe('enrichment views (ADR-0090)', () => {
  it('shows the four stored statuses as three views', () => {
    expect(enrichmentView('new')).toBe('new')
    expect(enrichmentView('matched')).toBe('in_stix')
    expect(enrichmentView('baseline_in_text')).toBe('in_stix')
    expect(enrichmentView('baseline_only')).toBe('stix_only')
  })

  it('has no view for a row without a status', () => {
    expect(enrichmentView(null)).toBeNull()
    expect(enrichmentView(undefined)).toBeNull()
  })

  it('marks the rows the analyst bundle supplied', () => {
    expect(isImported('baseline_in_text')).toBe(true)
    expect(isImported('baseline_only')).toBe(true)
    expect(isImported('matched')).toBe(false)
    expect(isImported('new')).toBe(false)
    expect(isImported(null)).toBe(false)
    expect(isImported(undefined)).toBe(false)
  })
})

describe('baseline intake (ADR-0090)', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('reads the baseline status from its own path', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({
      ok: true, status: 200, json: () => Promise.resolve({ enabled: true, max_bytes: 10, max_objects: 5 }),
    })))
    const status = await fetchBaselineStatus()
    expect(vi.mocked(fetch).mock.calls[0][0]).toBe('/api/baselines/status')
    expect(status.enabled).toBe(true)
  })

  it('posts the bundle as multipart, with the report id only when given', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({
      ok: true, status: 200, json: () => Promise.resolve({ sha256: 'abc' }),
    })))
    const file = new File(['{}'], 'bundle.json')
    await inspectBaseline(file, 'report--1')
    const [url, init] = vi.mocked(fetch).mock.calls[0]
    expect(url).toBe('/api/baselines/inspect')
    expect(init?.method).toBe('POST')
    expect((init?.body as FormData).get('file')).toBeInstanceOf(File)
    expect((init?.body as FormData).get('report_id')).toBe('report--1')

    await inspectBaseline(file)
    const [, bare] = vi.mocked(fetch).mock.calls[1]
    expect((bare?.body as FormData).has('report_id')).toBe(false)
  })

  it('gives the server detail as the error text', async () => {
    answer(400, '{"detail":"x"}')
    const err = await failure(inspectBaseline(new File(['{}'], 'bundle.json')))
    expect(errorDetail(err)).toBe('x')
  })
})

describe('uploadFile (ADR-0090)', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('sends the baseline bundle and its report only when given', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({
      ok: true, status: 200, json: () => Promise.resolve({ job_id: 'j1', filename: 'r.txt' }),
    })))
    const report = new File(['report'], 'r.txt')
    await uploadFile(report)
    let body = vi.mocked(fetch).mock.calls[0][1]?.body as FormData
    expect(body.has('baseline_stix')).toBe(false)
    expect(body.has('baseline_report_id')).toBe(false)

    await uploadFile(report, { baselineStix: new File(['{}'], 'b.json'), baselineReportId: 'report--1' })
    body = vi.mocked(fetch).mock.calls[1][1]?.body as FormData
    expect((body.get('baseline_stix') as File).name).toBe('b.json')
    expect(body.get('baseline_report_id')).toBe('report--1')
  })

  it('gives the server detail as the error text', async () => {
    answer(400, '{"detail":"x"}')
    const err = await failure(uploadFile(new File(['report'], 'r.txt')))
    expect(errorDetail(err)).toBe('x')
  })
})

// Every id that is built into a path is one encoded segment (#551): a value
// with a slash, a query mark or a hash must not change the route.
describe('path segments are encoded (#551)', () => {
  afterEach(() => vi.unstubAllGlobals())

  const SLASHED = 'a/b c?d#e'
  const ENC = 'a%2Fb%20c%3Fd%23e'

  function serveOk() {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({
      ok: true, status: 200, headers: new Headers(), json: () => Promise.resolve({}), text: () => Promise.resolve(''),
    })))
  }

  it.each<[string, () => unknown, string]>([
    ['fetchJob', () => fetchJob(SLASHED), `/api/jobs/${ENC}`],
    ['updateJobStatus', () => updateJobStatus(SLASHED, 'x'), `/api/jobs/${ENC}`],
    ['finalizeJob', () => finalizeJob(SLASHED), `/api/jobs/${ENC}/finalize`],
    ['finalizeJobQuick', () => finalizeJobQuick(SLASHED), `/api/jobs/${ENC}/finalize?quick=true`],
    ['fetchBundleStatus', () => fetchBundleStatus(SLASHED), `/api/jobs/${ENC}/bundle/status`],
    ['deleteJob', () => deleteJob(SLASHED), `/api/jobs/${ENC}`],
    ['cancelJob', () => cancelJob(SLASHED), `/api/jobs/${ENC}/cancel`],
    ['fetchBundle', () => fetchBundle(SLASHED), `/api/jobs/${ENC}/bundle?attachments=omit`],
    ['fetchBundleLedger', () => fetchBundleLedger(SLASHED), `/api/jobs/${ENC}/bundle/ledger`],
    ['fetchBaselineIntake', () => fetchBaselineIntake(SLASHED), `/api/jobs/${ENC}/baseline/intake`],
    ['fetchEntities', () => fetchEntities(SLASHED), `/api/jobs/${ENC}/entities`],
    ['updateEntity', () => updateEntity(SLASHED, SLASHED, {}), `/api/jobs/${ENC}/entities/${ENC}`],
    ['createEntity', () => createEntity(SLASHED, { value: 'v', entity_type: 't' }), `/api/jobs/${ENC}/entities`],
    ['acceptAllPendingEntities', () => acceptAllPendingEntities(SLASHED), `/api/jobs/${ENC}/entities/accept-pending`],
    ['bulkUpdateEntities', () => bulkUpdateEntities(SLASHED, 'malware', 'accept'), `/api/jobs/${ENC}/entities/bulk`],
    ['fetchRelationships', () => fetchRelationships(SLASHED), `/api/jobs/${ENC}/relationships`],
    ['createRelationship', () => createRelationship(SLASHED, { source_value: 'a', relationship_type: 'r', target_value: 'b' }), `/api/jobs/${ENC}/relationships`],
    ['updateRelationship', () => updateRelationship(SLASHED, SLASHED, {}), `/api/jobs/${ENC}/relationships/${ENC}`],
    ['deleteRelationship', () => deleteRelationship(SLASHED, SLASHED), `/api/jobs/${ENC}/relationships/${ENC}`],
    ['bulkUpdateRelationships', () => bulkUpdateRelationships(SLASHED, [], 'accept'), `/api/jobs/${ENC}/relationships/bulk`],
    ['fetchCoverage', () => fetchCoverage(SLASHED), `/api/jobs/${ENC}/coverage`],
    ['fetchCoverageRules', () => fetchCoverageRules(SLASHED, SLASHED), `/api/jobs/${ENC}/coverage/${ENC}/rules`],
    ['fetchCoverageRules, untagged', () => fetchCoverageRules('j1', '(untagged)'), '/api/jobs/j1/coverage/(untagged)/rules'],
    ['fetchCoverageReportRules', () => fetchCoverageReportRules(SLASHED), `/api/jobs/${ENC}/coverage/rules`],
    ['fetchDetectionProposals', () => fetchDetectionProposals(SLASHED), `/api/jobs/${ENC}/detections/proposals?limit=200`],
    ['rerunJob', () => rerunJob(SLASHED, { run_label: 'r1' }), `/api/jobs/${ENC}/rerun`],
    ['compareJobs', () => compareJobs(SLASHED, SLASHED), `/api/jobs/${ENC}/compare/${ENC}`],
  ])('%s requests one encoded segment per id', async (_name, call, url) => {
    serveOk()
    await call()
    expect(vi.mocked(fetch).mock.calls[0][0]).toBe(url)
  })

  it('builds the source and the detection export links the same way', () => {
    expect(sourceUrl(SLASHED)).toBe(`/api/jobs/${ENC}/source`)
    expect(detectionsExportUrl(SLASHED)).toBe(`/api/jobs/${ENC}/detections/export`)
  })
})

// #1150: stopping a queued or processing run.  A POST like the other writes, and
// the server's 409 (the job is not queued or processing) throws like any other.
describe('cancelJob (#1150)', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('posts to the job\'s cancel route and answers with the cancelled state', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({
      ok: true, status: 200, headers: new Headers(),
      json: () => Promise.resolve({ job_id: 'j1', status: 'cancelled' }), text: () => Promise.resolve(''),
    })))
    expect(await cancelJob('j1')).toEqual({ job_id: 'j1', status: 'cancelled' })
    const call = vi.mocked(fetch).mock.calls[0]
    expect(call?.[0]).toBe('/api/jobs/j1/cancel')
    expect(call?.[1]?.method).toBe('POST')
  })

  it('throws the server refusal like every other write', async () => {
    answer(409, '{"detail":"the job is not queued or processing (status: for_review)"}')
    const err = await failure(cancelJob('j1'))
    expect(err.message).toContain('409')
  })
})

// A failed export POST carries the `<status>: ` prefix like every other call,
// or errorDetail cuts the JSON body at its first ': ' (#547).
describe('waitForBundleCurrent (#1063, async finalize)', () => {
  afterEach(() => vi.unstubAllGlobals())

  function serveStatuses(stale: boolean[]) {
    let n = 0
    vi.stubGlobal('fetch', vi.fn(() => {
      const body = stale[Math.min(n++, stale.length - 1)]
      return Promise.resolve({
        ok: true, status: 200,
        json: () => Promise.resolve({ review_revision: 1, bundle_review_revision: body ? null : 1, bundle_stale: body }),
        text: () => Promise.resolve(''),
      })
    }))
  }

  it('polls /bundle/status until the bundle is current', async () => {
    serveStatuses([true, true, false])
    await expect(waitForBundleCurrent('j1', { intervalMs: 0, timeoutMs: 5000 })).resolves.toBe(true)
    expect(vi.mocked(fetch).mock.calls.map(c => c[0])).toEqual([
      '/api/jobs/j1/bundle/status', '/api/jobs/j1/bundle/status', '/api/jobs/j1/bundle/status',
    ])
  })

  it('resolves true at once when the bundle is already current', async () => {
    serveStatuses([false])
    await expect(waitForBundleCurrent('j1', { intervalMs: 0, timeoutMs: 5000 })).resolves.toBe(true)
    expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1)
  })

  it('gives up after the timeout while the rebuild is still pending', async () => {
    serveStatuses([true])
    await expect(waitForBundleCurrent('j1', { intervalMs: 0, timeoutMs: 0 })).resolves.toBe(false)
  })

  // #1231: an AbortSignal stops the wait where it stands — a page that unmounted
  // must not keep polling /bundle/status (up to 120 requests after leaving).
  describe('with an AbortSignal (#1231)', () => {
    it('fetchBundleStatus forwards the signal to fetch', async () => {
      serveStatuses([false])
      const ac = new AbortController()
      await fetchBundleStatus('j1', ac.signal)
      expect(vi.mocked(fetch).mock.calls[0]?.[1]?.signal).toBe(ac.signal)
    })

    it('passes the signal to every poll of the loop', async () => {
      serveStatuses([true, false])
      const ac = new AbortController()
      await expect(waitForBundleCurrent('j1', { intervalMs: 0, timeoutMs: 5000, signal: ac.signal })).resolves.toBe(true)
      for (const call of vi.mocked(fetch).mock.calls) expect(call[1]?.signal).toBe(ac.signal)
    })

    it('rejects with an AbortError before any request when the signal is already aborted', async () => {
      serveStatuses([true])
      const ac = new AbortController()
      ac.abort()
      await expect(waitForBundleCurrent('j1', { intervalMs: 0, timeoutMs: 5000, signal: ac.signal }))
        .rejects.toHaveProperty('name', 'AbortError')
      expect(vi.mocked(fetch)).not.toHaveBeenCalled()
    })

    it('abort() after the first poll stops the loop: no further request, AbortError', async () => {
      serveStatuses([true])   // stale forever: without abort the loop runs until the timeout
      const ac = new AbortController()
      const p = waitForBundleCurrent('j1', { intervalMs: 10, timeoutMs: 300, signal: ac.signal })
      await vi.waitFor(() => expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1))
      ac.abort()   // the loop is sleeping between two polls
      const outcome = await p.then(v => ({ resolved: v }), (e: unknown) => ({ rejected: e }))
      expect(outcome).toEqual({ rejected: expect.objectContaining({ name: 'AbortError' }) })
      expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1)
    })

    it('abort() during an in-flight poll aborts that fetch and rejects with AbortError', async () => {
      // A fetch that only settles on abort, like a real request cut by its signal.
      vi.stubGlobal('fetch', vi.fn((_url: string, init?: RequestInit) => new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new DOMException('The operation was aborted.', 'AbortError')), { once: true })
        setTimeout(() => reject(new Error('fetch never saw the signal')), 300)
      })))
      const ac = new AbortController()
      const p = waitForBundleCurrent('j1', { intervalMs: 10, timeoutMs: 5000, signal: ac.signal })
      ac.abort()
      await expect(p).rejects.toHaveProperty('name', 'AbortError')
      expect(vi.mocked(fetch)).toHaveBeenCalledTimes(1)
    })
  })
})

describe('downloadExportSelection errors (#547)', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('reads the FastAPI detail, as every other error does', async () => {
    answer(400, '{"detail":"Too many rules"}')
    const err = await failure(downloadExportSelection('j1', ['r1']))
    expect(err.message).toBe('400: {"detail":"Too many rules"}')
    expect(errorDetail(err)).toBe('Too many rules')
  })
})

// #822: a caller's headers add to the JSON Content-Type, they do not replace it.
describe('req keeps the JSON Content-Type next to the caller\'s headers (#822)', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('sends Content-Type application/json and the caller\'s header', async () => {
    const fetchSpy = vi.fn((_url: string, _init?: RequestInit) => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({}) }))
    vi.stubGlobal('fetch', fetchSpy)
    await req('/x', { method: 'PATCH', headers: { 'X-Test': '1' } })
    const init = fetchSpy.mock.calls[0][1] as RequestInit
    expect(init.headers).toEqual({ 'Content-Type': 'application/json', 'X-Test': '1' })
    expect(init.method).toBe('PATCH')
  })
})

// #1064 (security review): the server answers the stored bundle `Cache-Control:
// no-store` — a bundle can be TLP:RED, so the browser keeps no copy on disk —
// and the page holds the last bundle it fetched (one entry, src/api/bundleCache.ts)
// and sends If-None-Match itself.
describe('fetchBundle revalidates in memory (#1064)', () => {
  beforeEach(() => {
    window.history.pushState({}, '', '/')
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    clearBundleCache()
    resetSession()
  })

  const BUNDLE = { type: 'bundle', id: 'bundle--1', objects: [] }

  interface Answer {
    status: number
    etag?: string
    json?: unknown
    text?: string
  }

  function serve(...answers: Answer[]) {
    let n = 0
    vi.stubGlobal('fetch', vi.fn(() => {
      const a = answers[Math.min(n++, answers.length - 1)]
      return Promise.resolve({
        ok: a.status >= 200 && a.status < 300,
        status: a.status,
        statusText: 'Error',
        headers: new Headers(a.etag !== undefined ? { etag: a.etag } : {}),
        text: () => Promise.resolve(a.text ?? ''),
        json: () => Promise.resolve(a.json ?? BUNDLE),
      })
    }))
  }

  const sentHeaders = (n: number) => new Headers(vi.mocked(fetch).mock.calls[n][1]?.headers)

  it('the first call sends no If-None-Match; the second revalidates and a 304 returns the same object', async () => {
    serve({ status: 200, etag: '"e1"' }, { status: 304 })
    const first = await fetchBundle('j1')
    expect(sentHeaders(0).has('If-None-Match')).toBe(false)
    const second = await fetchBundle('j1')
    expect(sentHeaders(1).get('If-None-Match')).toBe('"e1"')
    expect(second).toBe(first)
  })

  it('sends no If-None-Match for another job', async () => {
    serve({ status: 200, etag: '"e1"' }, { status: 200, etag: '"e2"' })
    await fetchBundle('j1')
    await fetchBundle('j2')
    expect(sentHeaders(0).has('If-None-Match')).toBe(false)
    expect(sentHeaders(1).has('If-None-Match')).toBe(false)
  })

  it('replaces the entry when the 200 carries a new etag', async () => {
    const b1 = { type: 'bundle', id: 'bundle--1', objects: [] }
    const b2 = { type: 'bundle', id: 'bundle--2', objects: [] }
    serve({ status: 200, etag: '"e1"', json: b1 }, { status: 200, etag: '"e2"', json: b2 }, { status: 304 })
    await fetchBundle('j1')
    const second = await fetchBundle('j1')
    expect(sentHeaders(1).get('If-None-Match')).toBe('"e1"')
    expect(second).toBe(b2)
    const third = await fetchBundle('j1')
    expect(sentHeaders(2).get('If-None-Match')).toBe('"e2"')
    expect(third).toBe(b2)
  })

  it('a 409 refusal still throws BundleRefusedError and clears the entry', async () => {
    serve({ status: 200, etag: '"e1"' }, { status: 409, text: REFUSED }, { status: 200, etag: '"e2"' })
    await fetchBundle('j1')
    const err = await failure(fetchBundle('j1'))
    expect(err).toBeInstanceOf(BundleRefusedError)
    expect(err.message).toBe('409: the STIX 2.1 schemas refused this bundle — bad id')
    await fetchBundle('j1')
    expect(sentHeaders(2).has('If-None-Match')).toBe(false)
  })

  it('never sends If-None-Match for a mode export, and the mode leaves the entry alone', async () => {
    serve({ status: 200, etag: '"e1"' }, { status: 200 }, { status: 304 })
    await fetchBundle('j1')
    await fetchBundle('j1', 'reviewed_only')
    expect(sentHeaders(1).has('If-None-Match')).toBe(false)
    await fetchBundle('j1')
    expect(sentHeaders(2).get('If-None-Match')).toBe('"e1"')
  })

  it('asks for the display form, and a download for the whole bundle (#1405)', async () => {
    serve({ status: 200, etag: '"e1"' })
    await fetchBundle('j1')
    await fetchBundleWithVerdict('j1')
    await fetchBundleWithVerdict('j1', 'human_only')
    expect(vi.mocked(fetch).mock.calls.map(c => c[0])).toEqual([
      '/api/jobs/j1/bundle?attachments=omit', '/api/jobs/j1/bundle', '/api/jobs/j1/bundle?mode=human_only'])
    // The tag of the display form is never sent for the whole bundle.
    expect(sentHeaders(1).has('If-None-Match')).toBe(false)
  })

  it('clearBundleCache() drops the entry', async () => {
    serve({ status: 200, etag: '"e1"' }, { status: 200, etag: '"e2"' })
    await fetchBundle('j1')
    clearBundleCache()
    await fetchBundle('j1')
    expect(sentHeaders(1).has('If-None-Match')).toBe(false)
  })

  it('the session end drops the entry', async () => {
    serve({ status: 200, etag: '"e1"' }, { status: 200, etag: '"e2"' })
    await fetchBundle('j1')
    setSessionEndedHandler(() => {})
    sessionEnded()
    await fetchBundle('j1')
    expect(sentHeaders(1).has('If-None-Match')).toBe(false)
  })
})

// ── OpenCTI export (issue #1142, lot 2) ──────────────────────────────────────

describe('openCti destinations and export', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
    resetSession()
  })

  it('lists destinations with GET, no body, no CSRF', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({
      ok: true, status: 200,
      json: () => Promise.resolve([{ name: 'opencti', max_tlp: 'RED', max_pap: 'AMBER' }]),
    })))
    const list = await listOpenCtiDestinations()
    const [url, init] = vi.mocked(fetch).mock.calls[0]
    expect(url).toBe('/api/export/opencti-destinations')
    expect(init?.method).toBeUndefined()
    expect(list).toEqual([{ name: 'opencti', max_tlp: 'RED', max_pap: 'AMBER' }])
  })

  it('posts the preview with the destination and a CSRF token on a write', async () => {
    setCsrfToken('tok')
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({
      ok: true, status: 200,
      json: () => Promise.resolve({
        destination: 'opencti',
        bundle_sha256: 'abc',
        checked_at: '2026-01-01T00:00:00Z',
        objects: [],
        counts: { new: 0, joins: 0, ambiguous: 0, unverified: 0 },
      }),
    })))
    const prev = await previewOpenCtiExport('j1', 'opencti')
    const [url, init] = vi.mocked(fetch).mock.calls[0]
    expect(url).toBe('/api/jobs/j1/export/opencti/preview')
    expect(init?.method).toBe('POST')
    expect(JSON.parse(init?.body as string)).toEqual({ destination: 'opencti' })
    expect((init?.headers as Record<string, string>)['X-CSRF-Token']).toBe('tok')
    expect(prev).toEqual({
      destination: 'opencti', bundle_sha256: 'abc', checked_at: '2026-01-01T00:00:00Z',
      objects: [], counts: { new: 0, joins: 0, ambiguous: 0, unverified: 0 },
    } as ExportPreview)
  })

  it('posts the export with destination and bundle_sha256 and a CSRF token', async () => {
    setCsrfToken('tok')
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({
      ok: true, status: 200,
      json: () => Promise.resolve({
        job_id: 'j1', destination: 'opencti', status: 'delivered',
        idempotency_key: 'key', attempts: 1, result: null, error: null,
      }),
    })))
    const res = await exportToOpenCti('j1', 'opencti', 'sha')
    const [url, init] = vi.mocked(fetch).mock.calls[0]
    expect(url).toBe('/api/jobs/j1/export/opencti')
    expect(init?.method).toBe('POST')
    expect(JSON.parse(init?.body as string)).toEqual({ destination: 'opencti', bundle_sha256: 'sha' })
    expect((init?.headers as Record<string, string>)['X-CSRF-Token']).toBe('tok')
    expect(res).toEqual({
      job_id: 'j1', destination: 'opencti', status: 'delivered',
      idempotency_key: 'key', attempts: 1, result: null, error: null,
    } as ExportResult)
  })

  it('omits bundle_sha256 when absent (backwards compatible)', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve({
      ok: true, status: 200, json: () => Promise.resolve({}),
    })))
    await exportToOpenCti('j1', 'opencti')
    const body = JSON.parse(vi.mocked(fetch).mock.calls[0][1]?.body as string)
    expect(body).toEqual({ destination: 'opencti' })
  })
})
