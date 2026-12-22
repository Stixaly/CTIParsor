import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import type { BundleStatus, Entity, Job, Relationship } from '../types'
import { finalizeJobQuick } from '../api/client'
import { downloadBundle } from '../stix/downloadBundle'
import { ThemeProvider } from '../context/ThemeContext'
import Review from './Review'

// #1257 — reloading (or reopening) a report the server already marked
// `completed` must still show "Download STIX", "Export to OpenCTI" and
// "Accepted only".  The buttons were driven by a `useState(false)` that only a
// finalize in the SAME page session could flip, so they disappeared on every
// reload even though GET /api/jobs/:id says "status": "completed".

const entity = (over: Partial<Entity>): Entity => ({
  id: 'e1', job_id: 'job-1', value: 'WellMess', entity_type: 'malware',
  context: '', confidence: 0.95, mitre_id: null, accepted: null, source: 'gliner',
  decision_origin: null, control_sample: false,
  ...over,
})

const ENTITIES: Entity[] = [
  entity({ id: 'e-high', value: 'WellMess', confidence: 0.97 }),
  entity({ id: 'e-auto', value: 'APT29', entity_type: 'threat_actor', confidence: 0.92,
           accepted: true, decision_origin: 'auto_policy' }),
]

const RELS: Relationship[] = [{
  id: 'r1', job_id: 'job-1', source_value: 'APT29', relationship_type: 'uses',
  target_value: 'WellMess', confidence: 0.95, accepted: null, evidence_text: null,
  evidence_label: 'observed',
}]

const NO_BASE_RULES = {
  job_id: 'job-1', techniques: [], technique_total: 0, rule_total: 0,
  tag_total: 0, evidence_total: 0, evidence_only: false,
}

const BUNDLE_META = {
  validation: 'validated',
  export_mode: 'all',
  counts: {
    entities: { accepted: 1, rejected: 0, pending: 1, held: 0 },
    relationships: { accepted: 0, rejected: 0, pending: 1, held: 0 },
  },
  unreviewed: { entities: 2, relationships: 1 },
} as const

const JOB: Job = {
  id: 'job-1', original_filename: 'r.txt', status: 'for_review',
  report_text: 'APT29 used WellMess.', created_at: '', updated_at: '',
}

const JOB_COMPLETED: Job = { ...JOB, status: 'completed' }

const api = vi.hoisted(() => ({
  updateEntity: vi.fn(() => Promise.resolve({})),
  updateRelationship: vi.fn(() => Promise.resolve({})),
  fetchJob: vi.fn(),
  fetchEntities: vi.fn(),
  fetchRelationships: vi.fn(),
  finalizeJob: vi.fn(),
  fetchCoverageReportRules: vi.fn(),
  fetchJobFunnel: vi.fn(),
  fetchBundleStatus: vi.fn(),
  waitForBundleCurrent: vi.fn(),
}))

// The real fetchBundleStatus (from importOriginal), for the #1360 test that
// drives the page over an actual JSON answer instead of a canned mock.
const realClient = vi.hoisted(() => ({
  fetchBundleStatus: null as null | ((id: string, signal?: AbortSignal) => Promise<unknown>),
}))

vi.mock('../api/client', async importOriginal => {
  const orig = await importOriginal<typeof import('../api/client')>()
  const { BundleRefusedError, navigatorUrl, navigatorFilename, downloadNavigatorLayer, NAVIGATOR_DOMAINS, errorDetail } = orig
  realClient.fetchBundleStatus = orig.fetchBundleStatus
  return {
    BundleRefusedError, navigatorUrl, navigatorFilename, downloadNavigatorLayer, NAVIGATOR_DOMAINS, errorDetail,
    fetchBundleStatus: api.fetchBundleStatus,
    fetchJob: api.fetchJob,
    fetchEntities: api.fetchEntities,
    fetchRelationships: api.fetchRelationships,
    fetchThresholds: () => Promise.resolve({ enabled: true, auto_accept_level: 0.9, control_sample_rate: 0.1 }),
    fetchCoverageReportRules: api.fetchCoverageReportRules,
    fetchJobFunnel: api.fetchJobFunnel,
    fetchBundleMeta: () => Promise.resolve(BUNDLE_META),
    fetchBundleLedger: () => Promise.resolve(null),
    updateEntity: api.updateEntity,
    updateRelationship: api.updateRelationship,
    createEntity: vi.fn(), createRelationship: vi.fn(),
    finalizeJob: api.finalizeJob, finalizeJobQuick: vi.fn(() => Promise.resolve({})),
    waitForBundleCurrent: api.waitForBundleCurrent,
    fetchBundleWithVerdict: vi.fn(() => Promise.resolve({ bundle: {}, validation: 'validated', exportMode: 'all' })),
    bulkUpdateEntities: vi.fn(),
    sourceUrl: (id: string) => `/api/jobs/${id}/source`,
    detectionsExportUrl: (id: string) => `/api/jobs/${id}/detections/export`,
    apiFetch: (input: string, init?: RequestInit) => globalThis.fetch(input, { ...init, credentials: 'same-origin' }),
  }
})

// The whole App is not rendered here: without a provider the auth context is
// "off", so the page is writable (analyst), as in Review.test.tsx.
vi.mock('../api/auth', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/auth')>()),
  fetchMe: () => Promise.resolve({
    auth_mode: 'off', username: null, display_name: null, role: null, auth_source: null, csrf_token: null,
  }),
}))

// The source tab pulls in pdf.js, which needs canvas APIs jsdom does not have.
vi.mock('../components/SourceViewer', () => ({ default: () => null }))

vi.mock('../stix/downloadBundle', () => ({ downloadBundle: vi.fn(() => Promise.resolve()) }))

function renderReview() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <ThemeProvider>
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/review/job-1']}>
          <Routes>
            <Route path="/review/:jobId" element={<Review />} />
            <Route path="/dashboard" element={<p>dashboard page</p>} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>
    </ThemeProvider>,
  )
}

beforeEach(() => {
  api.updateEntity.mockClear()
  api.updateRelationship.mockClear()
  api.finalizeJob.mockReset()
  api.waitForBundleCurrent.mockReset().mockResolvedValue(true)
  api.fetchBundleStatus.mockReset().mockResolvedValue({ review_revision: 1, bundle_review_revision: 1, bundle_stale: false })
  api.fetchJob.mockReset().mockImplementation(() => Promise.resolve(JOB))
  api.fetchEntities.mockReset().mockImplementation(() => Promise.resolve(ENTITIES))
  api.fetchRelationships.mockReset().mockImplementation(() => Promise.resolve(RELS))
  api.fetchCoverageReportRules.mockReset().mockImplementation(() => Promise.resolve(NO_BASE_RULES))
  api.fetchJobFunnel.mockReset().mockImplementation(() => Promise.resolve({ job_id: 'job-1', stages: [] }))
  // #1360: by default the stored bundle is current at mount.
  api.fetchBundleStatus.mockReset()
    .mockResolvedValue({ review_revision: 2, bundle_review_revision: 2, bundle_stale: false })
  vi.mocked(finalizeJobQuick).mockClear()
  vi.mocked(downloadBundle).mockClear()
  localStorage.clear()
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

const opened = () => screen.findAllByText('WellMess', {}, { timeout: 10_000 })

const EXPORT_BUTTONS = ['Download STIX', /Export to OpenCTI/, /Accepted only/, /Human-reviewed only/] as const

describe('Review — opening a report whose stored bundle is behind its rows (#1360)', () => {
  const STALE = { review_revision: 5, bundle_review_revision: 4, bundle_stale: true }

  it('says "Bundle outdated" and offers no download, although nothing was edited in this session', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    api.fetchBundleStatus.mockResolvedValue(STALE)
    api.waitForBundleCurrent.mockResolvedValue(false)   // the rebuild failed: nothing will publish
    renderReview()
    await opened()
    expect(await screen.findByText(/Bundle outdated/)).toBeInTheDocument()
    for (const name of EXPORT_BUTTONS) expect(screen.queryByRole('button', { name })).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: /^Complete Review/ })).toBeInTheDocument()
  }, 20_000)

  it('becomes current again when a rebuild already running publishes', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    api.fetchBundleStatus.mockResolvedValue(STALE)
    let publish: (ok: boolean) => void = () => {}
    api.waitForBundleCurrent.mockImplementation(() => new Promise<boolean>(r => { publish = r }))
    renderReview()
    await opened()
    expect(await screen.findByText(/Bundle outdated/)).toBeInTheDocument()
    publish(true)
    expect(await screen.findByText(/Bundle current/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Download STIX' })).toBeInTheDocument()
  }, 20_000)
})

describe('Review — reloading a completed report (#1257)', () => {
  it('shows Download STIX, Export to OpenCTI and Accepted only from the server status alone, without any finalize', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    renderReview()
    await opened()

    // The reload case: no finalize ever ran in this session.
    expect(await screen.findByRole('button', { name: 'Download STIX' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Export to OpenCTI/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Accepted only/ })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Complete Review/ })).not.toBeInTheDocument()
    expect(api.finalizeJob).not.toHaveBeenCalled()
  }, 20_000)

  it('hides the three buttons as soon as an edit marks the bundle stale (markDirty), and brings them back once the rebuild is current', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    renderReview()
    await opened()
    expect(await screen.findByRole('button', { name: 'Download STIX' })).toBeInTheDocument()

    // Any mutation calls markDirty() → bundleStale=true → the completed bundle
    // no longer describes the page, so the export buttons must disappear.
    fireEvent.click(screen.getByRole('button', { name: 'Undo all' }))
    await screen.findByText(/Bundle outdated/)
    for (const name of EXPORT_BUTTONS) {
      expect(screen.queryByRole('button', { name })).not.toBeInTheDocument()
    }
    expect(await screen.findByRole('button', { name: /^Complete Review/ })).toBeInTheDocument()

    // The debounced quick-finalize rebuilds the bundle (the report stays
    // completed server-side): once current, the buttons come back.
    await waitFor(() => expect(finalizeJobQuick).toHaveBeenCalledWith('job-1'), { timeout: 6_000 })
    await screen.findByText(/Bundle current/)
    expect(await screen.findByRole('button', { name: 'Download STIX' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Export to OpenCTI/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Accepted only/ })).toBeInTheDocument()
  }, 20_000)

  it('presses F on a reloaded completed report: downloads the bundle instead of re-running finalize', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    renderReview()
    await opened()
    await screen.findByRole('button', { name: 'Download STIX' })

    fireEvent.keyDown(window, { key: 'f' })
    await waitFor(() => expect(downloadBundle).toHaveBeenCalledWith('job-1', 'r.txt', undefined))
    expect(api.finalizeJob).not.toHaveBeenCalled()
  }, 20_000)

  it('presses F while the bundle is stale on a completed report: re-runs finalize instead of downloading', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    renderReview()
    await opened()
    await screen.findByRole('button', { name: 'Download STIX' })

    // An edit marks the bundle stale: the completed bundle no longer matches
    // the page, so F must not download it — it must rebuild (finalize) first.
    fireEvent.click(screen.getByRole('button', { name: 'Undo all' }))
    await screen.findByText(/Bundle outdated/)
    api.finalizeJob.mockResolvedValue({})
    // The text is in the DOM before the effect that swaps the keydown handler has
    // run: without this, F can still reach the old handler, which downloads.
    await act(async () => {})
    fireEvent.keyDown(window, { key: 'f' })
    await waitFor(() => expect(api.finalizeJob).toHaveBeenCalledWith('job-1'))
    expect(downloadBundle).not.toHaveBeenCalled()
  }, 20_000)

  it('control: a report still for_review shows Complete Review, not the export buttons', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB))   // status: for_review
    renderReview()
    await opened()
    expect(await screen.findByRole('button', { name: /^Complete Review/ })).toBeInTheDocument()
    for (const name of EXPORT_BUTTONS) {
      expect(screen.queryByRole('button', { name })).not.toBeInTheDocument()
    }
  }, 20_000)
})

// #1360 — reopening /review/{id} on a completed report must not announce
// "✓ Bundle current" nor serve the stored bundle while the server says
// bundle_stale=true (a decision taken after the last build).  At mount the page
// asks GET /api/jobs/{id}/bundle/status and trusts `bundle_stale` — not revision
// equality — and until that answer lands nothing is "current" and nothing downloads.

const STATUS_STALE_9_8: BundleStatus = { review_revision: 9, bundle_review_revision: 8, bundle_stale: true }

describe('Review — stale stored bundle at mount (#1360)', () => {
  // While a stale bundle is shown, no rebuild publishes unless the test says so
  // (the "becomes current again" cases set waitForBundleCurrent themselves).
  beforeEach(() => { api.waitForBundleCurrent.mockResolvedValue(false) })

  it('asks /bundle/status at mount; bundle_stale=true (revisions 9 vs 8) → outdated, no export buttons, F downloads nothing', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    api.fetchBundleStatus.mockResolvedValue(STATUS_STALE_9_8)
    renderReview()
    await opened()
    await waitFor(() => expect(api.fetchBundleStatus).toHaveBeenCalledWith('job-1', expect.any(AbortSignal)))
    // the stale answer landed: an explicit outdated state, never "current"
    await screen.findByText(/Bundle outdated/)
    expect(screen.queryByText(/Bundle current/)).not.toBeInTheDocument()
    for (const name of EXPORT_BUTTONS) {
      expect(screen.queryByRole('button', { name })).not.toBeInTheDocument()
    }
    expect(screen.getByRole('button', { name: /^Complete Review/ })).toBeInTheDocument()

    // F follows the same rule as the click: no download of the stale file — it rebuilds.
    fireEvent.keyDown(window, { key: 'f' })
    await waitFor(() => expect(api.finalizeJob).toHaveBeenCalledWith('job-1'))
    expect(downloadBundle).not.toHaveBeenCalled()
  }, 20_000)

  it('equal revisions with bundle_stale=true still block — the flag, not revision equality, decides', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    api.fetchBundleStatus.mockResolvedValue({ review_revision: 8, bundle_review_revision: 8, bundle_stale: true })
    renderReview()
    await opened()
    await screen.findByText(/Bundle outdated/)
    expect(screen.queryByText(/Bundle current/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Download STIX' })).not.toBeInTheDocument()
  }, 20_000)

  it('while the status check is still pending: no transient "current", no buttons, F downloads nothing', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    api.fetchBundleStatus.mockReturnValue(new Promise<BundleStatus>(() => {}))   // never answers
    renderReview()
    await opened()
    await waitFor(() => expect(api.fetchBundleStatus).toHaveBeenCalledWith('job-1', expect.any(AbortSignal)))
    await act(async () => { await new Promise(r => setTimeout(r, 50)) })
    expect(screen.queryByText(/Bundle current/)).not.toBeInTheDocument()
    for (const name of EXPORT_BUTTONS) {
      expect(screen.queryByRole('button', { name })).not.toBeInTheDocument()
    }
    fireEvent.keyDown(window, { key: 'f' })
    await act(async () => { await new Promise(r => setTimeout(r, 50)) })
    expect(downloadBundle).not.toHaveBeenCalled()
  }, 20_000)

  it('a failed status check is an explicit state, never a false success', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    api.fetchBundleStatus.mockRejectedValue(new Error('500: database unavailable'))
    renderReview()
    await opened()
    await screen.findByText(/Bundle status unknown/)
    expect(screen.queryByText(/Bundle current/)).not.toBeInTheDocument()
    for (const name of EXPORT_BUTTONS) {
      expect(screen.queryByRole('button', { name })).not.toBeInTheDocument()
    }
    fireEvent.keyDown(window, { key: 'f' })
    await act(async () => { await new Promise(r => setTimeout(r, 50)) })
    expect(downloadBundle).not.toHaveBeenCalled()
  }, 20_000)

  it('a status answer that lands after an in-session edit does not cancel it', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    let resolveStatus!: (s: BundleStatus) => void
    api.fetchBundleStatus.mockImplementation(() => new Promise<BundleStatus>(res => { resolveStatus = res }))
    renderReview()
    await opened()
    await waitFor(() => expect(api.fetchBundleStatus).toHaveBeenCalledWith('job-1', expect.any(AbortSignal)))
    // an edit lands while the status request is in flight (the page goes dirty at once)
    fireEvent.click(screen.getByRole('button', { name: 'Undo all' }))
    expect(screen.queryByRole('button', { name: 'Download STIX' })).not.toBeInTheDocument()
    // the late answer claims current — it must not clear the edit's dirty flag
    await act(async () => { resolveStatus({ review_revision: 9, bundle_review_revision: 9, bundle_stale: false }) })
    expect(screen.getByText(/Bundle outdated/)).toBeInTheDocument()
    expect(screen.queryByText(/Bundle current/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Download STIX' })).not.toBeInTheDocument()
  }, 20_000)

  it('return to false keeps the actions (#1257): once the rebuild publishes, the completed report offers the exports again', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    api.fetchBundleStatus.mockResolvedValue(STATUS_STALE_9_8)
    api.finalizeJob.mockResolvedValue({})
    renderReview()
    await opened()
    await screen.findByText(/Bundle outdated/)
    expect(screen.queryByRole('button', { name: 'Download STIX' })).not.toBeInTheDocument()

    // the analyst rebuilds (Complete Review): once the server confirms current + completed
    fireEvent.click(screen.getByRole('button', { name: /^Complete Review/ }))
    api.waitForBundleCurrent.mockResolvedValue(true)    // the rebuild publishes
    await waitFor(() => expect(api.finalizeJob).toHaveBeenCalledWith('job-1'))
    expect(await screen.findByRole('button', { name: 'Download STIX' })).toBeInTheDocument()
    await screen.findByText(/Bundle current/)
    fireEvent.keyDown(window, { key: 'f' })
    await waitFor(() => expect(downloadBundle).toHaveBeenCalledWith('job-1', 'r.txt', undefined))
  }, 20_000)

  it('drives the real fetchBundleStatus over a real JSON answer (unmocked client function)', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    api.fetchBundleStatus.mockImplementation((id: string, signal?: AbortSignal) =>
      realClient.fetchBundleStatus!(id, signal) as Promise<BundleStatus>)
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(STATUS_STALE_9_8), {
      status: 200, headers: { 'Content-Type': 'application/json' },
    }))
    vi.stubGlobal('fetch', fetchMock)
    renderReview()
    await opened()
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
      '/api/jobs/job-1/bundle/status', expect.objectContaining({ credentials: 'same-origin' })))
    await screen.findByText(/Bundle outdated/)
    expect(screen.queryByText(/Bundle current/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Download STIX' })).not.toBeInTheDocument()
  }, 20_000)
})
