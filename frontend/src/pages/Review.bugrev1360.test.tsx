// bugrev-1360 — sondes adversariales sur le diff #1360 (non commité) :
//  1. course entre une réponse /bundle/status tardive et une décision plus
//     récente (finalize completed) — editSeqRef seul ne la couvre pas ;
//  2. double effet au montage sous React StrictMode (main.tsx) ;
//  3. contournement du garde de téléchargement par le dialogue OpenCTI laissé
//     ouvert pendant une édition (touche 'r' derrière la modale) ;
//  4. handleRevalidate : un rebuild confirmé ne remet pas "current" ;
//  5. état d'erreur du sondage chez un lecteur (faux négatif fail-closed).
// Chaque sonde décrit un comportement attendu ; un échec = bug.

if (typeof HTMLDialogElement.prototype.showModal !== 'function') {
  HTMLDialogElement.prototype.showModal = function (this: HTMLDialogElement) {
    this.style.display = 'block'
    this.hidden = false
  }
}
if (typeof HTMLDialogElement.prototype.close !== 'function') {
  HTMLDialogElement.prototype.close = function (this: HTMLDialogElement) {
    this.style.display = 'none'
    this.hidden = true
  }
}

import { StrictMode, type ComponentProps } from 'react'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import type { BundleStatus, DestinationChoice, Entity, ExportPreview, ExportResult, Job, Relationship } from '../types'
import { downloadBundle } from '../stix/downloadBundle'
import { ThemeProvider } from '../context/ThemeContext'
import { AuthContext, type AuthState } from '../context/AuthContext'
import Review from './Review'
import TopChrome from '../components/review/TopChrome'
import { ReadOnlyContext } from '../components/review/readOnly'

// ── fixtures (mêmes formes que Review.reload.test.tsx) ──────────────────────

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

const STATUS_CURRENT: BundleStatus = { review_revision: 2, bundle_review_revision: 2, bundle_stale: false }
const STATUS_STALE_9_8: BundleStatus = { review_revision: 9, bundle_review_revision: 8, bundle_stale: true }

const DESTINATIONS: DestinationChoice[] = [{ name: 'opencti', max_tlp: 'RED' }]
const PREVIEW: ExportPreview = {
  destination: 'opencti', bundle_sha256: 'a'.repeat(64), checked_at: '2026-01-01T00:00:00Z',
  objects: [], counts: { new: 1, joins: 0, ambiguous: 0, unverified: 0 },
}
const RESULT: ExportResult = {
  job_id: 'job-1', destination: 'opencti', status: 'delivered',
  idempotency_key: 'key', attempts: 1,
  result: { imported: [{}], refused: [] }, error: null,
}

// ── mocks ───────────────────────────────────────────────────────────────────

const api = vi.hoisted(() => ({
  updateEntity: vi.fn(), updateRelationship: vi.fn(),
  createEntity: vi.fn(), createRelationship: vi.fn(),
  bulkUpdateRelationships: vi.fn(), bulkUpdateEntities: vi.fn(),
  fetchJob: vi.fn(), fetchEntities: vi.fn(), fetchRelationships: vi.fn(), fetchJobFunnel: vi.fn(),
  finalizeJob: vi.fn(), finalizeJobQuick: vi.fn(),
  fetchBundleStatus: vi.fn(), fetchBundleMeta: vi.fn(), fetchBundleLedger: vi.fn(),
  fetchBundleWithVerdict: vi.fn(), waitForBundleCurrent: vi.fn(),
  fetchCoverageReportRules: vi.fn(),
  listOpenCtiDestinations: vi.fn(), previewOpenCtiExport: vi.fn(), exportToOpenCti: vi.fn(),
}))

const authStub = vi.hoisted(() => ({ me: null as null | Record<string, unknown> }))

vi.mock('../api/client', async importOriginal => {
  const orig = await importOriginal<typeof import('../api/client')>()
  return {
    ...orig,
    fetchJob: api.fetchJob,
    fetchEntities: api.fetchEntities,
    fetchRelationships: api.fetchRelationships,
    fetchJobFunnel: api.fetchJobFunnel,
    updateEntity: api.updateEntity,
    updateRelationship: api.updateRelationship,
    createEntity: api.createEntity,
    createRelationship: api.createRelationship,
    bulkUpdateRelationships: api.bulkUpdateRelationships,
    bulkUpdateEntities: api.bulkUpdateEntities,
    finalizeJob: api.finalizeJob,
    finalizeJobQuick: api.finalizeJobQuick,
    fetchBundleStatus: api.fetchBundleStatus,
    fetchBundleMeta: api.fetchBundleMeta,
    fetchBundleLedger: api.fetchBundleLedger,
    fetchBundleWithVerdict: api.fetchBundleWithVerdict,
    waitForBundleCurrent: api.waitForBundleCurrent,
    fetchCoverageReportRules: api.fetchCoverageReportRules,
    fetchThresholds: () => Promise.resolve({ enabled: true, auto_accept_level: 0.9, control_sample_rate: 0.1 }),
    listOpenCtiDestinations: api.listOpenCtiDestinations,
    previewOpenCtiExport: api.previewOpenCtiExport,
    exportToOpenCti: api.exportToOpenCti,
  }
})

vi.mock('../api/auth', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/auth')>()),
  fetchMe: () => Promise.resolve(authStub.me ?? {
    auth_mode: 'off', username: null, display_name: null, role: null, auth_source: null, csrf_token: null,
  }),
}))

vi.mock('../components/SourceViewer', () => ({ default: () => null }))
vi.mock('../stix/downloadBundle', () => ({ downloadBundle: vi.fn(() => Promise.resolve()) }))

const READER: AuthState = {
  status: 'signed-in',
  me: { auth_mode: 'local', username: 'reader', display_name: 'reader', role: 'reader',
        auth_source: 'local', csrf_token: null },
  can: () => false,
  setMe: () => undefined,
  signOut: () => Promise.resolve(),
  refresh: () => Promise.resolve(),
}

function renderReview(opts: { strict?: boolean; reader?: boolean } = {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const tree = (
    <ThemeProvider>
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/review/job-1']}>
          <Routes>
            <Route path="/review/:jobId" element={<Review />} />
            <Route path="/dashboard" element={<p>dashboard page</p>} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>
    </ThemeProvider>
  )
  const wrapped = opts.reader ? <AuthContext.Provider value={READER}>{tree}</AuthContext.Provider> : tree
  return render(opts.strict ? <StrictMode>{wrapped}</StrictMode> : wrapped)
}

beforeEach(() => {
  api.fetchJob.mockReset().mockImplementation(() => Promise.resolve(JOB))
  api.fetchEntities.mockReset().mockImplementation(() => Promise.resolve(ENTITIES))
  api.fetchRelationships.mockReset().mockImplementation(() => Promise.resolve(RELS))
  api.fetchJobFunnel.mockReset().mockImplementation(() => Promise.resolve({ job_id: 'job-1', stages: [] }))
  api.fetchCoverageReportRules.mockReset().mockImplementation(() => Promise.resolve(NO_BASE_RULES))
  api.fetchBundleMeta.mockReset().mockImplementation(() => Promise.resolve(BUNDLE_META))
  api.fetchBundleLedger.mockReset().mockImplementation(() => Promise.resolve(null))
  api.fetchBundleWithVerdict.mockReset().mockResolvedValue({ bundle: {}, validation: 'validated', exportMode: 'all' })
  api.waitForBundleCurrent.mockReset().mockResolvedValue(true)
  api.fetchBundleStatus.mockReset().mockResolvedValue(STATUS_CURRENT)
  api.finalizeJob.mockReset().mockResolvedValue({})
  api.finalizeJobQuick.mockReset().mockResolvedValue({})
  api.listOpenCtiDestinations.mockReset().mockResolvedValue(DESTINATIONS)
  api.previewOpenCtiExport.mockReset().mockResolvedValue(PREVIEW)
  api.exportToOpenCti.mockReset().mockResolvedValue(RESULT)
  vi.mocked(downloadBundle).mockClear()
  authStub.me = null
  window.alert = vi.fn()
  window.confirm = vi.fn(() => true)
  localStorage.clear()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

const opened = () => screen.findAllByText('WellMess', {}, { timeout: 10_000 })

// ── sonde 1 : réponse de statut tardive vs finalize plus récent ─────────────

describe('bugrev-1360 — une réponse /bundle/status tardive ne doit pas annuler un finalize terminé', () => {
  it('réponse tardive stale=true après un finalize completed : le bandeau reste "current" et F télécharge', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    let resolveStatus!: (s: BundleStatus) => void
    api.fetchBundleStatus.mockImplementation(() => new Promise<BundleStatus>(res => { resolveStatus = res }))
    renderReview()
    await opened()
    await waitFor(() => expect(api.fetchBundleStatus).toHaveBeenCalledWith('job-1', expect.any(AbortSignal)))
    expect(screen.queryByText(/Bundle current/)).not.toBeInTheDocument()

    // l'analyste finalise pendant que le sondage de montage est en vol
    fireEvent.click(screen.getByRole('button', { name: /^Complete Review/ }))
    await waitFor(() => expect(api.finalizeJob).toHaveBeenCalledWith('job-1'))
    expect(await screen.findByRole('button', { name: 'Download STIX' })).toBeInTheDocument()
    await screen.findByText(/Bundle current/)

    // la réponse du sondage arrive EN RETARD avec l'ancien verdict (stale=true)
    await act(async () => { resolveStatus(STATUS_STALE_9_8) })
    await act(async () => { await new Promise(r => setTimeout(r, 50)) })

    // la décision la plus récente (finalize completed) doit l'emporter
    expect(screen.getByText(/Bundle current/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Download STIX' })).toBeInTheDocument()
    fireEvent.keyDown(window, { key: 'f' })
    await waitFor(() => expect(downloadBundle).toHaveBeenCalledWith('job-1', 'r.txt', undefined))
  }, 20_000)

  it('une erreur tardive du sondage ne doit pas non plus écraser un finalize terminé', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    let rejectStatus!: (e: unknown) => void
    api.fetchBundleStatus.mockImplementation(() => new Promise<BundleStatus>((_res, rej) => { rejectStatus = rej }))
    renderReview()
    await opened()
    await waitFor(() => expect(api.fetchBundleStatus).toHaveBeenCalledWith('job-1', expect.any(AbortSignal)))

    fireEvent.click(screen.getByRole('button', { name: /^Complete Review/ }))
    await waitFor(() => expect(api.finalizeJob).toHaveBeenCalledWith('job-1'))
    await screen.findByText(/Bundle current/)

    await act(async () => { rejectStatus(new Error('500: database unavailable')) })
    await act(async () => { await new Promise(r => setTimeout(r, 50)) })

    expect(screen.getByText(/Bundle current/)).toBeInTheDocument()
    expect(screen.queryByText(/Bundle status unknown/)).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Download STIX' })).toBeInTheDocument()
  }, 20_000)
})

// ── sonde 2 : double effet au montage (StrictMode, main.tsx) ────────────────

describe('bugrev-1360 — StrictMode (double effet au montage)', () => {
  it('le contrôle de fraîcheur aboutit quand même sous StrictMode', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    renderReview({ strict: true })
    await opened()
    await screen.findByText(/Bundle current/, {}, { timeout: 10_000 })
    expect(await screen.findByRole('button', { name: 'Download STIX' })).toBeInTheDocument()
  }, 20_000)

  it('sous StrictMode, un finalize manuel aboutit encore (poll non tué par le démontage simulé)', async () => {
    let completed = false
    api.fetchJob.mockImplementation(() => Promise.resolve(completed ? JOB_COMPLETED : JOB))
    api.finalizeJob.mockImplementation(() => { completed = true; return Promise.resolve({}) })
    renderReview({ strict: true })
    await opened()
    fireEvent.click(screen.getByRole('button', { name: /^Complete Review/ }))
    await waitFor(() => expect(api.finalizeJob).toHaveBeenCalledWith('job-1'), { timeout: 10_000 })
    expect(await screen.findByRole('button', { name: 'Download STIX' }, { timeout: 10_000 })).toBeInTheDocument()
    await screen.findByText(/Bundle current/, {}, { timeout: 10_000 })
  }, 20_000)
})

// ── sonde 3 : contournement par le dialogue OpenCTI laissé ouvert ──────────

describe('bugrev-1360 — le dialogue OpenCTI ouvert pendant une édition ne doit pas pousser un bundle périmé', () => {
  type TCProps = ComponentProps<typeof TopChrome>
  const baseProps: TCProps = {
    title: 'r.txt',
    pendingCount: 0,
    finalizing: false,
    onBack: () => {}, onGraph: () => {}, onCoverage: () => {},
    onFinalize: () => {}, onDownload: () => {},
    onDownloadSummary: () => {}, onPrintSummary: () => {},
    onDownloadSigma: () => {}, sigmaRuleCount: 0, sigmaDownloading: false,
    reviewCompleted: true,
    bundleStale: false,
    bundleStatusCheck: 'ok',
    autoFinalizing: false,
    bundleValidation: 'validated',
  }
  const tree = (props: TCProps) => (
    <ThemeProvider>
      <ReadOnlyContext.Provider value={false}>
        <MemoryRouter initialEntries={['/review/job-1']}>
          <Routes>
            <Route path="/review/:jobId" element={<TopChrome {...props} />} />
          </Routes>
        </MemoryRouter>
      </ReadOnlyContext.Provider>
    </ThemeProvider>
  )

  it('Export cliqué après que bundleStale est redevenu true (édition derrière la modale) est refusé', async () => {
    const utils = render(tree(baseProps))
    fireEvent.click(screen.getByRole('button', { name: /Export to OpenCTI/ }))
    await screen.findByRole('dialog')
    fireEvent.change(await screen.findByRole('combobox'), { target: { value: 'opencti' } })
    fireEvent.click(await screen.findByRole('button', { name: /^Preview$/ }))
    await screen.findByText(/New 1 · joins 0/)

    // une édition pendant que le dialogue est ouvert rend le bundle périmé
    // (la touche 'r' atteint encore la page derrière la modale native)
    utils.rerender(tree({ ...baseProps, bundleStale: true }))

    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    await act(async () => { await new Promise(r => setTimeout(r, 50)) })
    expect(api.exportToOpenCti).not.toHaveBeenCalled()
  }, 20_000)

  it('contrôle : sans édition, le même export part bien (le garde ne bloque pas le cas nominal)', async () => {
    render(tree(baseProps))
    fireEvent.click(screen.getByRole('button', { name: /Export to OpenCTI/ }))
    await screen.findByRole('dialog')
    fireEvent.change(await screen.findByRole('combobox'), { target: { value: 'opencti' } })
    fireEvent.click(await screen.findByRole('button', { name: /^Preview$/ }))
    await screen.findByText(/New 1 · joins 0/)
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    await waitFor(() => expect(api.exportToOpenCti).toHaveBeenCalledWith('job-1', 'opencti', 'a'.repeat(64)))
  }, 20_000)
})

// ── sonde 4 : handleRevalidate doit remettre "current" après un rebuild confirmé ──

describe('bugrev-1360 — Revalidate sur un bundle stale au montage', () => {
  it('un rebuild confirmé (waitForBundleCurrent=true) repasse le bandeau à "current" et rouvre les exports', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    api.fetchBundleStatus.mockResolvedValue(STATUS_STALE_9_8)
    api.fetchBundleMeta.mockResolvedValue({ ...BUNDLE_META, validation: 'unknown' })
    api.waitForBundleCurrent.mockResolvedValue(false)   // nothing publishes at mount
    renderReview()
    await opened()
    await screen.findByText(/Bundle outdated/)
    expect(screen.queryByRole('button', { name: 'Download STIX' })).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /^Revalidate$/ }))
    api.waitForBundleCurrent.mockResolvedValue(true)    // the rebuild publishes
    await waitFor(() => expect(api.finalizeJobQuick).toHaveBeenCalledWith('job-1'))

    await screen.findByText(/Bundle current/)
    expect(await screen.findByRole('button', { name: 'Download STIX' })).toBeInTheDocument()
  }, 20_000)
})

// ── sonde 5 : état d'erreur chez un lecteur (faux négatif fail-closed) ───────

describe('bugrev-1360 — sondage en échec chez un lecteur', () => {
  it('état explicite "Bundle status unknown", aucun bouton de téléchargement, F ne télécharge rien', async () => {
    api.fetchJob.mockImplementation(() => Promise.resolve(JOB_COMPLETED))
    api.fetchBundleStatus.mockRejectedValue(new Error('500: database unavailable'))
    renderReview({ reader: true })
    await opened()
    await screen.findByText(/Bundle status unknown/)
    expect(screen.queryByText(/Bundle current/)).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Download STIX' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Reviewed only/ })).not.toBeInTheDocument()
    fireEvent.keyDown(window, { key: 'f' })
    await act(async () => { await new Promise(r => setTimeout(r, 50)) })
    expect(downloadBundle).not.toHaveBeenCalled()
  }, 20_000)
})
