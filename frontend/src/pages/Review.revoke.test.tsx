import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { Entity, Job, Relationship } from '../types'
import { ThemeProvider } from '../context/ThemeContext'
import Review from './Review'

// #1098.3 — the Sigma-archive download's object URL must be revoked in a finally,
// so a save click that throws does not leak it.
const api = vi.hoisted(() => ({
  fetchJob: vi.fn(),
  fetchEntities: vi.fn(),
  fetchRelationships: vi.fn(),
  fetchCoverageReportRules: vi.fn(),
  fetchJobFunnel: vi.fn(),
  fetchBundleStatus: vi.fn(),
}))

vi.mock('../api/client', async importOriginal => {
  const orig = await importOriginal<typeof import('../api/client')>()
  return {
    ...orig,
    fetchJob: api.fetchJob,
    fetchBundleStatus: api.fetchBundleStatus,
    fetchEntities: api.fetchEntities,
    fetchRelationships: api.fetchRelationships,
    fetchThresholds: () => Promise.resolve({ enabled: true, auto_accept_level: 0.9, control_sample_rate: 0.1 }),
    fetchCoverageReportRules: api.fetchCoverageReportRules,
    fetchJobFunnel: api.fetchJobFunnel,
    updateEntity: vi.fn(() => Promise.resolve({})),
    updateRelationship: vi.fn(() => Promise.resolve({})),
    createEntity: vi.fn(), createRelationship: vi.fn(),
    finalizeJob: vi.fn(), finalizeJobQuick: vi.fn(() => Promise.resolve({})),
    fetchBundleStatus: () => Promise.resolve({ review_revision: 1, bundle_review_revision: 1, bundle_stale: false }),
    waitForBundleCurrent: vi.fn(() => Promise.resolve(true)),
    fetchBundleWithVerdict: vi.fn(() => Promise.resolve({ bundle: {}, validation: 'validated', exportMode: 'all' })),
    bulkUpdateEntities: vi.fn(),
    sourceUrl: (id: string) => `/api/jobs/${id}/source`,
    detectionsExportUrl: (id: string) => `/api/jobs/${id}/detections/export`,
    apiFetch: (input: string, init?: RequestInit) => globalThis.fetch(input, { ...init, credentials: 'same-origin' }),
  }
})

vi.mock('../api/auth', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/auth')>()),
  fetchMe: () => Promise.resolve({
    auth_mode: 'off', username: null, display_name: null, role: null, auth_source: null, csrf_token: null,
  }),
}))

vi.mock('../components/SourceViewer', () => ({ default: () => null }))

const JOB: Job = {
  id: 'job-1', original_filename: 'r.txt', status: 'for_review',
  report_text: 'APT29 used WellMess and WellMail.', created_at: '', updated_at: '',
}

const entity = (over: Partial<Entity>): Entity => ({
  id: 'e1', job_id: 'job-1', value: 'WellMess', entity_type: 'malware',
  context: '', confidence: 0.95, mitre_id: null, accepted: null, source: 'gliner',
  decision_origin: null, control_sample: false, ...over,
})
const ENTITIES: Entity[] = [entity({ id: 'e1', value: 'WellMess', confidence: 0.97 })]
const RELS: Relationship[] = []

// rule_total > 0 so the "Detection rules" download button is enabled.
const RULES = {
  job_id: 'job-1', techniques: [], technique_total: 0, rule_total: 3,
  tag_total: 3, evidence_total: 0, evidence_only: false,
}

function renderReview() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <ThemeProvider>
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/review/job-1']}>
          <Routes>
            <Route path="/review/:jobId" element={<Review />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>
    </ThemeProvider>,
  )
}

beforeEach(() => {
  localStorage.clear()
  api.fetchJob.mockReset().mockResolvedValue(JOB)
  api.fetchEntities.mockReset().mockResolvedValue(ENTITIES)
  api.fetchRelationships.mockReset().mockResolvedValue(RELS)
  api.fetchCoverageReportRules.mockReset().mockResolvedValue(RULES)
  api.fetchJobFunnel.mockReset().mockResolvedValue({ job_id: 'job-1', stages: [] })
  // #1360: by default the stored bundle is current at mount.
  api.fetchBundleStatus.mockReset()
    .mockResolvedValue({ review_revision: 2, bundle_review_revision: 2, bundle_stale: false })
  URL.createObjectURL = vi.fn(() => 'blob:sigma')
  URL.revokeObjectURL = vi.fn()
  vi.stubGlobal('fetch', vi.fn(async () => new Response(new Blob(['zip']), {
    status: 200, headers: { 'content-disposition': 'attachment; filename="r_sigma_rules.zip"' },
  })))
  vi.spyOn(window, 'alert').mockImplementation(() => {})
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('Review — the Sigma ZIP URL is revoked even when the click throws (#1098.3)', () => {
  it('revokes the object URL in a finally when a.click() throws', async () => {
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => { throw new Error('save failed') })
    renderReview()
    const button = await screen.findByRole('button', { name: /Detection rules/ })
    await waitFor(() => expect(button).toBeEnabled())
    try { fireEvent.click(button) } catch { /* the mocked click throws */ }
    await new Promise(r => setTimeout(r, 200))          // the deferred revocation
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:sigma')
    expect(document.querySelectorAll('a[download]')).toHaveLength(0)
  })

  it('revokes the object URL after a normal click too', async () => {
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    renderReview()
    const button = await screen.findByRole('button', { name: /Detection rules/ })
    await waitFor(() => expect(button).toBeEnabled())
    try { fireEvent.click(button) } catch { /* the mocked click throws */ }
    await waitFor(() => expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:sigma'))
  })
})
