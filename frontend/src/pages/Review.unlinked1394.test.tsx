// #1394 — the review can show only the malware no relationship of the bundle cites. The filter
// reads the server's answer; it is read-only, turns off when the answer is suspended, and the
// by-type bulk actions are off while it is on (they cover every row of a type, not the filter).

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { Entity, Job, Relationship, UnlinkedMalware } from '../types'
import { ThemeProvider } from '../context/ThemeContext'
import { AuthContext, type AuthState } from '../context/AuthContext'
import Review from './Review'

const entity = (over: Partial<Entity>): Entity => ({
  id: 'e1', job_id: 'job-1', value: 'WellMess', entity_type: 'malware',
  context: '', confidence: 0.95, mitre_id: null, accepted: null, source: 'gliner',
  decision_origin: null, control_sample: false,
  ...over,
})

const ENTITIES = (): Entity[] => [
  entity({ id: 'e-high', value: 'WellMess', confidence: 0.97 }),
  entity({ id: 'e-lurk', value: 'Lurk', confidence: 0.9 }),
  entity({ id: 'e-auto', value: 'APT29', entity_type: 'threat_actor', confidence: 0.92,
           accepted: true, decision_origin: 'auto_policy' }),
]

const RELS = (): Relationship[] => [{
  id: 'r1', job_id: 'job-1', source_value: 'APT29', relationship_type: 'uses',
  target_value: 'WellMess', confidence: 0.95, accepted: null, evidence_text: null,
  evidence_label: 'observed',
}]

const NO_BASE_RULES = {
  job_id: 'job-1', techniques: [], technique_total: 0, rule_total: 0,
  tag_total: 0, evidence_total: 0, evidence_only: false,
}

const JOB: Job = {
  id: 'job-1', original_filename: 'r.txt', status: 'for_review',
  report_text: 'APT29 used WellMess and Lurk.', created_at: '', updated_at: '',
}

const READER: AuthState = {
  status: 'signed-in',
  me: { auth_mode: 'local', username: 'reader', display_name: 'Reader', role: 'reader', auth_source: 'local', csrf_token: 'c' },
  can: minimum => minimum === 'reader',
  setMe: () => undefined, signOut: () => Promise.resolve(), refresh: () => Promise.resolve(),
}

const ANALYST: AuthState = {
  status: 'signed-in',
  me: { auth_mode: 'local', username: 'analyst', display_name: 'Analyst', role: 'analyst', auth_source: 'local', csrf_token: 'c' },
  can: () => true,
  setMe: () => undefined, signOut: () => Promise.resolve(), refresh: () => Promise.resolve(),
}

const api = vi.hoisted(() => ({
  updateEntity: vi.fn(),
  updateRelationship: vi.fn(),
  bulkUpdateEntities: vi.fn(),
  bulkUpdateRelationships: vi.fn(),
  createEntity: vi.fn(),
  createRelationship: vi.fn(),
  finalizeJob: vi.fn(),
  fetchJob: vi.fn(),
  fetchEntities: vi.fn(),
  fetchRelationships: vi.fn(),
  fetchCoverageReportRules: vi.fn(),
  fetchBundleMeta: vi.fn(),
  fetchBundleStatus: vi.fn(),
  fetchUnlinkedMalware: vi.fn(),
}))

const WRITES = ['updateEntity', 'updateRelationship', 'bulkUpdateEntities', 'bulkUpdateRelationships',
  'createEntity', 'createRelationship', 'finalizeJob'] as const

vi.mock('../api/client', async () => ({
  BundleRefusedError: (await vi.importActual<typeof import('../api/client')>('../api/client')).BundleRefusedError,
  fetchJob: api.fetchJob,
  fetchBundleStatus: api.fetchBundleStatus,
  fetchEntities: api.fetchEntities,
  fetchRelationships: api.fetchRelationships,
  fetchThresholds: () => Promise.resolve({ enabled: true, auto_accept_level: 0.9, control_sample_rate: 0.1 }),
  fetchCoverageReportRules: api.fetchCoverageReportRules,
  fetchBundleMeta: api.fetchBundleMeta,
  fetchUnlinkedMalware: api.fetchUnlinkedMalware,
  updateEntity: api.updateEntity,
  updateRelationship: api.updateRelationship,
  bulkUpdateEntities: api.bulkUpdateEntities,
  bulkUpdateRelationships: api.bulkUpdateRelationships,
  createEntity: api.createEntity,
  createRelationship: api.createRelationship,
  finalizeJob: api.finalizeJob,
  finalizeJobQuick: vi.fn(() => Promise.resolve({})),
  sourceUrl: (id: string) => `/api/jobs/${id}/source`,
  detectionsExportUrl: (id: string) => `/api/jobs/${id}/detections/export`,
  errorDetail: (e: unknown) => String(e),
  apiFetch: (input: string, init?: RequestInit) => globalThis.fetch(input, { ...init, credentials: 'same-origin' }),
}))

vi.mock('../components/SourceViewer', () => ({ default: () => null }))

function renderAs(role: 'reader' | 'analyst' = 'reader') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <ThemeProvider>
      <QueryClientProvider client={qc}>
        <AuthContext.Provider value={role === 'reader' ? READER : ANALYST}>
          <MemoryRouter initialEntries={['/review/job-1']}>
            <Routes>
              <Route path="/review/:jobId" element={<Review />} />
            </Routes>
          </MemoryRouter>
        </AuthContext.Provider>
      </QueryClientProvider>
    </ThemeProvider>,
  )
}

const OK_ONE: UnlinkedMalware = { status: 'ok', reason: null, entity_ids: ['e-high'] }
const checkbox = () => screen.findByRole('checkbox', { name: /Malware without a relationship/ })

beforeEach(() => {
  for (const name of WRITES) api[name].mockReset().mockResolvedValue({})
  api.fetchJob.mockReset().mockResolvedValue(JOB)
  api.fetchEntities.mockReset().mockImplementation(() => Promise.resolve(ENTITIES()))
  api.fetchRelationships.mockReset().mockImplementation(() => Promise.resolve(RELS()))
  api.fetchCoverageReportRules.mockReset().mockResolvedValue(NO_BASE_RULES)
  api.fetchBundleStatus.mockReset()
    .mockResolvedValue({ review_revision: 2, bundle_review_revision: 2, bundle_stale: false })
  api.fetchBundleMeta.mockReset().mockResolvedValue({
    validation: 'validated', export_mode: 'reviewed_only',
    counts: { entities: { accepted: 1, rejected: 0, pending: 2, held: 0 },
              relationships: { accepted: 0, rejected: 0, pending: 1, held: 0 } },
    unreviewed: { entities: 2, relationships: 1 },
  })
  api.fetchUnlinkedMalware.mockReset().mockResolvedValue(OK_ONE)
  localStorage.clear()
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('Review — malware without a relationship (#1394)', () => {
  it('lists only the unlinked malware, says so in the note, and clears with Clear filter', async () => {
    renderAs('reader')
    await screen.findAllByText('Lurk', {}, { timeout: 10_000 })
    const box = await checkbox()
    await waitFor(() => expect(box).toBeEnabled())
    expect(box.closest('label')).toHaveTextContent('(1)')

    fireEvent.click(box)
    expect(await screen.findByText(/Showing 1 of 3/)).toBeInTheDocument()
    expect(screen.getByText(/malware without a relationship/)).toBeInTheDocument()
    expect(screen.queryAllByText('Lurk')).toHaveLength(0)

    fireEvent.click(screen.getByRole('button', { name: 'Clear filter' }))
    await waitFor(() => expect(screen.queryByText(/Showing 1 of 3/)).not.toBeInTheDocument())
    expect(screen.queryAllByText('Lurk').length).toBeGreaterThan(0)
  })

  it('sends no write while the filter is used, as a reader', async () => {
    renderAs('reader')
    fireEvent.click(await checkbox())
    await screen.findByText(/Showing 1 of 3/)
    await new Promise(resolve => setTimeout(resolve, 20))
    for (const name of WRITES) expect(api[name]).not.toHaveBeenCalled()
  })

  it('says why the filter is unavailable when the answer is suspended, and cannot be ticked', async () => {
    api.fetchUnlinkedMalware.mockResolvedValue({ status: 'suspended', reason: 'relations_degraded', entity_ids: [] })
    renderAs('reader')
    const box = await checkbox()
    await waitFor(() => expect(box).toBeDisabled())
    expect(screen.getByText(/The run read only part of the report, or Stage 3 failed/)).toBeInTheDocument()
    expect(box).not.toBeChecked()
  })

  it('is unavailable at mount when the stored bundle is stale (a decision since the build)', async () => {
    api.fetchBundleStatus.mockResolvedValue({ review_revision: 9, bundle_review_revision: 8, bundle_stale: true })
    renderAs('reader')
    const box = await checkbox()
    await waitFor(() => expect(screen.getByText(/Rows changed since the bundle was built/)).toBeInTheDocument())
    expect(box).toBeDisabled()
  })

  it('turns the by-type bulk actions off while the filter is on (analyst)', async () => {
    renderAs('analyst')
    fireEvent.click(await checkbox())
    await screen.findByText(/Showing 1 of 3/)
    const accepts = document.querySelectorAll('.rail-accept')
    const rejects = document.querySelectorAll('.rail-reject')
    expect(accepts.length).toBeGreaterThan(0)
    for (const button of [...accepts, ...rejects]) expect(button).toBeDisabled()
  })

  it('filters the table view too', async () => {
    renderAs('analyst')
    fireEvent.click(await checkbox())
    await screen.findByText(/Showing 1 of 3/)
    fireEvent.click(screen.getByRole('button', { name: 'Table' }))
    await waitFor(() => expect(screen.queryAllByText('WellMess').length).toBeGreaterThan(0))
    expect(document.querySelectorAll('.triage-table tbody tr, [data-entity-row]').length).toBeLessThan(3)
    expect(screen.queryAllByText('Lurk')).toHaveLength(0)
  })

  it('is unavailable when only part of the entities is loaded', async () => {
    api.fetchBundleMeta.mockResolvedValue({
      validation: 'validated', export_mode: 'reviewed_only',
      counts: { entities: { accepted: 1, rejected: 0, pending: 6000, held: 0 },
                relationships: { accepted: 0, rejected: 0, pending: 1, held: 0 } },
      unreviewed: { entities: 6000, relationships: 1 },
    })
    renderAs('reader')
    expect(await screen.findByText(/Only part of the entities is loaded/)).toBeInTheDocument()
    expect(await checkbox()).toBeDisabled()
  })

  it('says so when the request failed, instead of waiting forever', async () => {
    api.fetchUnlinkedMalware.mockRejectedValue(new Error('429 Too Many Requests'))
    renderAs('reader')
    expect(await screen.findByText(/The answer could not be read/)).toBeInTheDocument()
    expect(await checkbox()).toBeDisabled()
  })
})
