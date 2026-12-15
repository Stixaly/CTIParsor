// #807 — a reader opens the graph read-only: the Graph page shows no control that
// edits the links or rebuilds the bundle, and no handler sends such a write.
// The reader role is the one `useCanWrite()` refuses (api/auth.ts `WRITE_ROLE`).

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import Graph from './Graph'
import type { BundleLint, Entity, Job, Relationship, StixBundle } from '../types'
import { ThemeProvider } from '../context/ThemeContext'
import { AuthContext, type AuthState } from '../context/AuthContext'
import { BundleRefusedError } from '../api/client'

const api = vi.hoisted(() => ({
  fetchJob: vi.fn(),
  fetchEntities: vi.fn(),
  fetchRelationships: vi.fn(),
  fetchBundle: vi.fn(),
  fetchBundleLedger: vi.fn(),
  updateRelationship: vi.fn(),
  deleteRelationship: vi.fn(),
  createRelationship: vi.fn(),
  createEntity: vi.fn(),
  finalizeJobQuick: vi.fn(),
}))

const WRITES = ['updateRelationship', 'deleteRelationship', 'createRelationship', 'createEntity',
  'finalizeJobQuick'] as const

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchJob: api.fetchJob,
  fetchEntities: api.fetchEntities,
  fetchRelationships: api.fetchRelationships,
  fetchBundle: api.fetchBundle,
  fetchBundleLedger: api.fetchBundleLedger,
  updateRelationship: api.updateRelationship,
  deleteRelationship: api.deleteRelationship,
  createRelationship: api.createRelationship,
  createEntity: api.createEntity,
  finalizeJobQuick: api.finalizeJobQuick,
}))

const ENTITIES: Entity[] = [
  { id: 'e-apt', job_id: 'job-1', value: 'APT29', entity_type: 'threat_actor', context: '',
    confidence: 0.95, mitre_id: null, accepted: true, source: 'gliner',
    decision_origin: null, control_sample: false },
  { id: 'e-mal', job_id: 'job-1', value: 'WINELOADER', entity_type: 'malware', context: '',
    confidence: 0.9, mitre_id: null, accepted: true, source: 'gliner',
    decision_origin: null, control_sample: false },
]

const RELATIONSHIPS: Relationship[] = [{
  id: 'rel-1', job_id: 'job-1', source_value: 'APT29', relationship_type: 'uses',
  target_value: 'WINELOADER', confidence: 0.8, accepted: null, evidence_text: null,
  evidence_label: 'observed',
}]

const JOB: Job = {
  id: 'job-1', original_filename: 'r.txt', status: 'completed',
  report_text: 'APT29 used WINELOADER.', created_at: '', updated_at: '',
}

const BUNDLE: StixBundle = { id: 'bundle--1', type: 'bundle', objects: [
  { id: 'threat-actor--a', type: 'threat-actor', name: 'APT29' },
] }

const auth = (role: 'reader' | 'analyst'): AuthState => ({
  status: 'signed-in',
  me: { auth_mode: 'local', username: role, display_name: role, role, auth_source: 'local', csrf_token: 'c' },
  can: () => true,
  setMe: () => undefined, signOut: () => Promise.resolve(), refresh: () => Promise.resolve(),
})

function renderGraph(role: 'reader' | 'analyst') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <ThemeProvider>
      <QueryClientProvider client={qc}>
        <AuthContext.Provider value={auth(role)}>
          <MemoryRouter initialEntries={['/graph/job-1']}>
            <Routes>
              <Route path="/graph/:jobId" element={<Graph />} />
              <Route path="/review/:jobId" element={<p>review page</p>} />
            </Routes>
          </MemoryRouter>
        </AuthContext.Provider>
      </QueryClientProvider>
    </ThemeProvider>,
  )
}

// The page's write controls, by their visible text or title (see Graph.tsx).
const EDIT_LINKS = 'Edit links'
const REBUILD = /Rebuild|Build it now/

beforeEach(() => {
  for (const name of WRITES) api[name].mockReset().mockResolvedValue({})
  api.fetchJob.mockReset().mockResolvedValue(JOB)
  api.fetchEntities.mockReset().mockResolvedValue(ENTITIES)
  api.fetchRelationships.mockReset().mockResolvedValue(RELATIONSHIPS)
  // No bundle yet: the page offers to build one.
  api.fetchBundle.mockReset().mockRejectedValue(new Error('404: no bundle yet'))
  api.fetchBundleLedger.mockReset().mockResolvedValue(null)
  localStorage.clear()
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('Graph — a reader sees the graph and nothing that changes it (#807)', () => {
  it('shows no Edit links control on the review rows', async () => {
    renderGraph('reader')
    await screen.findByRole('button', { name: 'Review rows' })

    expect(screen.queryByTitle(EDIT_LINKS)).not.toBeInTheDocument()
  })

  it('shows no Edit links control on the bundle view either', async () => {
    api.fetchBundle.mockResolvedValue(BUNDLE)
    api.fetchBundleLedger.mockResolvedValue({ version: 1, objects: {}, entities: [], relationships: [], removed: [] })
    renderGraph('reader')
    await screen.findByRole('button', { name: 'STIX bundle' })

    expect(screen.queryByTitle(EDIT_LINKS)).not.toBeInTheDocument()
  })

  it('offers no Build it now control when no bundle has been built', async () => {
    renderGraph('reader')
    await screen.findByText('No STIX bundle has been built for this report yet')

    expect(screen.queryByRole('button', { name: REBUILD })).not.toBeInTheDocument()
  })

  it('offers no rebuild control when the stored bundle was refused', async () => {
    api.fetchBundle.mockRejectedValue(new BundleRefusedError(422, ['bad object']))
    renderGraph('reader')
    await screen.findByRole('alert')

    expect(screen.queryByRole('button', { name: REBUILD })).not.toBeInTheDocument()
  })

  it('offers no rebuild control on a bundle built before provenance tracking', async () => {
    api.fetchBundle.mockResolvedValue(BUNDLE)
    renderGraph('reader')
    await screen.findByText(/built before provenance tracking/)

    expect(screen.queryByRole('button', { name: /Rebuild/ })).not.toBeInTheDocument()
  })

  it('sends no write while the read-only page loads and is used', async () => {
    renderGraph('reader')
    fireEvent.click(await screen.findByRole('button', { name: 'Review rows' }))
    fireEvent.click(await screen.findByRole('button', { name: 'STIX bundle' }))
    await waitFor(() => expect(api.fetchEntities).toHaveBeenCalled())

    for (const name of WRITES) expect(api[name]).not.toHaveBeenCalled()
  })
})

describe('Graph — an analyst keeps the link editor and the rebuild controls (#807)', () => {
  it('shows Edit links and opens the editor', async () => {
    renderGraph('analyst')
    fireEvent.click(await screen.findByTitle(EDIT_LINKS))

    expect(await screen.findByText('Edit relationships')).toBeInTheDocument()
  })

  it('offers Build it now when no bundle has been built', async () => {
    renderGraph('analyst')
    expect(await screen.findByRole('button', { name: 'Build it now' })).toBeInTheDocument()
  })
})

const EMPTY_LINT: BundleLint = {
  findings: [],
  counts: Object.fromEntries(Array.from({ length: 8 }, (_, i) => [`L0${i + 1}`, 0])),
  truncated: {},
  not_evaluated: {},
  skipped_objects: 0,
  unparsable_dates: 0,
}

describe('Graph — bundle consistency', () => {
  async function openLint(bundle = BUNDLE) {
    api.fetchBundle.mockResolvedValue(bundle)
    renderGraph('reader')
    fireEvent.click(await screen.findByRole('button', { name: 'Consistency' }))
  }

  it('distinguishes loading from a completed check with zero findings', async () => {
    let finish!: (response: Response) => void
    const fetch = vi.fn(() => new Promise<Response>(resolve => { finish = resolve }))
    vi.stubGlobal('fetch', fetch)
    await openLint()

    expect(await screen.findByText('Checking…')).toBeInTheDocument()
    expect(screen.queryByText('0 findings')).not.toBeInTheDocument()
    expect(fetch).toHaveBeenCalledWith('/api/jobs/job-1/bundle/lint', expect.anything())

    finish(Response.json(EMPTY_LINT))
    expect(await screen.findByText('0 findings')).toBeInTheDocument()
    expect(screen.queryByText('Checking…')).not.toBeInTheDocument()
  })

  it('lists findings and opens the corresponding node detail on click', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({
      ...EMPTY_LINT, counts: { ...EMPTY_LINT.counts, L06: 107 }, truncated: { L06: true },
      findings: [{ rule: 'L06', severity: 'info', message: 'Domain object has no relationship.',
        object_ids: ['threat-actor--a'] }],
    })))
    await openLint()

    expect(await screen.findByText('Domain object has no relationship.')).toBeInTheDocument()
    expect(screen.getByText('107 findings')).toBeInTheDocument()
    expect(screen.getByText(/list truncated/)).toBeInTheDocument()
    fireEvent.click(await screen.findByRole('button', { name: 'APT29' }))
    expect(await screen.findByText('Why it is in the bundle')).toBeInTheDocument()
    expect(screen.getByText('threat-actor--a')).toBeInTheDocument()
  })

  it('opens the corresponding edge detail for a relationship drawn in the graph', async () => {
    const first = { id: 'tool--first', type: 'tool', name: 'First Tool' }
    const second = { id: 'tool--second', type: 'tool', name: 'Second Tool' }
    const edge = {
      id: 'relationship--example', type: 'relationship', source_ref: first.id,
      target_ref: second.id, relationship_type: 'related-to',
    }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({
      ...EMPTY_LINT, counts: { ...EMPTY_LINT.counts, L08: 1 },
      findings: [{ rule: 'L08', severity: 'info', message: 'No evidence', object_ids: [edge.id] }],
    })))
    await openLint({ ...BUNDLE, objects: [first, second, edge] })

    expect(await screen.findByText('No evidence')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'First Tool related-to Second Tool' }))
    expect(await screen.findByText('Why it is in the bundle')).toBeInTheDocument()
    expect(screen.getByText(edge.id)).toBeInTheDocument()
  })

  it('labels findings for a shared STIX id with the last version in bundle order', async () => {
    const first = { id: 'tool--first', type: 'tool', name: 'First Tool', modified: '2025-01-02T00:00:00Z' }
    const last = { ...first, name: 'Renamed Tool', modified: '2025-01-01T00:00:00Z' }
    const second = { id: 'tool--second', type: 'tool', name: 'Renamed Tool' }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({
      ...EMPTY_LINT, counts: { ...EMPTY_LINT.counts, L02: 1 },
      findings: [{ rule: 'L02', severity: 'warning', message: 'Duplicate tool name Renamed Tool',
        object_ids: [first.id, second.id] }],
    })))
    await openLint({ ...BUNDLE, objects: [first, last, second] })

    expect(await screen.findByText('Duplicate tool name Renamed Tool')).toBeInTheDocument()
    expect(screen.getByTitle(first.id)).toHaveTextContent('Renamed Tool')
  })

  it('displays the HTTP error message instead of zero findings', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json(
      { detail: 'Bundle not yet available' }, { status: 404 },
    )))
    await openLint()

    expect(await screen.findByText('Check failed: Bundle not yet available')).toBeInTheDocument()
    expect(screen.queryByText('0 findings')).not.toBeInTheDocument()
  })

  it('displays the bundle error instead of zero findings', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({
      ...EMPTY_LINT, bundle_error: 'objects is not a list',
    })))
    api.fetchBundle.mockResolvedValue({ ...BUNDLE, objects: {} })
    renderGraph('reader')
    fireEvent.click(await screen.findByRole('button', { name: 'Consistency' }))

    expect(await screen.findByText('Check failed: objects is not a list')).toBeInTheDocument()
    expect(screen.queryByText('0 findings')).not.toBeInTheDocument()
  })

  it('marks a report in a finding as outside the graph without offering selection', async () => {
    const report = { id: 'report--a', type: 'report', name: 'Weekly report', object_refs: ['tool--missing'] }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({
      ...EMPTY_LINT, counts: { ...EMPTY_LINT.counts, L01: 1 },
      findings: [{ rule: 'L01', severity: 'warning', message: 'Dangling report reference', object_ids: [report.id] }],
    })))
    await openLint({ ...BUNDLE, objects: [report] })

    expect(await screen.findByText('Dangling report reference')).toBeInTheDocument()
    expect(screen.getByText('Weekly report — not in the graph')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Weekly report/ })).not.toBeInTheDocument()
  })

  it('does not present unavailable rules as zero', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({
      ...EMPTY_LINT, not_evaluated: { L04: 'Mapping ledger is unavailable.', L08: 'Mapping ledger is unavailable.' },
    })))
    await openLint()

    const unavailable = await screen.findAllByText(/Not evaluated — Mapping ledger is unavailable/)
    expect(unavailable).toHaveLength(2)
    expect(unavailable[0]).toHaveTextContent('L04: Not evaluated')
    expect(unavailable[1]).toHaveTextContent('L08: Not evaluated')
    expect(screen.getByText('0 findings')).toBeInTheDocument()
  })

  it('remains usable with Consistency panel when the bundle contains malformed objects (#1094)', async () => {
    const malformed = {
      id: 'bundle--bad',
      type: 'bundle',
      objects: [null, 'x', { id: 'threat-actor--a', type: 'threat-actor', name: 'APT29' }],
    } as unknown as StixBundle
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({
      ...EMPTY_LINT, skipped_objects: 2, counts: { ...EMPTY_LINT.counts, L06: 1 },
      findings: [{ rule: 'L06', severity: 'info', message: 'Domain object has no relationship.', object_ids: ['threat-actor--a'] }],
    })))
    await openLint(malformed)

    expect(await screen.findByRole('status')).toHaveTextContent('2 objects skipped')
    expect(await screen.findByText('Objects skipped: 2')).toBeInTheDocument()
    expect(screen.getByText('Domain object has no relationship.')).toBeInTheDocument()
  })
})
