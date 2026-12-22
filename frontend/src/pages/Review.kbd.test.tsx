// #1248 — the Review page's keyboard shortcuts had no "in flight" guard:
// a double press of `f` sent two POST /finalize, and a double press of `a`/`r`/`u`
// sent two PATCHes for the SAME entity (the handler installed by the previous
// render still closes over the old focusedId when the second keydown arrives in
// the same tick, before React re-renders).

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { Entity, Job, Relationship } from '../types'
import { ThemeProvider } from '../context/ThemeContext'
import Review from './Review'

const entity = (over: Partial<Entity>): Entity => ({
  id: 'e1', job_id: 'job-1', value: 'WellMess', entity_type: 'malware',
  context: '', confidence: 0.95, mitre_id: null, accepted: null, source: 'gliner',
  decision_origin: null, control_sample: false,
  ...over,
})

// Doc order (by first appearance in the report text): APT29, WellMess, WellMail.
// e-auto is already accepted, so `j` focuses e-high and a decision on it moves
// the focus to e-control — the next pending entity.
const INITIAL_ENTITIES = (): Entity[] => [
  entity({ id: 'e-auto', value: 'APT29', entity_type: 'threat_actor', confidence: 0.92,
           accepted: true, decision_origin: 'auto_policy' }),
  entity({ id: 'e-high', value: 'WellMess', confidence: 0.97 }),
  entity({ id: 'e-control', value: 'WellMail', confidence: 0.95, control_sample: true }),
]

const INITIAL_RELS = (): Relationship[] => [{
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
  report_text: 'APT29 used WellMess and WellMail.', created_at: '', updated_at: '',
}

let store: { entities: Entity[]; rels: Relationship[] }

const applyEntity = (id: string, patch: Partial<Entity>) => {
  store.entities = store.entities.map(e => e.id === id ? { ...e, ...patch } : e)
}

const api = vi.hoisted(() => ({
  updateEntity: vi.fn(),
  updateRelationship: vi.fn(),
  bulkUpdateEntities: vi.fn(),
  bulkUpdateRelationships: vi.fn(),
  fetchJob: vi.fn(),
  fetchEntities: vi.fn(),
  fetchRelationships: vi.fn(),
  finalizeJob: vi.fn(),
  finalizeJobQuick: vi.fn(),
  createRelationship: vi.fn(),
  fetchCoverageReportRules: vi.fn(),
  fetchBundleStatus: vi.fn(),
}))

vi.mock('../api/client', async () => ({
  BundleRefusedError: (await vi.importActual<typeof import('../api/client')>('../api/client')).BundleRefusedError,
  fetchJob: api.fetchJob,
  fetchBundleStatus: api.fetchBundleStatus,
  fetchEntities: api.fetchEntities,
  fetchRelationships: api.fetchRelationships,
  fetchThresholds: () => Promise.resolve({ enabled: true, auto_accept_level: 0.9, control_sample_rate: 0.1 }),
  fetchCoverageReportRules: api.fetchCoverageReportRules,
  updateEntity: api.updateEntity,
  updateRelationship: api.updateRelationship,
  bulkUpdateEntities: api.bulkUpdateEntities,
  bulkUpdateRelationships: api.bulkUpdateRelationships,
  createEntity: vi.fn(), createRelationship: api.createRelationship,
  finalizeJob: api.finalizeJob, finalizeJobQuick: api.finalizeJobQuick,
  fetchBundleStatus: () => Promise.resolve({ review_revision: 1, bundle_review_revision: 1, bundle_stale: false }),
  waitForBundleCurrent: vi.fn(() => Promise.resolve(true)),
  fetchBundleWithVerdict: vi.fn(() => Promise.resolve({ bundle: {}, validation: 'validated', exportMode: 'all' })),
  sourceUrl: (id: string) => `/api/jobs/${id}/source`,
  detectionsExportUrl: (id: string) => `/api/jobs/${id}/detections/export`,
  errorDetail: (e: unknown) => String(e),
  apiFetch: (input: string, init?: RequestInit) => globalThis.fetch(input, { ...init, credentials: 'same-origin' }),
}))

vi.mock('../api/auth', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/auth')>()),
  fetchMe: () => Promise.resolve({
    auth_mode: 'off', username: null, display_name: null, role: null, auth_source: null, csrf_token: null,
  }),
}))

vi.mock('../components/SourceViewer', () => ({ default: () => null }))

function renderReview() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const utils = render(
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
  return { qc, ...utils }
}

const opened = () => screen.findAllByText('WellMess', {}, { timeout: 10_000 })
const card = (id: string) => document.querySelector(`[data-marg-id="${id}"]`) as HTMLElement

/** Two keydowns in the SAME tick: the second one is delivered to the handler
 *  installed by the previous render, exactly like a fast double press in the
 *  browser before React re-renders. */
const pressTwiceSameTick = (key: string) => {
  act(() => {
    window.dispatchEvent(new KeyboardEvent('keydown', { key }))
    window.dispatchEvent(new KeyboardEvent('keydown', { key }))
  })
}

beforeEach(() => {
  store = { entities: INITIAL_ENTITIES(), rels: INITIAL_RELS() }
  api.updateEntity.mockReset().mockImplementation((_j: string, id: string, patch: Partial<Entity>) => {
    applyEntity(id, patch)
    return Promise.resolve({})
  })
  api.updateRelationship.mockReset().mockImplementation(() => Promise.resolve({}))
  api.bulkUpdateEntities.mockReset().mockImplementation(() => Promise.resolve({ updated: 0 }))
  api.bulkUpdateRelationships.mockReset()
  api.fetchJob.mockReset().mockImplementation(() => Promise.resolve(JOB))
  api.fetchEntities.mockReset().mockImplementation(() => Promise.resolve(store.entities.map(e => ({ ...e }))))
  api.fetchRelationships.mockReset().mockImplementation(() => Promise.resolve(store.rels.map(r => ({ ...r }))))
  api.fetchCoverageReportRules.mockReset().mockImplementation(() => Promise.resolve(NO_BASE_RULES))
  // #1360: by default the stored bundle is current at mount.
  api.fetchBundleStatus.mockReset()
    .mockResolvedValue({ review_revision: 2, bundle_review_revision: 2, bundle_stale: false })
  api.finalizeJob.mockReset().mockImplementation(() => Promise.resolve({}))
  api.finalizeJobQuick.mockReset().mockImplementation(() => Promise.resolve({}))
  api.createRelationship.mockReset()
  localStorage.clear()
  // Focusing an entity scrolls its mark into view; jsdom has no layout.
  Element.prototype.scrollIntoView = vi.fn()
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('Review — a double press of f sends one POST /finalize (#1248)', () => {
  it('two keydown f in the same tick call finalizeJob only once', async () => {
    renderReview()
    await opened()

    pressTwiceSameTick('f')
    await waitFor(() => expect(api.finalizeJob).toHaveBeenCalledTimes(1))
    expect(api.finalizeJob).toHaveBeenCalledWith('job-1')
  }, 20_000)

  it('f works again once the first finalize has finished (even in failure)', async () => {
    vi.spyOn(window, 'alert').mockImplementation(() => {})
    api.finalizeJob.mockRejectedValueOnce(new Error('500: boom'))
    renderReview()
    await opened()

    fireEvent.keyDown(window, { key: 'f' })
    await waitFor(() => expect(api.finalizeJob).toHaveBeenCalledTimes(1))
    // Let the first finalize run to its finally block.
    await act(async () => { await new Promise(r => setTimeout(r, 30)) })

    fireEvent.keyDown(window, { key: 'f' })
    await waitFor(() => expect(api.finalizeJob).toHaveBeenCalledTimes(2))
  }, 20_000)
})

describe('Review — a double press of a/r/u sends one PATCH and moves on (#1248)', () => {
  it.each([
    ['a', { accepted: true, decision_origin: 'human' }],
    ['r', { accepted: false, decision_origin: 'human' }],
    ['u', { accepted: null, decision_origin: 'human' }],
  ])('two keydown %s in the same tick send a single PATCH on the focused entity', async (key, patch) => {
    renderReview()
    await opened()

    fireEvent.keyDown(window, { key: 'j' })           // focus the first pending entity
    expect(card('e-high')).toHaveClass('focused')

    pressTwiceSameTick(key)
    await waitFor(() => expect(api.updateEntity).toHaveBeenCalledTimes(1))
    expect(api.updateEntity).toHaveBeenCalledWith('job-1', 'e-high', patch)
  }, 20_000)

  it('two rapid a presses accept only the focused entity, then focus the next pending one', async () => {
    renderReview()
    await opened()

    fireEvent.keyDown(window, { key: 'j' })
    expect(card('e-high')).toHaveClass('focused')

    pressTwiceSameTick('a')
    await waitFor(() => expect(api.updateEntity).toHaveBeenCalledTimes(1))
    expect(api.updateEntity).toHaveBeenCalledWith('job-1', 'e-high',
      { accepted: true, decision_origin: 'human' })
    // The focus moved to the next pending entity, not skipped.
    await waitFor(() => expect(card('e-control')).toHaveClass('focused'))
    expect(card('e-high')).toHaveClass('accepted')
    expect(card('e-control')).not.toHaveClass('accepted')

    // The guard does not over-block: once the focus changed, `a` decides the new entity.
    fireEvent.keyDown(window, { key: 'a' })
    await waitFor(() => expect(api.updateEntity).toHaveBeenCalledTimes(2))
    expect(api.updateEntity).toHaveBeenLastCalledWith('job-1', 'e-control',
      { accepted: true, decision_origin: 'human' })
  }, 20_000)

  it('a then u on the same entity are two different decisions and both go out', async () => {
    renderReview()
    await opened()

    fireEvent.keyDown(window, { key: 'j' })
    act(() => {
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'a' }))
      window.dispatchEvent(new KeyboardEvent('keydown', { key: 'u' }))
    })
    await waitFor(() => expect(api.updateEntity).toHaveBeenCalledTimes(2))
    expect(api.updateEntity).toHaveBeenNthCalledWith(1, 'job-1', 'e-high',
      { accepted: true, decision_origin: 'human' })
    expect(api.updateEntity).toHaveBeenNthCalledWith(2, 'job-1', 'e-high',
      { accepted: null, decision_origin: 'human' })
  }, 20_000)
})
