import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { Entity, Job, Relationship } from '../types'
import { ThemeProvider } from '../context/ThemeContext'
import TriageTable, {
  defangDisplay, filterSortRows,
  type TriageRow, type TriageState,
} from './TriageTable'
import { ReadOnlyContext } from './review/readOnly'
import Review from '../pages/Review'

// #718 — the triage table: unit tests of the component alone, then tests that
// render the whole Review page to prove the table runs the SAME mutations as
// the margin (same PATCH per row), signals a refused PATCH, and lets the page's
// existing shortcuts act on the focused row.

const entity = (over: Partial<Entity>): Entity => ({
  id: 'e1', job_id: 'job-1', value: 'WellMess', entity_type: 'malware',
  context: '', confidence: 0.95, mitre_id: null, accepted: null, source: 'llm',
  decision_origin: null, control_sample: false, mentions: [],
  ...over,
})

const ENTITIES: Entity[] = [
  entity({
    id: 'e-dom', value: 'evil-c2-domain.ru', entity_type: 'domain', source: 'regex', confidence: 0.7,
    mentions: [{ start: 0, end: 5, sentence: 'The C2 server was observed.', mapped: true }],
  }),
  entity({ id: 'e-ip', value: '185.220.101.45', entity_type: 'ipv4', source: 'ioc', confidence: 0.99 }),
  entity({ id: 'e-mal', value: 'WellMess', accepted: true, decision_origin: 'auto_policy', context: 'payload' }),
  entity({ id: 'e-actor', value: 'APT29', entity_type: 'threat_actor', accepted: false, decision_origin: 'human', confidence: 0.5 }),
]

const RELS: Relationship[] = [{
  id: 'r1', job_id: 'job-1', source_value: 'evil-c2-domain.ru', relationship_type: 'hosts',
  target_value: 'WellMess', confidence: 0.9, accepted: null,
  evidence_text: 'The report says the domain hosts the payload.', evidence_label: 'observed',
}]

type Props = React.ComponentProps<typeof TriageTable>

function renderTable(over: Partial<Props> = {}, readOnly = false) {
  const props: Props = {
    entities: ENTITIES,
    rels: RELS,
    onAccept: vi.fn(),
    onReject: vi.fn(),
    onReset: vi.fn(),
    onBulkEntities: vi.fn(),
    onBulkRels: vi.fn(),
    entityTypeOf: v => (v === 'evil-c2-domain.ru' ? 'domain' : v === '185.220.101.45' ? 'ipv4' : undefined),
    ...over,
  }
  const utils = render(
    <ReadOnlyContext.Provider value={readOnly}>
      <TriageTable {...props} />
    </ReadOnlyContext.Provider>,
  )
  return { ...utils, props }
}

const rowIds = () => [...document.querySelectorAll('tbody tr[data-row-id]')].map(tr => tr.getAttribute('data-row-id'))

describe('defangDisplay', () => {
  it('defangs IoC values and leaves everything else untouched', () => {
    expect(defangDisplay('evil-c2-domain.ru', 'domain')).toBe('evil-c2-domain[.]ru')
    expect(defangDisplay('http://evil.com/x', 'url')).toBe('hxxp://evil[.]com/x')
    expect(defangDisplay('https://evil.com', 'url')).toBe('hxxps://evil[.]com')
    expect(defangDisplay('phishing@malicious-domain.com', 'email')).toBe('phishing[@]malicious-domain[.]com')
    expect(defangDisplay('185.220.101.45', 'ipv4')).toBe('185[.]220[.]101[.]45')
    expect(defangDisplay('WellMess', 'malware')).toBe('WellMess')
    expect(defangDisplay('evil.com')).toBe('evil.com')
  })
})

describe('TriageTable alone', () => {
  it('shows value (defanged), type, state, confidence, provenance and citation', () => {
    renderTable()
    // IoC values are defanged on screen; the canonical value is nowhere in a cell.
    expect(screen.getByText('evil-c2-domain[.]ru')).toBeInTheDocument()
    expect(screen.queryByText('evil-c2-domain.ru')).not.toBeInTheDocument()
    expect(screen.getByText('185[.]220[.]101[.]45')).toBeInTheDocument()
    expect(screen.getByText('WellMess')).toBeInTheDocument()
    // state as text, never colour alone
    expect(screen.getAllByText('pending')).toHaveLength(2)
    expect(screen.getByText('accepted')).toBeInTheDocument()
    expect(screen.getByText('rejected')).toBeInTheDocument()
    expect(screen.getByText('auto')).toBeInTheDocument() // auto-accepted badge
    // provenance and citation
    expect(screen.getAllByText('regex').length).toBeGreaterThanOrEqual(1)
    expect(screen.getAllByText('LLM').length).toBeGreaterThanOrEqual(1)
    expect(screen.getByText('The C2 server was observed.')).toBeInTheDocument()
    expect(screen.getByText('payload')).toBeInTheDocument()
    // semantic table: caption, column headers, sorted column announced
    expect(screen.getByRole('table')).toBeInTheDocument()
    expect(screen.getByText(/Entities of this report: 4 shown of 4/)).toBeInTheDocument()
    expect(document.querySelector('th[aria-sort="ascending"]')).not.toBeNull()
  })

  it('selects nothing implicitly: every checkbox starts unchecked and bulk is disabled', () => {
    renderTable()
    for (const cb of screen.getAllByRole('checkbox')) expect(cb).not.toBeChecked()
    expect(screen.getByRole('status').textContent).toContain('0 of 4 shown rows selected')
    expect(screen.getByRole('button', { name: 'Accept selected' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Reject selected' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Reset selected' })).toBeDisabled()
  })

  it('filters, selects only the shown rows, and bulk-acts on exactly those', () => {
    const { props } = renderTable()
    fireEvent.change(screen.getByLabelText('Filter rows by text'), { target: { value: '185.220' } })
    expect(rowIds()).toEqual(['e-ip'])
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select all shown rows' }))
    expect(screen.getByRole('status').textContent).toContain('1 of 1 shown rows selected')
    fireEvent.click(screen.getByRole('button', { name: 'Accept selected' }))
    expect(props.onBulkEntities).toHaveBeenCalledTimes(1)
    expect(props.onBulkEntities).toHaveBeenCalledWith(['e-ip'], 'accept')
    // the selection is cleared after the bulk
    expect(screen.getByRole('status').textContent).toContain('0 of 1 shown rows selected')
  })

  it('filters by state and by type, and says so when nothing matches', () => {
    renderTable()
    fireEvent.change(screen.getByLabelText('Filter by state'), { target: { value: 'rejected' } })
    expect(rowIds()).toEqual(['e-actor'])
    fireEvent.change(screen.getByLabelText('Filter by type'), { target: { value: 'domain' } })
    expect(screen.getByText('No row matches the current filters.')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(rowIds()).toHaveLength(4)
  })

  it('sorts by a column from its header button and announces the direction', () => {
    renderTable()
    // default: main ascending — locale order: '185…' < 'APT29' < 'evil…' < 'WellMess'
    expect(rowIds()).toEqual(['e-ip', 'e-actor', 'e-dom', 'e-mal'])
    const valueTh = document.querySelector('th[aria-sort]')!
    const btn = within(valueTh as HTMLElement).getByRole('button', { name: /Sort by Value/ })
    fireEvent.click(btn) // → descending
    expect(rowIds()).toEqual(['e-mal', 'e-dom', 'e-actor', 'e-ip'])
    expect(valueTh).toHaveAttribute('aria-sort', 'descending')
    fireEvent.click(btn) // → ascending again
    expect(valueTh).toHaveAttribute('aria-sort', 'ascending')
    // sort by confidence: e-actor 0.5 < e-dom 0.7 < e-mal 0.95 < e-ip 0.99
    fireEvent.click(screen.getByRole('button', { name: /Sort by Conf/ }))
    expect(rowIds()).toEqual(['e-actor', 'e-dom', 'e-mal', 'e-ip'])
  })

  it('copies the defanged value as plain text, and says so when the clipboard fails', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    renderTable()
    fireEvent.click(screen.getByRole('button', { name: 'Copy defanged value of evil-c2-domain[.]ru' }))
    await waitFor(() => expect(writeText).toHaveBeenCalledWith('evil-c2-domain[.]ru'))
    expect(writeText).not.toHaveBeenCalledWith('evil-c2-domain.ru')
    expect(screen.getAllByRole('status').some(s => s.textContent?.includes('Copied the defanged value'))).toBe(true)

    writeText.mockRejectedValue(new Error('denied'))
    fireEvent.click(screen.getByRole('button', { name: 'Copy defanged value of 185[.]220[.]101[.]45' }))
    await waitFor(() =>
      expect(screen.getAllByRole('status').some(s => s.textContent?.includes('Clipboard unavailable — copy by hand: 185[.]220[.]101[.]45'))).toBe(true))
  })

  it('a reader gets the table without any write control, but keeps copy and state', () => {
    renderTable({}, true)
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Accept selected' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Accept evil/ })).not.toBeInTheDocument()
    expect(screen.getAllByText('pending').length).toBeGreaterThanOrEqual(1)
    expect(screen.getByRole('button', { name: 'Copy defanged value of evil-c2-domain[.]ru' })).toBeInTheDocument()
  })

  it('shows the relationships with defanged endpoints and bulk-acts on them', () => {
    const { props } = renderTable()
    fireEvent.click(screen.getByRole('button', { name: 'Relationships (1)' }))
    expect(screen.getByText('evil-c2-domain[.]ru → WellMess')).toBeInTheDocument()
    expect(screen.getByText('The report says the domain hosts the payload.')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select all shown rows' }))
    fireEvent.click(screen.getByRole('button', { name: 'Reject selected' }))
    expect(props.onBulkRels).toHaveBeenCalledWith(['r1'], 'reject')
  })

  // #1549 — the row buttons must hit the mutations of the resource shown.
  it.each([
    ['Accept evil-c2-domain[.]ru', 'onAccept'],
    ['Reject evil-c2-domain[.]ru', 'onReject'],
    ['Reset evil-c2-domain[.]ru to pending', 'onReset'],
  ] as const)('entity row button "%s" calls %s, not a relationship write', (name, handler) => {
    const { props } = renderTable()
    fireEvent.click(screen.getByRole('button', { name }))
    expect(props[handler]).toHaveBeenCalledWith('e-dom')
    expect(props.onBulkRels).not.toHaveBeenCalled()
  })

  it.each([
    [null, 'Accept', 'accept'],
    [null, 'Reject', 'reject'],
    [null, 'Reset', 'reset'],
    [true, 'Accept', 'reset'],
    [false, 'Reject', 'reset'],
  ] as const)('relationship row (accepted=%s): %s sends "%s" to the relationship route', (accepted, button, action) => {
    const { props } = renderTable({ rels: [{ ...RELS[0], accepted }] })
    fireEvent.click(screen.getByRole('button', { name: 'Relationships (1)' }))
    fireEvent.click(screen.getByRole('button', { name: new RegExp(`^${button} evil`) }))
    expect(props.onBulkRels).toHaveBeenCalledTimes(1)
    expect(props.onBulkRels).toHaveBeenCalledWith(['r1'], action)
    expect(props.onAccept).not.toHaveBeenCalled()
    expect(props.onReject).not.toHaveBeenCalled()
    expect(props.onReset).not.toHaveBeenCalled()
  })

  it('a held relationship cannot be accepted from the table, and says why (ADR-0082)', () => {
    const { props } = renderTable({ rels: [{ ...RELS[0], accepted: null, held_reason: 'no quote' }] })
    fireEvent.click(screen.getByRole('button', { name: 'Relationships (1)' }))
    const accept = screen.getByRole('button', { name: /^Accept evil/ })
    expect(accept).toBeDisabled()
    expect(accept.title).toContain('Held for review')
    fireEvent.keyDown(screen.getByRole('button', { name: /^Reject evil/ }), { key: 'a' })
    expect(screen.getByText('Held for review: accept it on its own card')).toBeInTheDocument()
    expect(props.onBulkRels).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: /^Reject evil/ }))
    expect(props.onBulkRels).toHaveBeenCalledWith(['r1'], 'reject')
  })

  it.each([['a', 'accept'], ['r', 'reject'], ['u', 'reset']] as const)(
    'key "%s" on a focused relationship row sends "%s" to the relationship route', (key, action) => {
      const onFocusEntity = vi.fn()
      const { props } = renderTable({ rels: [{ ...RELS[0], accepted: null }], onFocusEntity })
      fireEvent.click(screen.getByRole('button', { name: 'Relationships (1)' }))
      const button = screen.getByRole('button', { name: /^Reject evil/ })
      fireEvent.focus(button)
      fireEvent.keyDown(button, { key })
      expect(props.onBulkRels).toHaveBeenCalledWith(['r1'], action)
      // The page's own a/r/u keys would write this id to the entity route.
      expect(onFocusEntity).not.toHaveBeenCalledWith('r1')
      expect(onFocusEntity).toHaveBeenLastCalledWith(null)
    })

  it('distinguishes "no rows at all" from "no row matches the filters"', () => {
    renderTable({ entities: [], rels: [] })
    expect(screen.getByText('No rows in this report yet.')).toBeInTheDocument()
  })

  it('filters and sorts 20k rows quickly enough to stay unvirtualized (measured)', () => {
    const rows: TriageRow[] = Array.from({ length: 20_000 }, (_, i) => ({
      id: `r${i}`, main: `val-${i}`, type: i % 2 ? 'domain' : 'ipv4',
      state: (i % 3 === 0 ? 'pending' : 'accepted') as TriageState,
      confidence: (i % 100) / 100, provenance: 'regex', evidence: '', heldReason: null, auto: false,
    }))
    const t0 = performance.now()
    const out = filterSortRows(rows, { text: '', state: 'pending', type: 'all' }, 'confidence', 'desc')
    const ms = performance.now() - t0
    console.log(`[perf-718] filterSortRows over 20000 rows: ${ms.toFixed(1)} ms`)
    expect(out).toHaveLength(rows.filter(r => r.state === 'pending').length)
    expect(out[0].confidence).toBeGreaterThanOrEqual(out[1].confidence)
    expect(ms).toBeLessThan(1_000) // smoke bound; the measured value is published in docs/review-triage.md
  })

  it('renders 1500 rows in one table (measured; justifies no virtualization)', () => {
    const many = Array.from({ length: 1500 }, (_, i) =>
      entity({ id: `m${i}`, value: `host-${i}.example.com`, entity_type: 'domain', accepted: null }))
    const t0 = performance.now()
    renderTable({ entities: many, rels: [] })
    const ms = performance.now() - t0
    console.log(`[perf-718] render of 1500 rows: ${ms.toFixed(0)} ms`)
    expect(screen.getAllByRole('row')).toHaveLength(1501) // + header row
    expect(ms).toBeLessThan(8_000) // smoke bound; the measured value is published in docs/review-triage.md
  })
})

// ── with the whole Review page ──────────────────────────────────────────────

const JOB: Job = {
  id: 'job-1', original_filename: 'r.txt', status: 'for_review',
  report_text: 'APT29 used WellMess and WellMail.', created_at: '', updated_at: '',
}

const REVIEW_ENTITIES: Entity[] = [
  entity({ id: 'e-high', value: 'WellMess', confidence: 0.97 }),
  entity({ id: 'e-auto', value: 'APT29', entity_type: 'threat_actor', confidence: 0.92,
           accepted: true, decision_origin: 'auto_policy' }),
  entity({ id: 'e-control', value: 'WellMail', confidence: 0.95, control_sample: true }),
]

const api = vi.hoisted(() => ({
  updateEntity: vi.fn(() => Promise.resolve({})),
  updateRelationship: vi.fn(() => Promise.resolve({})),
  bulkUpdateRelationships: vi.fn(() => Promise.resolve({ updated: 1 })),
  fetchJob: vi.fn(),
  fetchEntities: vi.fn(),
  fetchRelationships: vi.fn(),
  finalizeJob: vi.fn(),
  fetchCoverageReportRules: vi.fn(),
  fetchJobFunnel: vi.fn(),
  fetchBundleStatus: vi.fn(),
}))

vi.mock('../api/client', async importOriginal => {
  const { BundleRefusedError, navigatorUrl, navigatorFilename, downloadNavigatorLayer, NAVIGATOR_DOMAINS, errorDetail } =
    await importOriginal<typeof import('../api/client')>()
  return {
    BundleRefusedError, navigatorUrl, navigatorFilename, downloadNavigatorLayer, NAVIGATOR_DOMAINS, errorDetail,
    fetchJob: api.fetchJob,
    fetchBundleStatus: api.fetchBundleStatus,
    fetchEntities: api.fetchEntities,
    fetchRelationships: api.fetchRelationships,
    fetchThresholds: () => Promise.resolve({ enabled: true, auto_accept_level: 0.9, control_sample_rate: 0.1 }),
    fetchCoverageReportRules: api.fetchCoverageReportRules,
    fetchJobFunnel: api.fetchJobFunnel,
    updateEntity: api.updateEntity,
    updateRelationship: api.updateRelationship,
    createEntity: vi.fn(), createRelationship: vi.fn(),
    finalizeJob: api.finalizeJob, finalizeJobQuick: vi.fn(() => Promise.resolve({})),
    waitForBundleCurrent: vi.fn(() => Promise.resolve(true)),
    fetchBundleWithVerdict: vi.fn(() => Promise.resolve({ bundle: {}, validation: 'validated', exportMode: 'all' })),
    bulkUpdateEntities: vi.fn(() => Promise.resolve({ updated: 0 })),
    bulkUpdateRelationships: api.bulkUpdateRelationships,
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

const NO_BASE_RULES = { job_id: 'job-1', techniques: [], technique_total: 0, rule_total: 0, tag_total: 0, evidence_total: 0, evidence_only: false }

beforeEach(() => {
  api.updateEntity.mockReset().mockImplementation(() => Promise.resolve({}))
  api.updateRelationship.mockReset().mockImplementation(() => Promise.resolve({}))
  api.fetchJob.mockReset().mockImplementation(() => Promise.resolve(JOB))
  api.fetchEntities.mockReset().mockImplementation(() => Promise.resolve(REVIEW_ENTITIES))
  api.fetchRelationships.mockReset().mockImplementation(() => Promise.resolve(RELS))
  api.fetchCoverageReportRules.mockReset().mockImplementation(() => Promise.resolve(NO_BASE_RULES))
  api.fetchJobFunnel.mockReset().mockImplementation(() => Promise.resolve({ job_id: 'job-1', stages: [] }))
  // #1360: by default the stored bundle is current at mount.
  api.fetchBundleStatus.mockReset()
    .mockResolvedValue({ review_revision: 2, bundle_review_revision: 2, bundle_stale: false })
  localStorage.clear()
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('TriageTable inside Review (same mutations as the review)', () => {
  it('the table bulk sends the same per-row PATCH as the margin selection bulk', async () => {
    const first = renderReview()
    await screen.findAllByText('WellMess', {}, { timeout: 10_000 })
    fireEvent.click(screen.getByRole('button', { name: 'Table' }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select row WellMess' }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select row WellMail' }))
    fireEvent.click(screen.getByRole('button', { name: 'Accept selected' }))
    await waitFor(() => expect(api.updateEntity).toHaveBeenCalledTimes(2))
    const fromTable = api.updateEntity.mock.calls.map(c => JSON.stringify(c)).sort()
    expect(fromTable).toEqual([
      JSON.stringify(['job-1', 'e-control', { accepted: true, decision_origin: 'human_bulk' }]),
      JSON.stringify(['job-1', 'e-high', { accepted: true, decision_origin: 'human_bulk' }]),
    ])
    first.unmount()

    // Same selection through the margin (document view), same button semantics.
    api.updateEntity.mockClear()
    renderReview()
    await screen.findAllByText('WellMess', {}, { timeout: 10_000 })
    const card = (id: string) => document.querySelector(`[data-marg-id="${id}"]`) as HTMLElement
    fireEvent.click(within(card('e-high')).getByTitle('Select for bulk action'))
    fireEvent.click(within(card('e-control')).getByTitle('Select for bulk action'))
    fireEvent.click(screen.getByRole('button', { name: /✓ Accept/ }))
    await waitFor(() => expect(api.updateEntity).toHaveBeenCalledTimes(2))
    const fromMargin = api.updateEntity.mock.calls.map(c => JSON.stringify(c)).sort()
    expect(fromTable).toEqual(fromMargin)
  })

  it('a refused PATCH is signalled (alert + banner) and the row reverts to the server copy', async () => {
    const alertSpy = vi.spyOn(window, 'alert').mockImplementation(() => {})
    api.updateEntity.mockImplementation(() => Promise.reject(new Error('403: {"detail":"analyst role required"}')))
    renderReview()
    await screen.findAllByText('WellMess', {}, { timeout: 10_000 })
    fireEvent.click(screen.getByRole('button', { name: 'Table' }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select all shown rows' }))
    fireEvent.click(screen.getByRole('button', { name: 'Reject selected' }))
    await waitFor(() => expect(api.updateEntity).toHaveBeenCalledTimes(3))
    const banner = await screen.findByRole('alert')
    expect(banner.textContent).toContain('not saved')
    expect(alertSpy).toHaveBeenCalled()
    // every row is back on the server's copy: pending again, not stuck at rejected
    await waitFor(() => {
      const row = document.querySelector('[data-row-id="e-high"]') as HTMLElement
      expect(within(row).getByText('pending')).toBeInTheDocument()
    })
  })

  it('the page shortcuts act on the focused table row; a focused field wins over them', async () => {
    renderReview()
    await screen.findAllByText('WellMess', {}, { timeout: 10_000 })
    fireEvent.click(screen.getByRole('button', { name: 'Table' }))
    const cb = screen.getByRole('checkbox', { name: 'Select row WellMess' })
    fireEvent.focus(cb) // the row's onFocusCapture feeds focusedId
    await waitFor(() => expect(document.querySelector('[data-row-id="e-high"]')?.className).toContain('tt-focused'))
    // while the filter field has the focus, 'a' types into it and does not write
    const filter = screen.getByLabelText('Filter rows by text')
    fireEvent.focus(filter)
    fireEvent.keyDown(filter, { key: 'a' })
    expect(api.updateEntity).not.toHaveBeenCalled()
    // with the focus back on the page, 'a' accepts the focused row — the same PATCH as the margin's A key
    fireEvent.keyDown(window, { key: 'a' })
    await waitFor(() =>
      expect(api.updateEntity).toHaveBeenCalledWith('job-1', 'e-high', { accepted: true, decision_origin: 'human' }))
  })

  it('a key on a focused relationship row never writes an entity, even after j (#1549)', async () => {
    renderReview()
    await screen.findAllByText('WellMess', {}, { timeout: 10_000 })
    fireEvent.click(screen.getByRole('button', { name: 'Table' }))
    fireEvent.click(screen.getByRole('button', { name: /^Relationships \(/ }))
    const row = document.querySelector('tr[data-row-id]') as HTMLElement
    const button = within(row).getByRole('button', { name: /^Reject / })
    fireEvent.focus(button)
    fireEvent.keyDown(button, { key: 'j' })
    fireEvent.keyDown(button, { key: 'r' })
    await waitFor(() => expect(api.bulkUpdateRelationships).toHaveBeenCalledTimes(1))
    expect(api.updateEntity).not.toHaveBeenCalled()
  })
})
