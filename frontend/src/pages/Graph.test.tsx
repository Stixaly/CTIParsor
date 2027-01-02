import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import Graph, { RelEditor } from './Graph'
import type { GraphEdge, GraphNode } from '../components/graph/graphLayout'
import type { Entity, Job, Relationship, StixBundle } from '../types'
import { suggestRelType } from '../components/review/tokens'
import { BundleRefusedError } from '../api/client'

const api = vi.hoisted(() => ({
  fetchJob: vi.fn(),
  fetchEntities: vi.fn(),
  fetchRelationships: vi.fn(),
  fetchBundle: vi.fn(),
  fetchBundleLedger: vi.fn(),
  fetchBundleStatus: vi.fn(),
  req: vi.fn(),
  deleteRelationship: vi.fn(),
  updateRelationship: vi.fn(),
  createRelationship: vi.fn(),
  finalizeJobQuick: vi.fn(),
}))

const dl = vi.hoisted(() => ({ downloadBundle: vi.fn() }))
vi.mock('../stix/downloadBundle', () => ({ downloadBundle: dl.downloadBundle }))

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchJob: api.fetchJob,
  fetchEntities: api.fetchEntities,
  fetchRelationships: api.fetchRelationships,
  fetchBundle: api.fetchBundle,
  fetchBundleLedger: api.fetchBundleLedger,
  fetchBundleStatus: api.fetchBundleStatus,
  req: api.req,
  deleteRelationship: api.deleteRelationship,
  updateRelationship: api.updateRelationship,
  createRelationship: api.createRelationship,
  finalizeJobQuick: api.finalizeJobQuick,
}))

// The relationship editor's Delete (ADR-0090): the server refuses to delete a row of the
// analyst's STIX bundle, so the button is off for it, says why, and a refusal is shown inline.

const node = (id: string, name: string, type: string): GraphNode => ({
  id, type, name, confidence: 1, source: 'llm', mitre_id: null, context: '', accepted: true,
})
const NODES = [node('a', 'APT29', 'threat_actor'), node('b', 'WINELOADER', 'malware')]
const BY_ID = new Map(NODES.map(n => [n.id, n]))

const edge = (id: string, accepted: boolean | null): GraphEdge => ({
  id, source: 'a', target: 'b', rel: 'uses', confidence: 0.8, accepted, evidence: '',
})

const BUNDLE_TITLE = 'From your STIX bundle: reject it in the review instead'

function renderEditor(over: Partial<Parameters<typeof RelEditor>[0]> = {}) {
  const props = {
    jobId: 'job-1', nodes: NODES, edges: [edge('rel-bundle', true), edge('rel-new', null)], byId: BY_ID,
    imported: new Set(['rel-bundle']), deleteError: null, relError: null, labelOf: (id: string) => id,
    onClose: vi.fn(), onPick: vi.fn(), onAccept: vi.fn(), onReject: vi.fn(), onReset: vi.fn(),
    onDelete: vi.fn(), onCreate: vi.fn(() => Promise.resolve(true)), onAddEntity: vi.fn(() => Promise.resolve()),
    creating: false,
    ...over,
  }
  render(<RelEditor {...props} />)
  return props
}

// #550 — the new link's verb select offers, and selects, a verb the picked pair allows.
describe('RelEditor — the new link’s verb fits the picked pair (#550)', () => {
  it('selects the suggested verb once both ends are picked, and offers it', () => {
    renderEditor({ edges: [] })
    fireEvent.click(screen.getByRole('button', { name: 'New' }))
    const [src, tgt] = screen.getAllByPlaceholderText('Search entities…')
    fireEvent.focus(src)
    fireEvent.mouseDown(screen.getByText('APT29'))
    fireEvent.focus(tgt)
    fireEvent.mouseDown(screen.getByText('WINELOADER'))
    const select = document.querySelector('select') as HTMLSelectElement
    const suggested = suggestRelType('threat_actor', 'malware')
    expect(select.value).toBe(suggested)
    expect(Array.from(select.options).map(o => o.value)).toContain(suggested)
  })
})

// #1880 — a verb the analyst picked by hand is kept when an endpoint changes type; the
// suggestion replaces it only when the new pair does not allow it.
const PAIR_NODES = [
  node('ta', 'APT29', 'threat_actor'),
  node('is', 'APT28', 'intrusion_set'),
  node('tl', 'SOFTTOOL', 'tool'),
  node('mw', 'WINELOADER', 'malware'),
]

const verbSelect = () => document.querySelector('select') as HTMLSelectElement

function pickEndpoints(srcName: string, tgtName: string) {
  const [src, tgt] = screen.getAllByPlaceholderText('Search entities…')
  fireEvent.focus(src)
  fireEvent.mouseDown(screen.getByText(srcName))
  fireEvent.focus(tgt)
  fireEvent.mouseDown(screen.getByText(tgtName))
}

// Clears the source chip, then picks another entity for the source.
function changeSource(from: string, name: string) {
  fireEvent.click(screen.getByText(from).parentElement!.querySelector('button')!)
  fireEvent.focus(screen.getByPlaceholderText('Search entities…'))
  fireEvent.mouseDown(screen.getByText(name))
}

describe('RelEditor — a verb picked by hand is kept when an endpoint changes (#1880)', () => {
  it('keeps the picked verb when the new pair allows it, and sends it', () => {
    const props = renderEditor({ nodes: PAIR_NODES, edges: [] })
    fireEvent.click(screen.getByRole('button', { name: 'New' }))
    pickEndpoints('APT29', 'WINELOADER')
    expect(verbSelect().value).toBe('uses')

    fireEvent.change(verbSelect(), { target: { value: 'related-to' } })
    changeSource('APT29', 'APT28')

    expect(verbSelect().value).toBe('related-to')
    fireEvent.click(screen.getByRole('button', { name: 'Add link' }))
    expect(props.onCreate).toHaveBeenCalledWith('APT28', 'WINELOADER', 'related-to', '')
  })

  it('replaces a picked verb the new pair does not allow by the suggestion', () => {
    const props = renderEditor({ nodes: PAIR_NODES, edges: [] })
    fireEvent.click(screen.getByRole('button', { name: 'New' }))
    pickEndpoints('APT29', 'WINELOADER')
    fireEvent.change(verbSelect(), { target: { value: 'related-to' } })      // a real change of mind
    fireEvent.change(verbSelect(), { target: { value: 'uses' } })

    changeSource('APT29', 'SOFTTOOL')

    expect(verbSelect().value).toBe('delivers')
    fireEvent.click(screen.getByRole('button', { name: 'Add link' }))
    expect(props.onCreate).toHaveBeenCalledWith('SOFTTOOL', 'WINELOADER', 'delivers', '')
  })

  it('follows the suggestion when no verb was picked by hand', () => {
    const props = renderEditor({ nodes: PAIR_NODES, edges: [] })
    fireEvent.click(screen.getByRole('button', { name: 'New' }))
    pickEndpoints('APT29', 'WINELOADER')
    expect(verbSelect().value).toBe('uses')

    changeSource('APT29', 'SOFTTOOL')

    expect(verbSelect().value).toBe('delivers')
    fireEvent.click(screen.getByRole('button', { name: 'Add link' }))
    expect(props.onCreate).toHaveBeenCalledWith('SOFTTOOL', 'WINELOADER', 'delivers', '')
  })
})

describe('RelEditor — Delete (ADR-0090)', () => {
  it('turns Delete off for a row of the analyst’s bundle, and says why', () => {
    renderEditor()

    expect(screen.getByTitle(BUNDLE_TITLE)).toBeDisabled()
  })

  it('keeps Delete on for a row the review made, and deletes that row', () => {
    const props = renderEditor()

    expect(screen.getAllByTitle('Delete')).toHaveLength(1)
    fireEvent.click(screen.getByTitle('Delete'))

    expect(props.onDelete).toHaveBeenCalledWith('rel-new')
  })

  it('shows the server’s reason inline when a delete is refused', () => {
    renderEditor({ deleteError: 'this row is from your STIX bundle' })

    expect(screen.getByRole('alert')).toHaveTextContent('Not deleted: this row is from your STIX bundle')
  })

  it('shows no refusal line before a delete fails', () => {
    renderEditor()

    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })
})

// Reject is offered on an accepted row too, e.g. one imported from the baseline (#452).
describe('RelEditor — Reject and Restore (#452)', () => {
  it('offers Reject on an accepted row, and rejects that row', () => {
    const props = renderEditor({ edges: [edge('rel-acc', true)], imported: new Set() })

    expect(screen.getByTitle('Reject')).toBeEnabled()
    fireEvent.click(screen.getByTitle('Reject'))

    expect(props.onReject).toHaveBeenCalledWith('rel-acc')
  })

  it('offers Reject on an accepted row of the analyst’s bundle too', () => {
    const props = renderEditor({ edges: [edge('rel-bundle', true)] })

    expect(screen.getByTitle('Reject')).toBeEnabled()
    fireEvent.click(screen.getByTitle('Reject'))

    expect(props.onReject).toHaveBeenCalledWith('rel-bundle')
  })

  it('keeps Accept and Reject on a pending row', () => {
    renderEditor({ edges: [edge('rel-pend', null)], imported: new Set() })

    expect(screen.getByTitle('Accept')).toBeInTheDocument()
    expect(screen.getByTitle('Reject')).toBeInTheDocument()
    expect(screen.queryByTitle('Restore')).not.toBeInTheDocument()
  })

  it('keeps Restore, and no Reject, on a rejected row', () => {
    const props = renderEditor({ edges: [edge('rel-rej', false)], imported: new Set() })

    expect(screen.queryByTitle('Reject')).not.toBeInTheDocument()
    expect(screen.queryByTitle('Accept')).not.toBeInTheDocument()
    fireEvent.click(screen.getByTitle('Restore'))

    expect(props.onReset).toHaveBeenCalledWith('rel-rej')
  })
})

const JOB: Job = {
  id: 'job-1', original_filename: 'apt29.pdf', status: 'for_review',
  created_at: '2026-09-28T08:00:00Z', updated_at: '2026-09-28T08:00:00Z',
  entity_count: 2, relationship_count: 1,
}
const ENTITIES: Entity[] = [
  { id: 'ent-a', job_id: 'job-1', value: 'APT29', entity_type: 'threat_actor', context: '', confidence: 1, mitre_id: null, accepted: true, source: 'llm' },
  { id: 'ent-b', job_id: 'job-1', value: 'WINELOADER', entity_type: 'malware', context: '', confidence: 1, mitre_id: null, accepted: true, source: 'llm' },
]
const RELATIONS: Relationship[] = [
  { id: 'rel-1', job_id: 'job-1', source_value: 'APT29', relationship_type: 'uses', target_value: 'WINELOADER',
    confidence: 0.9, accepted: null, evidence_text: null },
]

function renderGraph() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/graph/job-1']}>
        <Routes><Route path="/graph/:jobId" element={<Graph />} /></Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
  return qc
}

// #1405: a stored bundle holds the source file twice; only the view that draws it asks for it.
describe('Graph page — the bundle is fetched for the bundle view only (#1405)', () => {
  const bundleOf = (name: string): StixBundle => ({ id: 'bundle--1', type: 'bundle', objects: [
    { id: 'malware--w', type: 'malware', name },
    { id: 'artifact--s', type: 'artifact', mime_type: 'application/pdf', x_ctiparsor_size_bytes: 3 * 1024 * 1024 },
  ] })

  beforeEach(() => {
    localStorage.setItem('ctiparsor.graph.mode', 'review')
    api.fetchJob.mockResolvedValue(JOB)
    api.fetchEntities.mockResolvedValue(ENTITIES)
    api.fetchRelationships.mockResolvedValue(RELATIONS)
    api.fetchBundle.mockReset().mockResolvedValue(bundleOf('WINELOADER'))
    api.fetchBundleLedger.mockResolvedValue(null)
  })
  afterEach(() => localStorage.clear())

  it('opens the review view without it, then fetches it once for the switch', async () => {
    renderGraph()
    expect(await screen.findByText(/Review rows — what the analyst edits/)).toBeInTheDocument()
    await waitFor(() => expect(api.fetchBundleLedger).toHaveBeenCalled())
    expect(api.fetchBundle).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: 'STIX bundle' }))
    // The size of the attached file is shown without its bytes.
    expect(await screen.findByText('Source document embedded (application/pdf, 3072 KB)')).toBeInTheDocument()
    expect(api.fetchBundle).toHaveBeenCalledTimes(1)
  })

  it('names the objects of a rewritten link from the ledger', async () => {
    api.fetchBundleLedger.mockResolvedValue({ objects: {}, entities: [
      { value: '1.2.3.4', entity_type: 'ipv4', outcome: 'emitted', stix_id: 'ipv4-addr--1' },
    ], relationships: [
      { id: 'rel-1', source_value: 'APT29', relationship_type: 'uses', target_value: 'WINELOADER', outcome: 'emitted',
        stix_id: 'relationship--1', final_type: 'indicates',
        changes: [{ kind: 'reroute', end: 'source', from: 'ipv4-addr--1', to: 'indicator--1' }] },
    ] })
    renderGraph()
    fireEvent.click(await screen.findByTitle('Edit links'))
    expect(await screen.findByTitle(/^Source 1\.2\.3\.4 replaced by its Indicator 1\.2\.3\.4 /)).toBeInTheDocument()
    expect(api.fetchBundle).not.toHaveBeenCalled()
  })

  it('still says a bundle was refused when the view that reads it opens', async () => {
    api.fetchBundle.mockRejectedValue(new BundleRefusedError(409, ['bad id']))
    renderGraph()
    await screen.findByText(/Review rows — what the analyst edits/)
    expect(screen.queryByText('bad id')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'STIX bundle' }))
    expect(await screen.findByText('bad id')).toBeInTheDocument()
  })

  it('reads the bundle again after a rebuild made from the review view', async () => {
    const qc = renderGraph()
    fireEvent.click(await screen.findByRole('button', { name: 'STIX bundle' }))
    await waitFor(() => expect(api.fetchBundle).toHaveBeenCalledTimes(1))
    fireEvent.click(screen.getByRole('button', { name: 'Review rows' }))
    api.fetchBundle.mockResolvedValue(bundleOf('REBUILT'))
    await qc.invalidateQueries({ queryKey: ['bundle', 'job-1'] })
    expect(api.fetchBundle).toHaveBeenCalledTimes(1)
    fireEvent.click(screen.getByRole('button', { name: 'STIX bundle' }))
    await waitFor(() => expect(api.fetchBundle).toHaveBeenCalledTimes(2))
  })
})

describe('Graph page — a refused delete is reported where it happened (ADR-0090)', () => {
  beforeEach(() => {
    api.fetchJob.mockResolvedValue(JOB)
    api.fetchEntities.mockResolvedValue(ENTITIES)
    api.fetchRelationships.mockResolvedValue(RELATIONS)
    api.fetchBundle.mockRejectedValue(new Error('404: no bundle yet'))
    api.fetchBundleLedger.mockResolvedValue(null)
    api.finalizeJobQuick.mockResolvedValue(undefined)
    api.deleteRelationship.mockReset()
    api.deleteRelationship.mockRejectedValue(new Error('this row is from your STIX bundle'))
  })

  // The review view: an endpoint of a row is a node there, so picking it selects it.
  it('drops the refusal once the analyst picks another object in the editor', async () => {
    renderGraph()
    fireEvent.click(await screen.findByRole('button', { name: 'Review rows' }))
    fireEvent.click(await screen.findByTitle('Edit links'))
    fireEvent.click(await screen.findByTitle('Delete'))
    expect(await screen.findByRole('alert')).toHaveTextContent('Not deleted: this row is from your STIX bundle')

    fireEvent.click(screen.getByRole('button', { name: 'WINELOADER' }))

    await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument())
  })

  it('drops the refusal when the editor closes', async () => {
    renderGraph()
    fireEvent.click(await screen.findByRole('button', { name: 'Review rows' }))
    fireEvent.click(await screen.findByTitle('Edit links'))
    fireEvent.click(await screen.findByTitle('Delete'))
    expect(await screen.findByRole('alert')).toBeInTheDocument()

    fireEvent.click(screen.getByTitle('Edit links'))

    await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument())
    fireEvent.click(screen.getByTitle('Edit links'))
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })
})

describe('Graph page — a node’s context is Markdown only from the bundle (ADR-0093)', () => {
  const BUNDLE: StixBundle = { id: 'bundle--1', type: 'bundle', objects: [
    { id: 'threat-actor--a', type: 'threat-actor', name: 'APT29', description: 'Mentioned in *R*:\n\n> A sentence.' },
  ] }

  beforeEach(() => {
    api.fetchJob.mockResolvedValue(JOB)
    api.fetchEntities.mockResolvedValue([{ ...ENTITIES[0], context: '*a* and http://x.test' }, ENTITIES[1]])
    api.fetchRelationships.mockResolvedValue([])
    api.fetchBundle.mockRejectedValue(new Error('404: no bundle yet'))
    api.fetchBundleLedger.mockResolvedValue(null)
  })

  // The LLM's context of a review row is plain text: no emphasis, no link.
  it('keeps the context of a review row plain text', async () => {
    renderGraph()
    fireEvent.click(await screen.findByRole('button', { name: 'Review rows' }))
    fireEvent.change(await screen.findByPlaceholderText('Search nodes…'), { target: { value: 'APT29' } })
    fireEvent.mouseDown(await screen.findByRole('button', { name: /APT29/ }))

    const context = await screen.findByText('*a* and http://x.test')
    expect(context.tagName).toBe('DD')
    expect(context.querySelector('em, a')).toBeNull()
  })

  it('draws a bundle object’s description as Markdown in its detail panel', async () => {
    api.fetchBundle.mockResolvedValue(BUNDLE)
    renderGraph()
    fireEvent.click(await screen.findByRole('button', { name: 'STIX bundle' }))
    fireEvent.change(await screen.findByPlaceholderText('Search nodes…'), { target: { value: 'APT29' } })
    fireEvent.mouseDown(await screen.findByRole('button', { name: /APT29/ }))

    const section = (await screen.findByText('Description')).parentElement!
    expect(section.querySelector('blockquote')?.textContent?.trim()).toBe('A sentence.')
    expect(section.querySelector('em')?.textContent).toBe('R')
  })
})

describe('Graph page — Reject on an accepted link sends accepted: false (#452)', () => {
  beforeEach(() => {
    api.fetchJob.mockResolvedValue(JOB)
    api.fetchEntities.mockResolvedValue(ENTITIES)
    api.fetchRelationships.mockResolvedValue([{ ...RELATIONS[0], accepted: true }])
    api.fetchBundle.mockRejectedValue(new Error('404: no bundle yet'))
    api.fetchBundleLedger.mockResolvedValue(null)
    api.updateRelationship.mockReset()
    api.updateRelationship.mockResolvedValue({})
  })

  it('patches the relationship with accepted: false', async () => {
    renderGraph()
    fireEvent.click(await screen.findByRole('button', { name: 'Review rows' }))
    fireEvent.click(await screen.findByTitle('Edit links'))
    fireEvent.click(await screen.findByTitle('Reject'))

    await waitFor(() => expect(api.updateRelationship).toHaveBeenCalledWith('job-1', 'rel-1', { accepted: false }))
  })
})

// #811 — a refused create or accept is reported, and the add form stays open to be corrected.
describe('Graph page — a refused link change is reported (#811)', () => {
  beforeEach(() => {
    api.fetchJob.mockResolvedValue(JOB)
    api.fetchEntities.mockResolvedValue(ENTITIES)
    api.fetchRelationships.mockResolvedValue([])
    api.fetchBundle.mockRejectedValue(new Error('404: no bundle yet'))
    api.fetchBundleLedger.mockResolvedValue(null)
    api.createRelationship.mockReset()
    api.createRelationship.mockResolvedValue({})
    api.updateRelationship.mockReset()
    api.finalizeJobQuick.mockResolvedValue(undefined)
  })

  // Picks APT29 as the source and WINELOADER as the target in the add form.
  async function pickPair() {
    fireEvent.click(await screen.findByRole('button', { name: 'Review rows' }))
    fireEvent.click(await screen.findByTitle('Edit links'))
    fireEvent.click(await screen.findByRole('button', { name: 'New' }))
    const [src, tgt] = screen.getAllByPlaceholderText('Search entities…')
    fireEvent.focus(src)
    fireEvent.mouseDown(screen.getByRole('button', { name: /APT29/ }))
    fireEvent.focus(tgt)
    fireEvent.mouseDown(screen.getByRole('button', { name: /WINELOADER/ }))
  }

  it('shows the server’s reason and keeps the add form open when the create is refused', async () => {
    api.createRelationship.mockRejectedValue(new Error('409: {"detail":"this link already exists"}'))
    renderGraph()
    await pickPair()
    fireEvent.change(screen.getByPlaceholderText('Evidence text (optional)'), { target: { value: 'seen in the report' } })
    fireEvent.click(screen.getByRole('button', { name: 'Add link' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('this link already exists')
    expect(screen.getByRole('button', { name: 'Add link' })).toBeEnabled()
    // The form kept what the analyst typed, so it is open, not reset.
    expect(screen.getByPlaceholderText('Evidence text (optional)')).toHaveValue('seen in the report')
  })

  it('sends one create for two clicks on Add, and Add is off while the link is saved', async () => {
    let finish!: (value: unknown) => void
    api.createRelationship.mockReturnValue(new Promise(resolve => { finish = resolve }))
    renderGraph()
    await pickPair()
    const add = screen.getByRole('button', { name: 'Add link' })
    fireEvent.click(add)
    await waitFor(() => expect(api.createRelationship).toHaveBeenCalledTimes(1))
    // The second click comes once the first is on screen as saving, as a double click does.
    await waitFor(() => expect(add).toBeDisabled())
    fireEvent.click(add)
    // Time for a second send to start, if the button let one through.
    await new Promise(resolve => setTimeout(resolve, 50))

    expect(api.createRelationship).toHaveBeenCalledTimes(1)
    finish({})
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Add link' })).not.toBeInTheDocument())
  })

  it('closes the add form once the create is saved', async () => {
    renderGraph()
    await pickPair()
    fireEvent.click(screen.getByRole('button', { name: 'Add link' }))

    await waitFor(() => expect(screen.queryByRole('button', { name: 'Add link' })).not.toBeInTheDocument())
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('shows the server’s reason when an accept is refused', async () => {
    api.fetchRelationships.mockResolvedValue(RELATIONS)
    api.updateRelationship.mockRejectedValue(new Error('500: {"detail":"the bundle is locked"}'))
    renderGraph()
    fireEvent.click(await screen.findByRole('button', { name: 'Review rows' }))
    fireEvent.click(await screen.findByTitle('Edit links'))
    fireEvent.click(await screen.findByTitle('Accept'))

    expect(await screen.findByRole('alert')).toHaveTextContent('the bundle is locked')
  })
})

// #812 — a failed load is an error with a retry, not an empty graph.
describe('Graph page — a failed load is an error, not an empty graph (#812)', () => {
  beforeEach(() => {
    api.fetchJob.mockResolvedValue(JOB)
    api.fetchEntities.mockRejectedValue(new Error('500: {"detail":"database is locked"}'))
    api.fetchRelationships.mockResolvedValue([])
    api.fetchBundle.mockRejectedValue(new Error('404: no bundle yet'))
    api.fetchBundleLedger.mockResolvedValue(null)
  })

  it('shows an alert with the reason instead of “No entities to display”', async () => {
    renderGraph()

    expect(await screen.findByRole('alert')).toHaveTextContent('database is locked')
    expect(screen.queryByText('No entities to display')).not.toBeInTheDocument()
  })

  it('retries the load from the alert', async () => {
    renderGraph()
    await screen.findByRole('alert')
    api.fetchEntities.mockResolvedValue(ENTITIES)
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))

    await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument())
    expect(api.fetchEntities).toHaveBeenCalledTimes(2)
  })
})

describe('Graph page — the bundle view’s panels stay in the bundle view (#346)', () => {
  const BUNDLE: StixBundle = { id: 'bundle--1', type: 'bundle', objects: [
    { id: 'threat-actor--a', type: 'threat-actor', name: 'APT29' },
  ] }

  beforeEach(() => {
    api.fetchJob.mockResolvedValue(JOB)
    api.fetchEntities.mockResolvedValue(ENTITIES)
    api.fetchRelationships.mockResolvedValue(RELATIONS)
    api.fetchBundle.mockResolvedValue(BUNDLE)
    api.fetchBundleLedger.mockResolvedValue({ version: 1, objects: {}, entities: [], relationships: [], removed: [] })
  })

  it('closes Differences when switching to the review rows', async () => {
    renderGraph()
    fireEvent.click(await screen.findByRole('button', { name: 'STIX bundle' }))
    fireEvent.click(await screen.findByRole('button', { name: /Differences/ }))
    await waitFor(() => expect(document.querySelector('.graph-panel')).not.toBeNull())

    fireEvent.click(screen.getByRole('button', { name: 'Review rows' }))

    await waitFor(() => expect(document.querySelector('.graph-panel')).toBeNull())
    fireEvent.click(screen.getByRole('button', { name: 'STIX bundle' }))
    expect(screen.getByRole('button', { name: /Differences/ })).toHaveClass('btn-ghost')
  })
})

describe('Graph page — malformed bundle, malformed ledger & duplicate STIX ids (#1094)', () => {
  beforeEach(() => {
    localStorage.clear()
    api.fetchJob.mockResolvedValue(JOB)
    api.fetchEntities.mockResolvedValue([])
    api.fetchRelationships.mockResolvedValue([])
    api.fetchBundleLedger.mockResolvedValue(null)
  })

  afterEach(() => {
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it('shows the N object(s) skipped status banner and renders valid graph nodes', async () => {
    api.fetchBundle.mockResolvedValue({
      id: 'bundle--bad',
      type: 'bundle',
      objects: [null, 'x', 42, {}, { id: 1, type: 'malware' }, { id: 'malware--valid', type: 'malware', name: 'ValidMalware' }],
    } as unknown as StixBundle)
    renderGraph()

    expect(await screen.findByRole('status')).toHaveTextContent('5 objects skipped')
    expect(await screen.findByText('ValidMalware')).toBeInTheDocument()
    expect(document.querySelectorAll('[data-node="malware--valid"]')).toHaveLength(1)
  })

  it('uses singular for 1 skipped object', async () => {
    api.fetchBundle.mockResolvedValue({
      id: 'bundle--one',
      type: 'bundle',
      objects: [null, { id: 'malware--ok', type: 'malware', name: 'OnlyValid' }],
    } as unknown as StixBundle)
    renderGraph()

    expect(await screen.findByRole('status')).toHaveTextContent('1 object skipped')
    expect(await screen.findByText('OnlyValid')).toBeInTheDocument()
  })

  it('renders no skipped banner when 0 objects are skipped', async () => {
    api.fetchBundle.mockResolvedValue({
      id: 'bundle--clean',
      type: 'bundle',
      objects: [{ id: 'malware--ok', type: 'malware', name: 'CleanMalware' }],
    } as StixBundle)
    renderGraph()

    expect(await screen.findByText('CleanMalware')).toBeInTheDocument()
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
  })

  it('keeps existing behavior when bundle.objects is not an array', async () => {
    api.fetchBundle.mockResolvedValue({ id: 'bundle--noarr', type: 'bundle', objects: {} } as unknown as StixBundle)
    renderGraph()

    expect(await screen.findByText('No entities to display')).toBeInTheDocument()
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
  })

  it('deduplicates repeated STIX ids keeping the last label with zero React duplicate-key warnings', async () => {
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    api.fetchBundle.mockResolvedValue({
      id: 'bundle--dup',
      type: 'bundle',
      objects: [
        { id: 'malware--dup', type: 'malware', name: 'FirstVersion', modified: '2025-01-02T00:00:00Z' },
        { id: 'malware--dup', type: 'malware', name: 'LatestVersion', modified: '2025-01-01T00:00:00Z' },
        { id: 'report--r', type: 'report', name: 'R1', object_refs: [] },
        { id: 'report--r', type: 'report', name: 'R2', object_refs: ['malware--dup'] },
      ],
    } as StixBundle)
    renderGraph()

    expect(await screen.findByText('LatestVersion')).toBeInTheDocument()
    expect(screen.queryByText('FirstVersion')).not.toBeInTheDocument()
    expect(document.querySelectorAll('[data-node="malware--dup"]')).toHaveLength(1)
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
    const errorText = errSpy.mock.calls.flat().join(' ')
    expect(errorText).not.toMatch(/same key|duplicate key/i)
  })

  it('renders a bundle with hostile __proto__ id without throwing or NaN attributes', async () => {
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    api.fetchBundle.mockResolvedValue(JSON.parse(JSON.stringify({
      id: 'bundle--proto',
      type: 'bundle',
      objects: [
        { id: '__proto__', type: 'malware', name: 'ProtoMal' },
        { id: 'malware--2', type: 'malware', name: 'PeerMal' },
        { id: 'relationship--p', type: 'relationship', source_ref: '__proto__', relationship_type: 'uses', target_ref: 'malware--2' },
      ],
    })) as StixBundle)
    api.fetchBundleLedger.mockResolvedValue(JSON.parse(
      '{"version":1,"objects":{"__proto__":{"origin":"baseline"},"malware--2":{"origin":"entity"},"relationship--p":{"origin":"extracted"}},"entities":[],"relationships":[],"removed":[]}',
    ))
    renderGraph()

    expect(await screen.findByText('ProtoMal')).toBeInTheDocument()
    fireEvent.change(screen.getByPlaceholderText('Search nodes…'), { target: { value: 'ProtoMal' } })
    fireEvent.mouseDown(await screen.findByRole('button', { name: /ProtoMal/ }))
    expect(await screen.findByText('From your STIX bundle, as received')).toBeInTheDocument()
    const errorText = errSpy.mock.calls.flat().join(' ')
    expect(errorText).not.toMatch(/NaN/i)
  })

  it('opens Against your bundle safely when enrich ledger fields are malformed', async () => {
    api.fetchJob.mockResolvedValue({ ...JOB, pipeline_mode: 'enrich' })
    api.fetchBundle.mockResolvedValue({
      id: 'bundle--e',
      type: 'bundle',
      objects: [{ id: 'malware--1', type: 'malware', name: 'WellMess' }],
    })
    api.fetchBundleLedger.mockResolvedValue({
      version: 1,
      objects: 'bad',
      entities: 'bad',
      relationships: {},
      removed: 'bad',
      withheld: 42,
    })
    renderGraph()

    fireEvent.click(await screen.findByRole('button', { name: 'Against your bundle' }))
    expect(await screen.findByText('Against your STIX bundle')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /WellMess/ })).toBeInTheDocument()
  })

  it.each(['__proto__', 'constructor', 'toString'])('renders Graph page safely when a bundle object has type %s', async hostileType => {
    api.fetchBundle.mockResolvedValue(JSON.parse(JSON.stringify({
      id: 'bundle--hostile-type',
      type: 'bundle',
      objects: [{ id: 'malware--1', type: hostileType, name: `Hostile-${hostileType}` }],
    })) as StixBundle)

    renderGraph()
    await waitFor(() => expect(document.querySelector('[data-node="malware--1"]')).not.toBeNull())
    fireEvent.click(screen.getByTitle('Show all labels'))
    expect(await screen.findByText(`Hostile-${hostileType}`)).toBeInTheDocument()
  })

  it('switches to Radial layout with non-root hostile ids ("toString", "__proto__", "constructor") without crashing', async () => {
    api.fetchBundle.mockResolvedValue(JSON.parse(JSON.stringify({
      id: 'bundle--hostile-radial',
      type: 'bundle',
      objects: [
        { id: 'threat-actor--root', type: 'threat-actor', name: 'RootActor' },
        { id: 'toString', type: 'malware', name: 'ToStrMal' },
        { id: '__proto__', type: 'malware', name: 'ProtoMal' },
        { id: 'constructor', type: 'malware', name: 'CtorMal' },
        { id: 'relationship--1', type: 'relationship', source_ref: 'threat-actor--root', relationship_type: 'uses', target_ref: 'toString' },
      ],
    })) as StixBundle)

    renderGraph()
    expect(await screen.findByText('RootActor')).toBeInTheDocument()
    fireEvent.click(screen.getByTitle('Radial'))
    expect(screen.getByText('ToStrMal')).toBeInTheDocument()
  })

  it('renders a finite SVG path when an edge has id "__proto__"', async () => {
    api.fetchBundle.mockResolvedValue(JSON.parse(JSON.stringify({
      id: 'bundle--hostile-edge-proto',
      type: 'bundle',
      objects: [
        { id: 'malware--1', type: 'malware', name: 'MalA' },
        { id: 'malware--2', type: 'malware', name: 'MalB' },
        { id: '__proto__', type: 'relationship', source_ref: 'malware--1', relationship_type: 'uses', target_ref: 'malware--2' },
      ],
    })) as StixBundle)

    renderGraph()
    expect(await screen.findByText('MalA')).toBeInTheDocument()
    const path = document.querySelector('path[data-edge="__proto__"]')
    expect(path).not.toBeNull()
    expect(path!.getAttribute('d')).not.toContain('NaN')
  })

  it('opens BundleNodeDetail safely when ledger entity reason is non-string (D5)', async () => {
    api.fetchBundle.mockResolvedValue({
      id: 'bundle--1',
      type: 'bundle',
      objects: [{ id: 'malware--1', type: 'malware', name: 'MalOne' }],
    } as StixBundle)
    api.fetchEntities.mockResolvedValue([
      { id: 'e1', job_id: 'job-1', value: 'DroppedOne', entity_type: 'malware', context: '', confidence: 1, mitre_id: null, accepted: true, source: 'llm' },
    ])
    api.fetchBundleLedger.mockResolvedValue({
      version: 1,
      objects: { 'malware--1': { origin: 'entity' } },
      entities: [{ value: 'DroppedOne', entity_type: 'malware', outcome: 'dropped', reason: 42 }],
      relationships: [],
      removed: [],
    } as unknown as never)

    renderGraph()
    expect(await screen.findByText('DroppedOne')).toBeInTheDocument()
    fireEvent.change(screen.getByPlaceholderText('Search nodes…'), { target: { value: 'DroppedOne' } })
    fireEvent.mouseDown(await screen.findByRole('button', { name: /DroppedOne/ }))
    expect(await screen.findByText(/This review entity is/)).toBeInTheDocument()
  })

  it('handles null entries inside rawEntities and rawRelations without crashing Graph or BaselinePanel', async () => {
    api.fetchJob.mockResolvedValue({ ...JOB, pipeline_mode: 'enrich' })
    api.fetchEntities.mockResolvedValue([null] as unknown as Entity[])
    api.fetchRelationships.mockResolvedValue([null] as unknown as Relationship[])
    api.fetchBundle.mockResolvedValue({
      id: 'bundle--null-rows',
      type: 'bundle',
      objects: [{ id: 'malware--1', type: 'malware', name: 'SafeMal' }],
    })
    api.fetchBundleLedger.mockResolvedValue({
      version: 1, objects: { 'malware--1': { origin: 'entity' } }, entities: [], relationships: [], removed: [],
    })

    renderGraph()
    expect(await screen.findByText('SafeMal')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Against your bundle' }))
    expect(await screen.findByText('Against your STIX bundle')).toBeInTheDocument()
  })

  it('D-R2-2 (1a): renders DetailPanel safely when entity source, context and mitre_id are objects', async () => {
    const bad = { toString: 1 } as unknown as string
    api.fetchEntities.mockResolvedValue([
      {
        id: 'e1', job_id: 'job-1', value: 'MalX', entity_type: 'malware',
        context: { bad: 1 } as unknown as string, confidence: 0.8,
        mitre_id: bad, accepted: true, source: bad,
      },
    ])
    api.fetchRelationships.mockResolvedValue([])
    localStorage.setItem('ctiparsor.graph.mode', 'review')

    renderGraph()
    fireEvent.change(await screen.findByPlaceholderText('Search nodes…'), { target: { value: 'MalX' } })
    fireEvent.mouseDown(await screen.findByRole('button', { name: /MalX/ }))
    expect(await screen.findByText('Properties')).toBeInTheDocument()
  })

  it('D-R2-2 (1b): renders ReviewEdgeDetail safely when relationship evidence_text is non-string', async () => {
    const bad = { bad: 1 } as unknown as string
    api.fetchEntities.mockResolvedValue([
      { id: 'e1', job_id: 'job-1', value: 'APT29', entity_type: 'threat_actor', source: 'llm', context: '', mitre_id: null, confidence: 1, accepted: true },
      { id: 'e2', job_id: 'job-1', value: 'WellMess', entity_type: 'malware', source: 'llm', context: '', mitre_id: null, confidence: 1, accepted: true },
    ])
    api.fetchRelationships.mockResolvedValue([
      {
        id: 'r1', job_id: 'job-1', source_value: 'APT29', relationship_type: 'uses', target_value: 'WellMess',
        confidence: 1, accepted: true, evidence_text: bad,
      },
    ])
    localStorage.setItem('ctiparsor.graph.mode', 'review')

    renderGraph()
    await screen.findByText('APT29')
    fireEvent.click(document.querySelector('path[data-edge-hit="r1"]')!)
    expect(await screen.findByText('In the bundle')).toBeInTheDocument()
  })

  it('D-R2-2 (1c): renders EdgeDetail on dropped ghost edge safely when evidence_text is non-string', async () => {
    const bad = { bad: 1 } as unknown as string
    api.fetchEntities.mockResolvedValue([
      { id: 'e1', job_id: 'job-1', value: 'APT29', entity_type: 'threat_actor', source: 'llm', context: '', mitre_id: null, confidence: 1, accepted: true },
      { id: 'e2', job_id: 'job-1', value: 'WellMess', entity_type: 'malware', source: 'llm', context: '', mitre_id: null, confidence: 1, accepted: true },
    ])
    api.fetchRelationships.mockResolvedValue([
      {
        id: 'r1', job_id: 'job-1', source_value: 'APT29', relationship_type: 'uses', target_value: 'WellMess',
        confidence: 1, accepted: true, evidence_text: bad,
      },
    ])
    api.fetchBundle.mockResolvedValue({
      id: 'b',
      type: 'bundle',
      objects: [
        { id: 'threat-actor--a', type: 'threat-actor', name: 'APT29' },
        { id: 'malware--w', type: 'malware', name: 'WellMess' },
      ],
    })
    api.fetchBundleLedger.mockResolvedValue({
      version: 1,
      objects: { 'threat-actor--a': { origin: 'entity' }, 'malware--w': { origin: 'entity' } },
      entities: [
        { value: 'APT29', entity_type: 'threat_actor', outcome: 'emitted', stix_id: 'threat-actor--a' },
        { value: 'WellMess', entity_type: 'malware', outcome: 'emitted', stix_id: 'malware--w' },
      ],
      relationships: [
        { source_value: 'APT29', relationship_type: 'uses', target_value: 'WellMess', outcome: 'dropped', reason: 'invalid', changes: [] },
      ],
      removed: [],
    } as unknown as never)

    renderGraph()
    await screen.findByText('APT29')
    fireEvent.click(document.querySelector('path[data-edge-hit="ghost:rel:r1"]')!)
    expect(await screen.findByText(/This review row is/)).toBeInTheDocument()
  })

  it('renders without duplicate React key warnings when a bundle object collides with ghost:entity:<id>', async () => {
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    api.fetchBundle.mockResolvedValue({
      id: 'b',
      type: 'bundle',
      objects: [{ id: 'ghost:entity:e1', type: 'malware', name: 'BundleFakeGhost' }],
    })
    api.fetchEntities.mockResolvedValue([
      { id: 'e1', job_id: 'job-1', value: 'RealDropped', entity_type: 'malware', source: 'llm', context: '', mitre_id: null, confidence: 1, accepted: true },
    ])
    api.fetchBundleLedger.mockResolvedValue({
      version: 1,
      objects: {},
      entities: [{ value: 'RealDropped', entity_type: 'malware', outcome: 'dropped', reason: 'no_iso_country' }],
      relationships: [],
      removed: [],
    } as unknown as never)

    renderGraph()
    expect(await screen.findByText('BundleFakeGhost')).toBeInTheDocument()
    const errorText = errSpy.mock.calls.flat().join(' ')
    expect(errorText).not.toMatch(/same key|duplicate key/i)
  })

  it('pickEntity focuses the disambiguated ghost node when bundle uses id ghost:entity:<id>', async () => {
    api.fetchBundle.mockResolvedValue({
      id: 'b',
      type: 'bundle',
      objects: [{ id: 'ghost:entity:e1', type: 'malware', name: 'BundleFakeGhost' }],
    })
    api.fetchEntities.mockResolvedValue([
      { id: 'e1', job_id: 'job-1', value: 'AddedMal', entity_type: 'malware', source: 'llm', context: '', mitre_id: null, confidence: 1, accepted: true },
      { id: 'e2', job_id: 'job-1', value: 'TargetActor', entity_type: 'threat_actor', source: 'llm', context: '', mitre_id: null, confidence: 1, accepted: true },
    ])
    api.fetchRelationships.mockResolvedValue([
      { id: 'r1', job_id: 'job-1', source_value: 'AddedMal', relationship_type: 'uses', target_value: 'TargetActor', confidence: 1, accepted: true, evidence_text: null },
    ])
    api.fetchBundleLedger.mockResolvedValue({
      version: 1, objects: {}, entities: [], relationships: [], removed: [],
    } as unknown as never)

    renderGraph()
    expect(await screen.findByText('BundleFakeGhost')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Edit links' }))
    fireEvent.click(screen.getByRole('button', { name: 'AddedMal' }))
    fireEvent.click(screen.getByTitle('Show node detail'))
    expect(await screen.findByText('not in the bundle')).toBeInTheDocument()
    expect(screen.getByText(/Rebuild the bundle to include it/)).toBeInTheDocument()
  })
})

// #1239 — the merge/split panels send jobs.review_revision as expected_revision (the CAS
// token, ADR-0086), loaded lazily via bundle-status (retry: false).  When that request
// FAILED there is no token: the confirm button must stay off and no request may be sent
// (the old code sent the merge/split without a token and the server overwrote another
// analyst's changes silently).  The failure is shown and Retry reloads the revision.
describe('Graph page — no merge/split without the loaded revision (#1239)', () => {
  const STATUS = { review_revision: 3, bundle_review_revision: 3, bundle_stale: false }
  // A second threat_actor, so the merge target is not an alias collision.
  const THREE: Entity[] = [...ENTITIES, {
    id: 'ent-c', job_id: 'job-1', value: 'APT29 Group', entity_type: 'threat_actor',
    context: '', confidence: 1, mitre_id: null, accepted: true, source: 'llm',
  }]

  beforeEach(() => {
    api.fetchJob.mockResolvedValue(JOB)
    api.fetchEntities.mockResolvedValue(THREE)
    api.fetchRelationships.mockResolvedValue(RELATIONS)
    api.fetchBundle.mockRejectedValue(new Error('404: no bundle yet'))
    api.fetchBundleLedger.mockResolvedValue(null)
    api.finalizeJobQuick.mockResolvedValue(undefined)
    api.fetchBundleStatus.mockReset()
    api.req.mockReset()
  })

  // Review view → pick APT29 → open its Merge panel → pick APT29 Group as the keep,
  // so only the missing revision can keep the Merge button off.
  async function openMergePanel() {
    renderGraph()
    fireEvent.click(await screen.findByRole('button', { name: 'Review rows' }))
    fireEvent.change(await screen.findByPlaceholderText('Search nodes…'), { target: { value: 'APT29' } })
    // Both APT29 and APT29 Group match the query; the first result is APT29 itself.
    fireEvent.mouseDown((await screen.findAllByRole('button', { name: /APT29/ }))[0])
    fireEvent.click(await screen.findByText('Merge into…'))
    expect(await screen.findByText('Merge entities')).toBeInTheDocument()
    fireEvent.change(screen.getByPlaceholderText('Search entities…'), { target: { value: 'APT29 Group' } })
    fireEvent.click(screen.getByRole('button', { name: /APT29 Group/ }))
  }

  it('keeps Merge off and sends nothing while bundle-status failed, then Retry re-enables it with the token', async () => {
    api.fetchBundleStatus.mockRejectedValue(new Error('500: boom'))
    await openMergePanel()

    const mergeBtn = await screen.findByRole('button', { name: 'Merge' })
    await waitFor(() => expect(mergeBtn).toBeDisabled())
    expect(await screen.findByRole('alert')).toHaveTextContent(/revision/i)
    expect(api.req).not.toHaveBeenCalled()

    // Retry reloads the revision: the button comes back and the token is sent.
    api.fetchBundleStatus.mockResolvedValue(STATUS)
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'Merge' })).toBeEnabled())
    api.req.mockResolvedValue({ keep_id: 'ent-c', absorb_id: 'ent-a', absorbed_value: 'APT29',
      rewired: ['rel-1'], dropped_self_loops: [], duplicates: [], skipped_imported: [], revision: 4 })
    fireEvent.click(screen.getByRole('button', { name: 'Merge' }))
    await waitFor(() => expect(api.req).toHaveBeenCalledWith('/jobs/job-1/relationships/merge', {
      method: 'POST',
      body: JSON.stringify({ keep_id: 'ent-c', absorb_id: 'ent-a', expected_revision: 3 }),
    }))
  })

  it('keeps Split off and sends nothing while the revision is unknown', async () => {
    api.fetchBundleStatus.mockRejectedValue(new Error('500: boom'))
    renderGraph()
    fireEvent.click(await screen.findByRole('button', { name: 'Review rows' }))
    fireEvent.change(await screen.findByPlaceholderText('Search nodes…'), { target: { value: 'APT29' } })
    fireEvent.mouseDown((await screen.findAllByRole('button', { name: /APT29/ }))[0])
    fireEvent.click(await screen.findByText('Split…'))
    expect(await screen.findByText('Split entity')).toBeInTheDocument()
    // A valid new value, so only the missing revision can keep Split off.
    fireEvent.change(screen.getByPlaceholderText('e.g. APT29 Cluster'), { target: { value: 'APT29 Cluster' } })

    const splitBtn = screen.getByRole('button', { name: 'Split' })
    await waitFor(() => expect(splitBtn).toBeDisabled())
    expect(await screen.findByRole('alert')).toHaveTextContent(/revision/i)
    expect(api.req).not.toHaveBeenCalled()
  })

  // The split preview reads every row of the job, not the drawn nodes (#1251).
  it('announces a rejected twin, which has no node in the graph', async () => {
    api.fetchEntities.mockResolvedValue([...THREE, {
      ...THREE[2], id: 'ent-r', value: 'Cozy Bear', accepted: false,
    }])
    api.fetchBundleStatus.mockResolvedValue(STATUS)
    renderGraph()
    fireEvent.click(await screen.findByRole('button', { name: 'Review rows' }))
    fireEvent.change(await screen.findByPlaceholderText('Search nodes…'), { target: { value: 'APT29' } })
    fireEvent.mouseDown((await screen.findAllByRole('button', { name: /APT29/ }))[0])
    fireEvent.click(await screen.findByText('Split…'))
    fireEvent.change(screen.getByPlaceholderText('e.g. APT29 Cluster'), { target: { value: 'Cozy Bear' } })

    expect(await screen.findByText(/is REJECTED/)).toHaveTextContent(/attached to that rejected entity/)
  })

  it('sends the CAS token once the revision loaded normally', async () => {
    api.fetchBundleStatus.mockResolvedValue(STATUS)
    await openMergePanel()
    const mergeBtn = await screen.findByRole('button', { name: 'Merge' })
    await waitFor(() => expect(mergeBtn).toBeEnabled())
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    api.req.mockResolvedValue({ keep_id: 'ent-c', absorb_id: 'ent-a', absorbed_value: 'APT29',
      rewired: ['rel-1'], dropped_self_loops: [], duplicates: [], skipped_imported: [], revision: 4 })
    fireEvent.click(mergeBtn)
    await waitFor(() => expect(api.req).toHaveBeenCalledWith('/jobs/job-1/relationships/merge', {
      method: 'POST',
      body: JSON.stringify({ keep_id: 'ent-c', absorb_id: 'ent-a', expected_revision: 3 }),
    }))
  })
})

// #1360 — "Download STIX" on the graph serves the stored file too: `flush()` only
// covers edits made in this session, so the server's bundle_stale must be checked
// before handing the file out — same rule as the Review page.
describe('Graph page — Download STIX refuses a stale stored bundle (#1360)', () => {
  beforeEach(() => {
    api.fetchJob.mockResolvedValue(JOB)
    api.fetchEntities.mockResolvedValue(ENTITIES)
    api.fetchRelationships.mockResolvedValue(RELATIONS)
    api.fetchBundle.mockResolvedValue({ type: 'bundle', id: 'bundle--1', objects: [] })
    api.fetchBundleLedger.mockResolvedValue(null)
    api.finalizeJobQuick.mockResolvedValue(undefined)
    dl.downloadBundle.mockReset().mockResolvedValue(undefined)
    window.alert = vi.fn()
  })

  it('bundle_stale=true → no download of the stored file, an explicit alert', async () => {
    api.fetchBundleStatus.mockResolvedValue({ review_revision: 9, bundle_review_revision: 8, bundle_stale: true })
    renderGraph()
    fireEvent.click(await screen.findByRole('button', { name: 'Download STIX' }))
    await act(async () => { await new Promise(r => setTimeout(r, 50)) })
    expect(dl.downloadBundle).not.toHaveBeenCalled()
    expect(window.alert).toHaveBeenCalledWith(expect.stringMatching(/outdated/i))
  })

  it('a failed status check is fail-closed too — no silent download', async () => {
    api.fetchBundleStatus.mockRejectedValue(new Error('500: database unavailable'))
    renderGraph()
    fireEvent.click(await screen.findByRole('button', { name: 'Download STIX' }))
    await act(async () => { await new Promise(r => setTimeout(r, 50)) })
    expect(dl.downloadBundle).not.toHaveBeenCalled()
    expect(window.alert).toHaveBeenCalled()
  })

  it('control: bundle_stale=false → the download goes through', async () => {
    api.fetchBundleStatus.mockResolvedValue({ review_revision: 8, bundle_review_revision: 8, bundle_stale: false })
    renderGraph()
    await waitFor(() => expect(api.fetchJob).toHaveBeenCalled())
    await act(async () => { await new Promise(r => setTimeout(r, 50)) })
    fireEvent.click(await screen.findByRole('button', { name: 'Download STIX' }))
    await waitFor(() => expect(dl.downloadBundle).toHaveBeenCalled())
    expect(dl.downloadBundle.mock.calls[0][0]).toBe('job-1')
  })
})
