/**
 * GraphEdition.test.tsx — the merge / split of entities on the graph (#704, ADR-0126).
 *
 * Unit tests for the pure previews (computeMergePreview / computeSplitPreview),
 * component tests for the MergePanel / SplitPanel (preview shown, CAS token sent,
 * a 409 shown as an alert, nothing swallowed), a reader seeing no operation, and the
 * canvas gesture: a node dropped on another node asks for a merge.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import Graph, { computeMergePreview, computeSplitPreview, MergePanel, SplitPanel } from '../../pages/Graph'
import GraphCanvas from './GraphCanvas'
import type { GraphEdge, GraphNode } from './graphLayout'
import type { Entity, Job, Relationship } from '../../types'
import { ThemeProvider } from '../../context/ThemeContext'
import { AuthContext, type AuthState } from '../../context/AuthContext'

const api = vi.hoisted(() => ({
  fetchJob: vi.fn(),
  fetchEntities: vi.fn(),
  fetchRelationships: vi.fn(),
  fetchBundle: vi.fn(),
  fetchBundleLedger: vi.fn(),
  fetchBundleStatus: vi.fn(),
  req: vi.fn(),
}))

vi.mock('../../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../../api/client')>()),
  fetchJob: api.fetchJob,
  fetchEntities: api.fetchEntities,
  fetchRelationships: api.fetchRelationships,
  fetchBundle: api.fetchBundle,
  fetchBundleLedger: api.fetchBundleLedger,
  fetchBundleStatus: api.fetchBundleStatus,
  req: api.req,
}))

// ── Fixtures ──────────────────────────────────────────────────────────────────

const node = (id: string, name: string, type: string): GraphNode => ({
  id, type, name, confidence: 1, source: 'llm', mitre_id: null, context: '', accepted: true,
})
const NODES = [
  node('a', 'APT29', 'threat_actor'),
  node('b', 'APT29 Group', 'threat_actor'),
  node('x', 'WellMess', 'malware'),
]
const BY_ID = new Map(NODES.map(n => [n.id, n]))
const edge = (id: string, source: string, target: string, rel = 'uses', accepted: boolean | null = true): GraphEdge => ({
  id, source, target, rel, confidence: 0.8, accepted, evidence: '',
})
// a→x uses · b→x uses · x→b communicates-with · b→b related-to (self-loop on b)
const EDGES = [
  edge('e1', 'a', 'x'),
  edge('e2', 'b', 'x'),
  edge('e3', 'x', 'b', 'communicates-with'),
  edge('e4', 'b', 'b', 'related-to'),
]

const idSet = (es: GraphEdge[]) => new Set(es.map(e => e.id))

// ── computeMergePreview ──────────────────────────────────────────────────────

describe('computeMergePreview (#704)', () => {
  it('previews the rewiring of in and out edges, the self-loop, and the duplicate group', () => {
    const p = computeMergePreview(NODES[1], NODES[0], EDGES, BY_ID, new Set(), new Set())
    expect(p.conflict).toBeNull()
    expect(idSet(p.rewired)).toEqual(new Set(['e2', 'e3', 'e4']))
    expect(idSet(p.selfLoops)).toEqual(new Set(['e4']))            // b→b becomes a→a
    expect(p.duplicates).toHaveLength(1)                            // e1 and rewired e2 share a triple
    expect(idSet(p.duplicates[0])).toEqual(new Set(['e1', 'e2']))
    expect(p.skippedImported).toHaveLength(0)
  })

  it('flags a type mismatch as an alias collision, not a silent merge', () => {
    const other = node('i', 'APT29', 'identity')
    const p = computeMergePreview(NODES[1], other, EDGES, new Map([...BY_ID, [other.id, other]]), new Set(), new Set())
    expect(p.conflict).toContain('alias collision')
  })

  it('refuses to absorb a baseline entity, and a shipping baseline edge', () => {
    const p1 = computeMergePreview(NODES[1], NODES[0], EDGES, BY_ID, new Set(), new Set(['b']))
    expect(p1.conflict).toContain('STIX bundle')
    const p2 = computeMergePreview(NODES[1], NODES[0], EDGES, BY_ID, new Set(['e2']), new Set())
    expect(p2.conflict).toContain('STIX bundle')
  })

  it('reports a rejected baseline edge as skipped, without a conflict', () => {
    const rejected = EDGES.map(e => e.id === 'e2' ? { ...e, accepted: false } : e)
    const p = computeMergePreview(NODES[1], NODES[0], rejected, BY_ID, new Set(['e2']), new Set())
    expect(p.conflict).toBeNull()
    expect(idSet(p.skippedImported)).toEqual(new Set(['e2']))
    expect(idSet(p.rewired)).toEqual(new Set(['e3', 'e4']))        // the baseline row is not rewired
  })
})

// ── computeSplitPreview ───────────────────────────────────────────────────────

describe('computeSplitPreview (#704)', () => {
  it('previews the moved edges and the duplicate group they create', () => {
    const edges = [...EDGES, edge('e6', 'a', 'x', 'uses')]
    const p = computeSplitPreview(NODES[0], edges, BY_ID, new Set(['e1', 'e6']), 'Cluster')
    expect(idSet(p.moved)).toEqual(new Set(['e1', 'e6']))
    expect(p.selfLoops).toHaveLength(0)
    // Both moved edges become (cluster→x uses): one duplicate group, left in place.
    expect(p.duplicates).toHaveLength(1)
    expect(idSet(p.duplicates[0])).toEqual(new Set(['e1', 'e6']))
  })

  it('notes a moved self-loop stays a self-loop on the new value', () => {
    const p = computeSplitPreview(NODES[1], EDGES, BY_ID, new Set(['e4']), 'Cluster')
    expect(idSet(p.selfLoops)).toEqual(new Set(['e4']))
  })
})

// ── MergePanel ────────────────────────────────────────────────────────────────

function renderMergePanel(over: Partial<Parameters<typeof MergePanel>[0]> = {}) {
  const props = {
    jobId: 'job-1', absorb: NODES[1], initialKeepId: null, nodes: NODES, edges: EDGES, byId: BY_ID,
    importedRelIds: new Set<string>(), importedEntIds: new Set<string>(), revision: 7,
    onClose: vi.fn(), onDone: vi.fn(), ...over,
  }
  render(<MergePanel {...props} />)
  return props
}

describe('MergePanel (#704)', () => {
  beforeEach(() => { api.req.mockReset() })

  it('keeps Merge off until a surviving entity is picked, then sends the CAS revision', async () => {
    const props = renderMergePanel()
    const mergeBtn = screen.getByRole('button', { name: 'Merge' })
    expect(mergeBtn).toBeDisabled()

    fireEvent.change(screen.getByPlaceholderText('Search entities…'), { target: { value: 'APT' } })
    fireEvent.click(screen.getByText('APT29'))

    // The preview is shown before any request: rewired / self-loop / duplicate counts.
    expect(screen.getByText(/3 relationship\(s\) will be rewired/)).toBeInTheDocument()
    expect(screen.getByText(/1 will become self-loop/)).toBeInTheDocument()
    expect(screen.getByText(/1 duplicate group/)).toBeInTheDocument()

    api.req.mockResolvedValue({ keep_id: 'a', absorb_id: 'b', absorbed_value: 'APT29 Group',
      rewired: ['e2', 'e3'], dropped_self_loops: ['e4'], duplicates: [['e1', 'e2']],
      skipped_imported: [], revision: 8 })
    fireEvent.click(mergeBtn)

    await waitFor(() => expect(props.onDone).toHaveBeenCalled())
    expect(api.req).toHaveBeenCalledWith('/jobs/job-1/relationships/merge', {
      method: 'POST',
      body: JSON.stringify({ keep_id: 'a', absorb_id: 'b', expected_revision: 7 }),
    })
  })

  it('shows a 409 conflict as an alert and does not report done', async () => {
    const props = renderMergePanel({ initialKeepId: 'a' })
    api.req.mockRejectedValue(new Error('409: conflict: another session changed this report\'s review rows'))
    fireEvent.click(screen.getByRole('button', { name: 'Merge' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('Not merged: conflict')
    expect(props.onDone).not.toHaveBeenCalled()
  })

  it('disables Merge and says why when the types collide', () => {
    renderMergePanel({ nodes: [...NODES, node('i', 'APT29 Corp', 'identity')], initialKeepId: 'i',
      byId: new Map([...NODES, node('i', 'APT29 Corp', 'identity')].map(n => [n.id, n])) })
    expect(screen.getByRole('alert')).toHaveTextContent('alias collision')
    expect(screen.getByRole('button', { name: 'Merge' })).toBeDisabled()
  })
})

// ── SplitPanel ────────────────────────────────────────────────────────────────

function renderSplitPanel(over: Partial<Parameters<typeof SplitPanel>[0]> = {}) {
  const props = {
    jobId: 'job-1', entity: NODES[0], edges: EDGES, byId: BY_ID, revision: 7,
    entities: NODES.map((n): Entity => ({
      id: n.id, job_id: 'job-1', value: n.name, entity_type: n.type, context: '', confidence: 1,
      mitre_id: null, accepted: true, source: 'llm',
    })),
    onClose: vi.fn(), onDone: vi.fn(), ...over,
  }
  render(<SplitPanel {...props} />)
  return props
}

describe('SplitPanel (#704)', () => {
  beforeEach(() => { api.req.mockReset() })

  it('lists the incident edges, moves the checked ones, and sends the CAS revision', async () => {
    const props = renderSplitPanel()
    // Node 'a' (APT29) is touched by e1 (a→x) only among EDGES… e2/e3/e4 touch b or x.
    const boxes = screen.getAllByRole('checkbox')
    expect(boxes).toHaveLength(1)                                   // only e1 touches APT29
    fireEvent.click(boxes[0])
    fireEvent.change(screen.getByPlaceholderText('e.g. APT29 Cluster'), { target: { value: 'APT29 Cluster' } })

    api.req.mockResolvedValue({ entity_id: 'a', target_id: 'new-1', created: true,
      moved: ['e1'], duplicates: [], revision: 8 })
    fireEvent.click(screen.getByRole('button', { name: 'Split' }))

    await waitFor(() => expect(props.onDone).toHaveBeenCalled())
    expect(api.req).toHaveBeenCalledWith('/jobs/job-1/relationships/split', {
      method: 'POST',
      body: JSON.stringify({
        entity_id: 'a', new_value: 'APT29 Cluster', new_entity_type: 'threat_actor',
        move_relationship_ids: ['e1'], expected_revision: 7,
      }),
    })
  })

  it('refuses the entity’s own value as the new one', () => {
    renderSplitPanel()
    fireEvent.change(screen.getByPlaceholderText('e.g. APT29 Cluster'), { target: { value: 'APT29' } })
    expect(screen.getByRole('alert')).toHaveTextContent('must differ')
    expect(screen.getByRole('button', { name: 'Split' })).toBeDisabled()
  })

  it('shows a server refusal as an alert', async () => {
    const props = renderSplitPanel()
    fireEvent.change(screen.getByPlaceholderText('e.g. APT29 Cluster'), { target: { value: 'Cluster' } })
    api.req.mockRejectedValue(new Error('409: alias collision: \'Cluster\' already exists as identity'))
    fireEvent.click(screen.getByRole('button', { name: 'Split' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Not split: alias collision')
    expect(props.onDone).not.toHaveBeenCalled()
  })
})

// ── GraphCanvas: drop a node on another node → merge request ──────────────────

const posOf = (el: Element) => {
  const m = /translate\(([-\d.]+) ([-\d.]+)\)/.exec(el.getAttribute('transform') ?? '')
  return { x: Number(m?.[1] ?? 0), y: Number(m?.[2] ?? 0) }
}

function renderCanvas(onNodeDrop?: (d: string, t: string) => void, onSelect: (id: string | null) => void = () => {}) {
  return render(
    <GraphCanvas
      nodes={NODES.slice(0, 2)}
      edges={[edge('e', 'a', 'b')]}
      byId={new Map(NODES.slice(0, 2).map(n => [n.id, n]))}
      deg={{ a: 1, b: 1 }}
      adj={{ a: new Set(['b']), b: new Set(['a']) }}
      layout="hierarchical"
      hiddenTypes={new Set()}
      selectedId={null}
      hoverId={null}
      showLabels={false}
      onSelect={onSelect}
      onHover={() => {}}
      focusSignal={null}
      onNodeDrop={onNodeDrop}
    />,
  )
}

describe('GraphCanvas — node dropped on another node (#704)', () => {
  it('calls onNodeDrop with (dragged, target) when a drag ends on another node', () => {
    const onNodeDrop = vi.fn()
    const { container } = renderCanvas(onNodeDrop)
    const gA = container.querySelector('g[data-node="a"]')!
    const gB = container.querySelector('g[data-node="b"]')!
    const pa = posOf(gA), pb = posOf(gB)

    fireEvent.pointerDown(gA, { button: 0, clientX: pa.x, clientY: pa.y })
    fireEvent.pointerMove(window, { clientX: pb.x, clientY: pb.y })
    fireEvent.pointerUp(window, { clientX: pb.x, clientY: pb.y })

    expect(onNodeDrop).toHaveBeenCalledWith('a', 'b')
  })

  it('released on empty space, the drag only moves the node: no drop, no select', () => {
    const onNodeDrop = vi.fn()
    const onSelect = vi.fn()
    const { container } = renderCanvas(onNodeDrop, onSelect)
    const gA = container.querySelector('g[data-node="a"]')!
    const pa = posOf(gA)

    fireEvent.pointerDown(gA, { button: 0, clientX: pa.x, clientY: pa.y })
    fireEvent.pointerMove(window, { clientX: pa.x + 500, clientY: pa.y + 500 })
    fireEvent.pointerUp(window, { clientX: pa.x + 500, clientY: pa.y + 500 })

    expect(onNodeDrop).not.toHaveBeenCalled()
    expect(onSelect).not.toHaveBeenCalled()
  })

  it('a click (no move) still selects the node', () => {
    const onSelect = vi.fn()
    const { container } = renderCanvas(undefined, onSelect)
    const gA = container.querySelector('g[data-node="a"]')!
    const pa = posOf(gA)
    fireEvent.pointerDown(gA, { button: 0, clientX: pa.x, clientY: pa.y })
    fireEvent.pointerUp(window, { clientX: pa.x, clientY: pa.y })
    expect(onSelect).toHaveBeenCalledWith('a')
  })
})

// ── Graph page: the operations are offered to an analyst, never to a reader ────

const JOB: Job = {
  id: 'job-1', original_filename: 'r.txt', status: 'for_review',
  created_at: '', updated_at: '',
}
const ENTITIES: Entity[] = [
  { id: 'ent-a', job_id: 'job-1', value: 'APT29', entity_type: 'threat_actor', context: '',
    confidence: 1, mitre_id: null, accepted: true, source: 'llm' },
  { id: 'ent-b', job_id: 'job-1', value: 'WellMess', entity_type: 'malware', context: '',
    confidence: 1, mitre_id: null, accepted: true, source: 'llm' },
]
const RELATIONS: Relationship[] = [
  { id: 'rel-1', job_id: 'job-1', source_value: 'APT29', relationship_type: 'uses', target_value: 'WellMess',
    confidence: 0.9, accepted: null, evidence_text: null },
]

const auth = (role: 'reader' | 'analyst'): AuthState => ({
  status: 'signed-in',
  me: { auth_mode: 'local', username: role, display_name: role, role, auth_source: 'local', csrf_token: 'c' },
  can: () => true,
  setMe: () => undefined, signOut: () => Promise.resolve(), refresh: () => Promise.resolve(),
})

function renderGraph(role: 'reader' | 'analyst') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <ThemeProvider>
      <QueryClientProvider client={qc}>
        <AuthContext.Provider value={auth(role)}>
          <MemoryRouter initialEntries={['/graph/job-1']}>
            <Routes>
              <Route path="/graph/:jobId" element={<Graph />} />
              <Route path="/review/:jobId" element={<p>review</p>} />
            </Routes>
          </MemoryRouter>
        </AuthContext.Provider>
      </QueryClientProvider>
    </ThemeProvider>,
  )
}

async function pickNode(container: HTMLElement, id: string) {
  const g = await waitFor(() => {
    const el = container.querySelector(`g[data-node="${id}"]`)
    expect(el).not.toBeNull()
    return el!
  })
  const p = posOf(g)
  fireEvent.pointerDown(g, { button: 0, clientX: p.x, clientY: p.y })
  fireEvent.pointerUp(window, { clientX: p.x, clientY: p.y })
}

describe('Graph page — merge/split offered per role (#704)', () => {
  beforeEach(() => {
    api.fetchJob.mockReset().mockResolvedValue(JOB)
    api.fetchEntities.mockReset().mockResolvedValue(ENTITIES)
    api.fetchRelationships.mockReset().mockResolvedValue(RELATIONS)
    api.fetchBundle.mockReset().mockRejectedValue(new Error('404: no bundle yet'))
    api.fetchBundleLedger.mockReset().mockResolvedValue(null)
    api.fetchBundleStatus.mockReset().mockResolvedValue({ review_revision: 3, bundle_review_revision: 3, bundle_stale: false })
    api.req.mockReset()
    localStorage.clear()
  })

  it('an analyst gets Merge into… and Split… on a selected node, and the merge panel opens', async () => {
    const { container } = renderGraph('analyst')
    fireEvent.click(await screen.findByRole('button', { name: 'Review rows' }))
    await pickNode(container, 'ent-a')

    const mergeBtn = await screen.findByText('Merge into…')
    fireEvent.click(mergeBtn)
    expect(await screen.findByText('Merge entities')).toBeInTheDocument()
    // The absorbed node is named in the panel header.
    expect(screen.getByText('Merge entities').parentElement).toHaveTextContent('APT29')
  })

  it('a reader sees no merge/split operation on the node', async () => {
    const { container } = renderGraph('reader')
    fireEvent.click(await screen.findByRole('button', { name: 'Review rows' }))
    await pickNode(container, 'ent-a')
    await screen.findByText('Properties')
    expect(screen.queryByText('Merge into…')).not.toBeInTheDocument()
    expect(screen.queryByText('Split…')).not.toBeInTheDocument()
  })
})
