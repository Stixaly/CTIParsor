// Issue #1644 — the relationship editor's Delete stayed enabled while a delete was in
// flight, so a double click sent two DELETEs and the second 404 was shown as the failure.

import { describe, it, expect, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { RelEditor } from '../pages/Graph'
import type { GraphEdge, GraphNode } from '../components/graph/graphLayout'

const node = (id: string, name: string, type: string): GraphNode => ({
  id, type, name, confidence: 1, source: 'llm', mitre_id: null, context: '', accepted: true,
})
const NODES = [node('a', 'APT29', 'threat_actor'), node('b', 'WINELOADER', 'malware')]
const BY_ID = new Map(NODES.map(n => [n.id, n]))
const edge = (id: string, accepted: boolean | null): GraphEdge => ({
  id, source: 'a', target: 'b', rel: 'uses', confidence: 0.8, accepted, evidence: '',
})

function renderEditor(over: Partial<Parameters<typeof RelEditor>[0]> = {}) {
  const props = {
    jobId: 'job-1', nodes: NODES, edges: [edge('rel-new', null)], byId: BY_ID,
    imported: new Set<string>(), deleteError: null, relError: null, labelOf: (id: string) => id,
    onClose: vi.fn(), onPick: vi.fn(), onAccept: vi.fn(), onReject: vi.fn(), onReset: vi.fn(),
    onDelete: vi.fn(), onCreate: vi.fn(() => Promise.resolve(true)), onAddEntity: vi.fn(() => Promise.resolve()),
    creating: false,
    ...over,
  }
  render(<RelEditor {...props} />)
  return props
}

describe('#1644 RelEditor — Delete while a delete is in flight', () => {
  it('turns Delete off while the delete request is pending, so a second click sends nothing', () => {
    const props = renderEditor({ deleting: true })

    const button = screen.getByTitle('Delete')
    expect(button).toBeDisabled()
    fireEvent.click(button)
    expect(props.onDelete).not.toHaveBeenCalled()
  })

  it('keeps Delete on when no delete is in flight', () => {
    renderEditor({ deleting: false })

    expect(screen.getByTitle('Delete')).toBeEnabled()
  })
})
