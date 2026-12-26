// Issue #1620 — wheel zoom read WheelEvent.deltaY as pixels. Firefox sends line
// steps (deltaMode 1), so one notch zoomed about 30x slower than in Chrome.

import { describe, it, expect } from 'vitest'
import { fireEvent, render } from '@testing-library/react'
import GraphCanvas from '../components/graph/GraphCanvas'
import type { GraphEdge, GraphNode } from '../components/graph/graphLayout'

const node = (id: string): GraphNode => ({
  id, type: 'malware', name: id, confidence: 1, source: 'test', mitre_id: null, context: '', accepted: true,
})
const NODES = [node('a'), node('b')]
const BY_ID = new Map(NODES.map(n => [n.id, n]))
const EDGES: GraphEdge[] = [{ id: 'e1', source: 'a', target: 'b', rel: 'uses', confidence: 1, accepted: true, evidence: '' }]

function renderCanvas() {
  return render(
    <GraphCanvas
      nodes={NODES}
      edges={EDGES}
      byId={BY_ID}
      deg={{ a: 1, b: 1 }}
      adj={{ a: new Set(['b']), b: new Set(['a']) }}
      layout="hierarchical"
      hiddenTypes={new Set()}
      selectedId={null}
      hoverId={null}
      showLabels={false}
      onSelect={() => {}}
      onHover={() => {}}
      focusSignal={null}
    />,
  )
}

describe('#1620 GraphCanvas — wheel zoom honours deltaMode', () => {
  it('zooms one line step by the same factor as one pixel step of the same size', () => {
    const { container } = renderCanvas()
    const svg = container.querySelector('svg')!
    const scale = () => Number(/scale\(([^)]+)\)/.exec(container.querySelector('svg > g')!.getAttribute('transform') ?? '')![1])

    // A zero-delta wheel only takes over the view (cancelling any fit animation) and keeps the scale.
    fireEvent.wheel(svg, { deltaY: 0, deltaMode: 0 })
    const k0 = scale()

    fireEvent.wheel(svg, { deltaY: 3, deltaMode: 1 })   // three lines, as Firefox sends them
    const k1 = scale()
    fireEvent.wheel(svg, { deltaY: 48, deltaMode: 0 })  // the same distance in pixels (3 x 16)
    const k2 = scale()

    expect(k1 / k0).toBeCloseTo(k2 / k1, 6)
  })
})
