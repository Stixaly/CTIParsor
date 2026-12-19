import { describe, it, expect } from 'vitest'
import { render, act } from '@testing-library/react'
import { Profiler } from 'react'
import GraphCanvas from './GraphCanvas'
import type { GraphNode, GraphEdge } from './graphLayout'

const node = (id: string, type: string): GraphNode => ({
  id, type, name: id, confidence: 1, source: 'test', mitre_id: null, context: '', accepted: true,
})
const edge = (id: string, source: string, target: string): GraphEdge => ({
  id, source, target, rel: 'uses', confidence: 1, accepted: true, evidence: '',
})

// #1247 — during the force simulation, every tick used to bump a React state
// counter, reconciling every node <g> and every edge <path> (with a linear
// marker-colour lookup per edge) once per tick (~260 ticks per data change).
// Now the tick handler writes positions straight into the DOM, like applyView
// does for the view transform, and React only re-renders on data change or
// when the simulation ends.
describe('GraphCanvas — simulation ticks paint the DOM without React renders (#1247)', () => {
  it('moves nodes in the DOM while the React render count stays flat', { timeout: 15_000 }, async () => {
    let renders = 0
    const nodes = ['a', 'b', 'c', 'd', 'e'].map(id => node(id, 'malware'))
    const edges = [
      edge('e1', 'a', 'b'), edge('e2', 'b', 'c'), edge('e3', 'c', 'd'), edge('e4', 'd', 'e'),
    ]
    const byId = new Map(nodes.map(n => [n.id, n]))
    const deg: Record<string, number> = {}
    const adj: Record<string, Set<string>> = {}
    nodes.forEach(n => { deg[n.id] = 0; adj[n.id] = new Set() })
    edges.forEach(e => {
      adj[e.source].add(e.target); adj[e.target].add(e.source)
      deg[e.source]++; deg[e.target]++
    })

    const { container } = render(
      <Profiler id="graph-canvas" onRender={() => { renders++ }}>
        <GraphCanvas
          nodes={nodes}
          edges={edges}
          byId={byId}
          deg={deg}
          adj={adj}
          layout="force"
          hiddenTypes={new Set()}
          selectedId={null}
          hoverId={null}
          showLabels={false}
          onSelect={() => {}}
          onHover={() => {}}
          focusSignal={null}
        />
      </Profiler>,
    )
    const rendersAfterMount = renders
    const transformAtMount = container.querySelector('[data-node="a"]')!.getAttribute('transform')

    // Let the d3-force simulation run until it has visibly ticked at least
    // once: node "a" moved in the DOM.
    await act(async () => {
      for (let i = 0; i < 200; i++) {
        if (container.querySelector('[data-node="a"]')!.getAttribute('transform') !== transformAtMount) break
        await new Promise(r => setTimeout(r, 25))
      }
    })

    // The simulation did move the node (a tick fired and painted the DOM)…
    expect(container.querySelector('[data-node="a"]')!.getAttribute('transform')).not.toBe(transformAtMount)
    // …but not one extra React render happened: ticks write to the DOM directly.
    expect(renders).toBe(rendersAfterMount)
  })
})
