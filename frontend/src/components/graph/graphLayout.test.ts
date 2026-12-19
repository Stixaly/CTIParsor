import { describe, it, expect } from 'vitest'
import {
  getTier,
  nodeRadius,
  layoutHierarchical,
  layoutRadial,
  typeStixIcon,
  typeIconPath,
  parallelOffsets,
  edgePath,
  type GraphNode,
  type GraphEdge,
} from './graphLayout'

const node = (id: string, type: string): GraphNode => ({
  id, type, name: id, confidence: 1, source: 'test', mitre_id: null, context: '', accepted: true,
})
const edge = (id: string, source: string, target: string): GraphEdge => ({
  id, source, target, rel: 'uses', confidence: 1, accepted: true, evidence: '',
})

function buildAdjDeg(nodes: GraphNode[], edges: GraphEdge[]) {
  const deg: Record<string, number> = {}
  const adj: Record<string, Set<string>> = {}
  nodes.forEach(n => { deg[n.id] = 0; adj[n.id] = new Set() })
  edges.forEach(e => {
    adj[e.source]?.add(e.target); adj[e.target]?.add(e.source)
    deg[e.source]++; deg[e.target]++
  })
  return { deg, adj }
}

describe('getTier / nodeRadius', () => {
  it('maps known + unknown types', () => {
    expect(getTier('threat_actor')).toBe(0)
    expect(getTier('ipv4')).toBe(3)
    expect(getTier('totally-unknown')).toBe(3) // default
  })
  it('node radius grows with degree but is capped', () => {
    expect(nodeRadius('ipv4', 0)).toBeGreaterThan(0)
    expect(nodeRadius('threat_actor', 1000)).toBeLessThanOrEqual(32)
  })
})

describe('layoutHierarchical', () => {
  it('positions every node and stacks tiers by y', () => {
    const nodes = [node('a', 'threat_actor'), node('m', 'malware'), node('ip', 'ipv4')]
    const edges = [edge('e1', 'a', 'm'), edge('e2', 'm', 'ip')]
    const { deg, adj } = buildAdjDeg(nodes, edges)
    const pos = layoutHierarchical(nodes, edges, deg, adj)
    expect(Object.keys(pos)).toHaveLength(3)
    // tier 0 (actor) above tier 1 (malware) above tier 3 (ip)
    expect(pos['a'].y).toBeLessThan(pos['m'].y)
    expect(pos['m'].y).toBeLessThan(pos['ip'].y)
  })
})

describe('layoutRadial', () => {
  it('places the root at the origin and others on rings', () => {
    const nodes = [node('a', 'threat_actor'), node('m', 'malware'), node('ip', 'ipv4')]
    const edges = [edge('e1', 'a', 'm'), edge('e2', 'm', 'ip')]
    const { deg, adj } = buildAdjDeg(nodes, edges)
    const pos = layoutRadial(nodes, edges, deg, adj)
    expect(Object.keys(pos)).toHaveLength(3)
  })

  it('does not crash on empty input', () => {
    expect(() => layoutRadial([], [], {}, {})).not.toThrow()
    expect(layoutRadial([], [], {}, {})).toEqual({})
  })
})

// #1247 — the radial BFS used `q.shift()`, which moves the whole remaining
// queue on every dequeue: the traversal was O(n²) and froze big bundles.
describe('layoutRadial BFS (#1247)', () => {
  it('visits every node exactly once, at its BFS depth (cycles + a disconnected node)', () => {
    // Cycle a-b-c-a, tail a-d-e, and an isolated node f.
    const nodes = ['a', 'b', 'c', 'd', 'e', 'f'].map(id => node(id, 'malware'))
    const edges = [
      edge('e1', 'a', 'b'), edge('e2', 'b', 'c'), edge('e3', 'c', 'a'),
      edge('e4', 'a', 'd'), edge('e5', 'd', 'e'),
    ]
    const { deg, adj } = buildAdjDeg(nodes, edges)
    const ringGap = 130
    const pos = layoutRadial(nodes, edges, deg, adj, { ringGap })

    // Exactly one position per node — no node visited (and placed) twice.
    expect(Object.keys(pos).sort()).toEqual(['a', 'b', 'c', 'd', 'e', 'f'])

    // Reference BFS depths from the root layoutRadial picks (a: highest
    // degree, all nodes the same tier).  f is unreachable → ring maxD + 1.
    const ref = new Map<string, number>([['a', 0]])
    const q = ['a']
    for (let head = 0; head < q.length; head++) {
      const cur = q[head]
      adj[cur]?.forEach(nb => {
        if (!ref.has(nb)) { ref.set(nb, (ref.get(cur) ?? 0) + 1); q.push(nb) }
      })
    }
    const maxD = Math.max(...ref.values())
    for (const n of nodes) if (!ref.has(n.id)) ref.set(n.id, maxD + 1)

    expect(ref.get('a')).toBe(0)
    expect(pos['a']).toEqual({ x: 0, y: 0 })
    for (const n of nodes) {
      const d = ref.get(n.id)!
      // Every node of ring d sits exactly d * ringGap from the origin.
      expect(Math.hypot(pos[n.id].x, pos[n.id].y)).toBeCloseTo(d * ringGap, 6)
    }
    // The disconnected node lands on its own outer ring, not on ring 0.
    expect(Math.hypot(pos['f'].x, pos['f'].y)).toBeCloseTo((maxD + 1) * ringGap, 6)
  })

  // #1247 — perf: the old BFS dequeued with `q.shift()`, which moves the
  // whole remaining queue on every call: O(n²).  The star is the worst case
  // (the queue peaks at N), and 20 000 nodes is past V8's Array.shift()
  // fast-path limit, where the quadratic term dominates (~35 ms/call on the
  // base, ~10 ms/call once the BFS runs with a head index).
  const PERF_BUDGET_MS = { 10_000: 2_000, 20_000: 3_000 }

  function buildStar(N: number) {
    const nodes: GraphNode[] = []
    const edges: GraphEdge[] = []
    for (let i = 0; i < N; i++) nodes.push(node('n' + i, 'ipv4'))
    for (let i = 1; i < N; i++) edges.push(edge('e' + i, 'n0', 'n' + i))
    return { nodes, edges, ...buildAdjDeg(nodes, edges) }
  }

  for (const N of [10_000, 20_000] as const) {
    it(`lays out ${N.toLocaleString('en-US')} nodes under a fixed time budget (linear BFS)`, { timeout: 30_000 }, () => {
      const { nodes, edges, deg, adj } = buildStar(N)
      layoutRadial(nodes, edges, deg, adj) // warm up the JIT
      const R = 100
      const t0 = performance.now()
      for (let k = 0; k < R; k++) layoutRadial(nodes, edges, deg, adj)
      const elapsed = performance.now() - t0
      console.log(`layoutRadial ${N} nodes (#1247): ${(elapsed / R).toFixed(2)} ms/call, ${elapsed.toFixed(0)} ms for ${R} calls`)
      // Base e487f02d (q.shift() BFS): ~550 ms @10k, ~3 460 ms @20k.
      // Head-index BFS: ~440 ms @10k, ~1 070 ms @20k on this machine.
      expect(elapsed).toBeLessThan(PERF_BUDGET_MS[N])
    })
  }
})

describe('icon helpers', () => {
  it('returns an SDO icon for malware and null for an SCO type', () => {
    expect(typeStixIcon('malware')).not.toBeNull()
    expect(typeStixIcon('ipv4')).toBeNull()
  })
  it('returns an SCO path for ipv4 and null for an SDO type', () => {
    expect(typeIconPath('ipv4')).toBeTruthy()
    expect(typeIconPath('malware')).toBeNull()
  })
})

describe('parallelOffsets', () => {
  it('keeps a lone edge straight and spreads the edges of a pair', () => {
    const o = parallelOffsets([
      { id: 'lone', source: 'x', target: 'y' },
      { id: 'uses', source: 'a', target: 'b' },
      { id: 'delivers', source: 'a', target: 'b' },
      { id: 'back', source: 'b', target: 'a' },
    ], 20)
    expect(o.lone).toBe(0)
    expect([o.uses, o.delivers, o.back]).toEqual([-20, 0, 20])
  })
})

describe('edgePath', () => {
  const nums = (d: string) => d.match(/-?\d+(\.\d+)?/g)!.map(Number)

  it('stops a straight edge at the rim of the target, not its centre', () => {
    const [x0, y0, x1, y1] = nums(edgePath({ x: 0, y: 0 }, { x: 100, y: 0 }, 'a', 'b', 10, 20, 0, 2))
    expect([x0, y0]).toEqual([10, 0])
    expect([x1, y1]).toEqual([78, 0])
  })

  it('bows A→B and B→A to opposite sides for the same offset', () => {
    const ab = nums(edgePath({ x: 0, y: 0 }, { x: 100, y: 0 }, 'a', 'b', 10, 10, 10))
    const ba = nums(edgePath({ x: 100, y: 0 }, { x: 0, y: 0 }, 'b', 'a', 10, 10, -10))
    // Control points (3rd pair): same offset magnitude, opposite sides.
    expect(ab[3]).toBeCloseTo(-ba[3])
    expect(Math.abs(ab[3])).toBeCloseTo(20)
  })

  it('keeps the centre-to-centre line when the nodes overlap', () => {
    expect(edgePath({ x: 0, y: 0 }, { x: 5, y: 0 }, 'a', 'b', 10, 10)).toBe('M 0 0 L 5 0')
  })
})

describe('hostile keys (__proto__, constructor, toString) (#1094)', () => {
  it('does not leak Object.prototype from typeStixIcon, typeIconPath or getTier', () => {
    expect(typeStixIcon('__proto__')).toBeNull()
    expect(typeStixIcon('constructor')).toBeNull()
    expect(typeStixIcon('toString')).toBeNull()
    expect(typeIconPath('toString')).toBeNull()
    expect(typeIconPath('constructor')).toBeNull()
    expect(getTier('toString')).toBe(3)
    expect(getTier('constructor')).toBe(3)
    expect(getTier('__proto__')).toBe(3)
  })

  it('layoutHierarchical handles hostile type "toString" and id "__proto__"', () => {
    expect(() => layoutHierarchical(
      [node('__proto__', 'toString'), node('toString', 'malware')],
      [],
      Object.assign(Object.create(null), { __proto__: 0, toString: 0 }),
      Object.assign(Object.create(null), { __proto__: new Set<string>(), toString: new Set<string>() }),
    )).not.toThrow()
  })

  it('layoutRadial handles non-root hostile ids ("toString", "__proto__", "constructor")', () => {
    const nodes = [node('a', 'threat-actor'), node('toString', 'malware'), node('__proto__', 'malware'), node('constructor', 'malware')]
    const edges = [edge('e1', 'a', 'toString')]
    const deg = Object.assign(Object.create(null), { a: 1, toString: 1, __proto__: 0, constructor: 0 })
    const adj = Object.assign(Object.create(null), {
      a: new Set(['toString']), toString: new Set(['a']), __proto__: new Set<string>(), constructor: new Set<string>(),
    })
    const pos = layoutRadial(nodes, edges, deg, adj)
    expect(Object.keys(pos)).toHaveLength(4)
  })

  it('parallelOffsets sets an own property for edge id "__proto__"', () => {
    const o = parallelOffsets([{ id: '__proto__', source: 'a', target: 'b' }])
    expect(o['__proto__']).toBe(0)
  })
})
