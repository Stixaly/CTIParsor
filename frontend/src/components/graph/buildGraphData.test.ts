import { describe, it, expect } from 'vitest'
import { buildGraphData, filterEntities, filterRelations } from './buildGraphData'
import type { Entity, Relationship } from '../../types'

let _id = 0
const entity = (value: string, entity_type: string, accepted: boolean | null = true): Entity => ({
  id: `e${++_id}`, job_id: 'j', value, entity_type, context: '', confidence: 1,
  mitre_id: null, accepted, source: 'test',
})
const rel = (source_value: string, target_value: string, accepted: boolean | null = true): Relationship => ({
  id: `r${++_id}`, job_id: 'j', source_value, relationship_type: 'uses',
  target_value, confidence: 1, accepted, evidence_text: null,
})

describe('buildGraphData', () => {
  it('builds nodes from non-rejected entities only', () => {
    const ents = [entity('APT29', 'threat_actor'), entity('Rejected', 'malware', false)]
    const { nodes, typeCounts } = buildGraphData(ents, [])
    expect(nodes.map(n => n.name)).toEqual(['APT29'])
    expect(typeCounts).toEqual({ threat_actor: 1 })
  })

  it('resolves edges by value (case-insensitively) and computes degree/adjacency', () => {
    const a = entity('APT29', 'threat_actor')
    const m = entity('WellMess', 'malware')
    const r = rel('apt29', 'wellmess')   // lower-case — must still resolve
    const { edges, deg, adj, unmatchedCount } = buildGraphData([a, m], [r])
    expect(unmatchedCount).toBe(0)
    expect(edges).toHaveLength(1)
    expect(edges[0].source).toBe(a.id)
    expect(edges[0].target).toBe(m.id)
    expect(deg[a.id]).toBe(1)
    expect(deg[m.id]).toBe(1)
    expect(adj[a.id].has(m.id)).toBe(true)
    expect(adj[m.id].has(a.id)).toBe(true)
  })

  it('skips and counts edges whose endpoints do not resolve', () => {
    const a = entity('APT29', 'threat_actor')
    const r = rel('APT29', 'GhostEntity')   // target not an entity
    const { edges, unmatchedCount } = buildGraphData([a], [r])
    expect(edges).toHaveLength(0)
    expect(unmatchedCount).toBe(1)
  })

  it('does not create an edge to a rejected entity', () => {
    const a = entity('APT29', 'threat_actor')
    const m = entity('WellMess', 'malware', false)   // rejected → not a node
    const r = rel('APT29', 'WellMess')
    const { nodes, edges, unmatchedCount } = buildGraphData([a, m], [r])
    expect(nodes).toHaveLength(1)
    expect(edges).toHaveLength(0)
    expect(unmatchedCount).toBe(1)
  })

  it('keeps a rejected link listed but out of degree and adjacency', () => {
    const a = entity('APT29', 'threat_actor')
    const m = entity('WellMess', 'malware')
    const t = entity('Mimikatz', 'tool')
    const { edges, deg, adj } = buildGraphData([a, m, t], [rel('APT29', 'WellMess', false), rel('APT29', 'Mimikatz')])
    expect(edges.map(e => e.accepted)).toEqual([false, true])
    expect(deg[a.id]).toBe(1)
    expect(deg[m.id]).toBe(0)
    expect(adj[a.id].has(m.id)).toBe(false)
    expect(adj[m.id].size).toBe(0)
    expect(adj[a.id].has(t.id)).toBe(true)
  })

  it('matches values that differ only by surrounding whitespace (#565)', () => {
    const a = entity(' APT29 ', 'threat_actor')   // stored with padding: shown as-is
    const m = entity('WellMess', 'malware')
    const r = rel('APT29', ' WellMess ')
    const { nodes, edges, unmatchedCount } = buildGraphData([a, m], [r])
    expect(unmatchedCount).toBe(0)
    expect(edges).toHaveLength(1)
    expect(edges[0].source).toBe(a.id)
    expect(edges[0].target).toBe(m.id)
    expect(nodes.find(n => n.id === a.id)?.name).toBe(' APT29 ')
  })

  it('returns empty structures for empty input', () => {
    const g = buildGraphData([], [])
    expect(g.nodes).toEqual([])
    expect(g.edges).toEqual([])
    expect(g.unmatchedCount).toBe(0)
    expect(g.byId.size).toBe(0)
  })

  it('does not throw when ledger fields are malformed (non-list relationships or changes)', () => {
    const a = entity('APT29', 'threat_actor')
    const m = entity('WellMess', 'malware')
    const r = rel('APT29', 'WellMess')

    const objLedger = { version: 1, objects: {}, entities: [], relationships: { bad: true }, removed: [] }
    expect(() => buildGraphData([a, m], [r], objLedger as unknown as never)).not.toThrow()

    const strLedger = { version: 1, objects: {}, entities: [], relationships: 'bad', removed: [] }
    expect(() => buildGraphData([a, m], [r], strLedger as unknown as never)).not.toThrow()

    const badRowLedger = {
      version: 1,
      objects: {},
      entities: [],
      relationships: [
        null,
        'bad',
        { source_value: 'APT29', relationship_type: 'uses', target_value: 'WellMess', outcome: 'emitted', changes: 'not-array' },
      ],
      removed: [],
    }
    const g = buildGraphData([a, m], [r], badRowLedger as unknown as never)
    expect(g.edges).toHaveLength(1)
    expect(g.edges[0].changed).toBeUndefined()
  })

  it('handles hostile __proto__ / constructor entity ids and types safely', () => {
    const e1 = { ...entity('Alpha', '__proto__'), id: '__proto__' }
    const e2 = { ...entity('Beta', 'constructor'), id: 'constructor' }
    const r = rel('Alpha', 'Beta')
    const g = buildGraphData([e1, e2], [r])
    expect(g.byId.get('__proto__')?.name).toBe('Alpha')
    expect(g.deg['__proto__']).toBe(1)
    expect(g.adj['__proto__']?.has('constructor')).toBe(true)
    expect(g.typeCounts['__proto__']).toBe(1)
    expect(g.typeCounts['constructor']).toBe(1)
  })

  it('D-R2-2: filterEntities and filterRelations strip non-string source, context, mitre_id and evidence_text', () => {
    const bad = { toString: 1 } as unknown as string
    const ents = filterEntities([
      { id: 'e1', job_id: 'j', value: 'MalX', entity_type: 'malware', source: bad, context: { bad: 1 }, mitre_id: bad, confidence: 0.8, accepted: true },
    ])
    expect(ents).toHaveLength(1)
    expect(ents[0].source).toBe('')
    expect(ents[0].context).toBe('')
    expect(ents[0].mitre_id).toBeNull()

    const rels = filterRelations([
      { id: 'r1', job_id: 'j', source_value: 'A', relationship_type: 'uses', target_value: 'B', confidence: 0.9, accepted: true, evidence_text: bad },
    ])
    expect(rels).toHaveLength(1)
    expect(rels[0].evidence_text).toBeNull()
  })
})
