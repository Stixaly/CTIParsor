// #1251 — two visible entities sharing a value (here: different types, same
// name): the by-value edge resolution attaches every link of that value to one
// of them (last writer wins) and the other looks orphaned.  buildGraphData must
// expose the shared values so the UI can mark the homonym nodes.

import { describe, it, expect } from 'vitest'
import { buildGraphData } from './buildGraphData'
import type { Entity, Relationship } from '../../types'

let _id = 0
const entity = (value: string, entity_type: string, accepted: boolean | null = true): Entity => ({
  id: `e${++_id}`, job_id: 'j', value, entity_type, context: '', confidence: 1,
  mitre_id: null, accepted, source: 'test',
})
const rel = (source_value: string, target_value: string): Relationship => ({
  id: `r${++_id}`, job_id: 'j', source_value, relationship_type: 'uses',
  target_value, confidence: 1, accepted: true, evidence_text: null,
})

describe('buildGraphData — homonym entities sharing a value (#1251)', () => {
  it('flags the value shared by two entities of different types, on both nodes', () => {
    const actor = entity('APT29', 'threat_actor')
    const identity = entity(' apt29 ', 'identity')     // same key once trimmed + lower-cased
    const malware = entity('WellMess', 'malware')
    const g = buildGraphData([actor, identity, malware], [rel('APT29', 'WellMess')])

    const shared = g.sharedValues?.get('apt29') ?? []
    expect(shared.map(n => n.id).sort()).toEqual([actor.id, identity.id].sort())

    // The ambiguity itself: the by-value resolution attached the edge to the last writer.
    expect(g.edges).toHaveLength(1)
    expect(g.edges[0].source).toBe(identity.id)
  })

  it('leaves sharedValues empty when every value is unique', () => {
    const g = buildGraphData([entity('APT29', 'threat_actor'), entity('WellMess', 'malware')], [])
    expect(g.sharedValues?.size ?? 0).toBe(0)
  })

  it('ignores rejected entities when flagging shared values', () => {
    const actor = entity('APT29', 'threat_actor')
    const rejected = entity('APT29', 'identity', false)   // rejected → not a visible node
    const g = buildGraphData([actor, rejected], [])
    expect(g.nodes).toHaveLength(1)
    expect(g.sharedValues?.size ?? 0).toBe(0)
  })
})
