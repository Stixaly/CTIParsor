import { describe, it, expect } from 'vitest'
import { buildBundleGraph, stixLabel } from './buildBundleGraph'
import { buildGraphData, normalizeLedger } from './buildGraphData'
import { makeLabelOf } from './BundlePanels'
import { typeLabel } from '../review/tokens'
import type {
  BundleLedger, Entity, LedgerEntity, LedgerRelationship, Relationship, StixBundle,
  StixObject,
} from '../../types'

let _id = 0
const entity = (value: string, entity_type: string, accepted: boolean | null = true): Entity => ({
  id: `e${++_id}`, job_id: 'j', value, entity_type, context: '', confidence: 1,
  mitre_id: null, accepted, source: 'test',
})
const rel = (source_value: string, relationship_type: string, target_value: string,
             accepted: boolean | null = true): Relationship => ({
  id: `r${++_id}`, job_id: 'j', source_value, relationship_type, target_value,
  confidence: 0.9, accepted, evidence_text: null,
})
const lrel = (source_value: string, relationship_type: string, target_value: string,
              extra: Partial<LedgerRelationship>): LedgerRelationship => ({
  source_value, relationship_type, target_value, outcome: 'emitted', changes: [], ...extra,
})
const lent = (value: string, entity_type: string, extra: Partial<LedgerEntity>): LedgerEntity => ({
  value, entity_type, outcome: 'emitted', ...extra,
})

const AUTHOR = 'identity--author'
const obj = (id: string, type: string, extra: Record<string, unknown> = {}): StixObject =>
  ({ id, type, created_by_ref: AUTHOR, ...extra })
const sro = (id: string, s: string, verb: string, t: string, extra: Record<string, unknown> = {}): StixObject =>
  obj(id, 'relationship', { source_ref: s, relationship_type: verb, target_ref: t, ...extra })

// APT29 --uses--> WINELOADER (a row), WINELOADER --uses--> Mimikatz rewritten
// to related-to, the Indicator based-on its domain, a policy pin, the report.
function fixture() {
  const bundle: StixBundle = {
    id: 'bundle--1', type: 'bundle',
    objects: [
      { id: AUTHOR, type: 'identity', name: 'CTIParsor' },
      obj('marking-definition--tlp', 'marking-definition', { name: 'TLP:CLEAR' }),
      obj('threat-actor--a', 'threat-actor', { name: 'APT29' }),
      obj('malware--w', 'malware', { name: 'WINELOADER' }),
      obj('tool--m', 'tool', { name: 'Mimikatz' }),
      { id: 'domain-name--d', type: 'domain-name', value: 'evil.example' },
      obj('indicator--i', 'indicator', { name: 'Indicator: evil.example', pattern: "[domain-name:value = 'evil.example']" }),
      sro('relationship--1', 'threat-actor--a', 'uses', 'malware--w'),
      sro('relationship--2', 'malware--w', 'related-to', 'tool--m'),
      sro('relationship--3', 'indicator--i', 'based-on', 'domain-name--d'),
      sro('relationship--4', 'threat-actor--a', 'uses', 'tool--m', { x_policy_rule: 'threat-actor uses tool' }),
      obj('report--r', 'report', { name: 'r', object_refs: ['threat-actor--a'] }),
    ],
  }
  const entities = [
    entity('APT29', 'threat_actor'), entity('WINELOADER', 'malware'), entity('Mimikatz', 'tool'),
    entity('evil.example', 'domain'), entity('Atlantis', 'location'),
  ]
  const relations = [
    rel('APT29', 'uses', 'WINELOADER'),
    rel('WINELOADER', 'uses', 'Mimikatz'),
    rel('APT29', 'targets', 'Atlantis'),
    rel('APT29', 'related-to', 'apt29'),
  ]
  const ledger: BundleLedger = {
    version: 1,
    objects: {
      'threat-actor--a': { origin: 'entity' }, 'malware--w': { origin: 'entity' },
      'tool--m': { origin: 'entity' }, 'domain-name--d': { origin: 'entity' },
      'indicator--i': { origin: 'ioc_indicator', ioc_value: 'evil.example' },
      'relationship--1': { origin: 'extracted' }, 'relationship--2': { origin: 'extracted' },
      'relationship--3': { origin: 'ioc_based_on' }, 'relationship--4': { origin: 'policy_pin' },
      'report--r': { origin: 'report' }, [AUTHOR]: { origin: 'author_identity' },
      'marking-definition--tlp': { origin: 'marking' },
    },
    entities: [
      lent('APT29', 'threat_actor', { stix_id: 'threat-actor--a' }),
      lent('WINELOADER', 'malware', { stix_id: 'malware--w' }),
      lent('Mimikatz', 'tool', { stix_id: 'tool--m' }),
      lent('evil.example', 'domain', { stix_id: 'domain-name--d' }),
      lent('Atlantis', 'location', { outcome: 'dropped', reason: 'no_iso_country' }),
    ],
    relationships: [
      lrel('APT29', 'uses', 'WINELOADER', { stix_id: 'relationship--1', final_type: 'uses' }),
      lrel('WINELOADER', 'uses', 'Mimikatz', {
        stix_id: 'relationship--2', final_type: 'related-to',
        changes: [{ kind: 'verb', from: 'uses', to: 'related-to', reason: 'not_suggested' }],
      }),
      lrel('APT29', 'targets', 'Atlantis', { outcome: 'dropped', reason: 'unresolved_target' }),
      lrel('APT29', 'related-to', 'apt29', { outcome: 'dropped', reason: 'self_loop', stix_ref: 'threat-actor--a' }),
    ],
    removed: [],
  }
  return { bundle, entities, relations, ledger }
}

describe('buildBundleGraph', () => {
  it('draws the objects that ship and lists the bundle metadata apart', () => {
    const { bundle, entities, relations, ledger } = fixture()
    const g = buildBundleGraph(bundle, ledger, entities, relations)
    const real = g.nodes.filter(n => !n.ghost).map(n => n.id).sort()
    expect(real).toEqual(['domain-name--d', 'indicator--i', 'malware--w', 'threat-actor--a', 'tool--m'])
    expect(g.meta.map(o => o.type).sort()).toEqual(['identity', 'marking-definition', 'report'])
  })

  it('classifies each link by why it exists and flags rewritten rows', () => {
    const { bundle, entities, relations, ledger } = fixture()
    const g = buildBundleGraph(bundle, ledger, entities, relations)
    const kind = Object.fromEntries(g.edges.map(e => [e.id, e.kind]))
    expect(kind['relationship--1']).toBe('extracted')
    expect(kind['relationship--3']).toBe('mapping')
    expect(kind['relationship--4']).toBe('policy')
    expect(g.edges.find(e => e.id === 'relationship--2')?.changed).toBe(true)
    expect(g.edges.find(e => e.id === 'relationship--1')?.changed).toBe(false)
    expect(g.edgeInfo.get('relationship--1')?.rows[0].rel?.source_value).toBe('APT29')
    expect(g.diff.filter(d => d.kind === 'changed').map(d => d.edgeId)).toEqual(['relationship--2'])
  })

  it('shows a dropped entity as a ghost node and its dropped row as a ghost edge', () => {
    const { bundle, entities, relations, ledger } = fixture()
    const g = buildBundleGraph(bundle, ledger, entities, relations)
    const ghost = g.nodes.find(n => n.ghost)!
    expect(ghost.name).toBe('Atlantis')
    expect(g.nodeInfo.get(ghost.id)?.ghostReason).toBe('no_iso_country')
    const dropped = g.edges.filter(e => e.kind === 'dropped')
    expect(dropped).toHaveLength(1)
    expect(dropped[0].source).toBe('threat-actor--a')
    expect(dropped[0].target).toBe(ghost.id)
    // ghosts do not size the node they hang from
    expect(g.deg['threat-actor--a']).toBe(2)
  })

  it('draws a withheld ATT&CK reference edge as a ghost, not in the bundle (ADR-0106)', () => {
    const { bundle, entities, relations, ledger } = fixture()
    ledger.withheld = [{
      source_ref: 'threat-actor--a', relationship_type: 'uses', target_ref: 'tool--m',
      origin: 'completion_reference', rule: 'attack-reference:G0016>S0002',
      reason: 'reference_policy_off',
    }]
    const g = buildBundleGraph(bundle, ledger, entities, relations)
    const ghost = g.edges.find(e => e.id.startsWith('withheld:'))!
    expect(ghost.kind).toBe('dropped')
    expect(ghost.source).toBe('threat-actor--a')
    expect(ghost.target).toBe('tool--m')
    expect(ghost.rel).toBe('uses')
    expect(g.edgeInfo.get(ghost.id)?.sro).toBeNull()
    expect(g.edgeInfo.get(ghost.id)?.origin).toBe('completion_reference')
    // the bundle's own pin edge is untouched, the ghost hangs beside it
    expect(g.edges.some(e => e.id === 'relationship--4')).toBe(true)
    const item = g.diff.find(d => d.reason === 'reference_policy_off')!
    expect(item.kind).toBe('dropped')
    expect(item.title).toBe('APT29 uses Mimikatz')
    expect(item.edgeId).toBe(ghost.id)
    // a ghost does not size the nodes it joins
    expect(g.deg['threat-actor--a']).toBe(2)
  })

  it('lists a quoted rule that does not compile with the compiler’s message (ADR-0067)', () => {
    const { bundle, entities, relations, ledger } = fixture()
    ledger.removed = [{ stix_id: 'indicator--y', kind: 'object', reason: 'rule_does_not_compile',
                        name: 'Yara rule: R', error: 'line 10: syntax error' }]
    const g = buildBundleGraph(bundle, ledger, entities, relations)
    const item = g.diff.find(d => d.reason === 'rule_does_not_compile')!
    expect(item.kind).toBe('removed')
    expect(item.title).toBe('Yara rule: R')
    expect(item.error).toBe('line 10: syntax error')
    expect(item.nodeId).toBeUndefined()
  })

  it('lists a bare ATT&CK id named after its technique as a rename of its row', () => {
    const { bundle, entities, relations, ledger } = fixture()
    bundle.objects.push(obj('attack-pattern--p', 'attack-pattern', { name: 'PowerShell' }))
    ledger.objects['attack-pattern--p'] = { origin: 'entity' }
    entities.push(entity('T1059.001', 'ttp'))
    ledger.entities.push(lent('T1059.001', 'ttp', {
      stix_id: 'attack-pattern--p', stix_name: 'PowerShell', reason: 'attack_id_named',
    }))
    const g = buildBundleGraph(bundle, ledger, entities, relations)
    const item = g.diff.find(d => d.reason === 'attack_id_named')!
    expect(item.kind).toBe('merged')
    expect(item.title).toBe('T1059.001 → PowerShell')
    expect(item.nodeId).toBe('attack-pattern--p')
    expect(g.nodeInfo.get('attack-pattern--p')?.rows.map(r => r.entity.value)).toEqual(['T1059.001'])
  })

  it('lists a self-loop without drawing it', () => {
    const { bundle, entities, relations, ledger } = fixture()
    const g = buildBundleGraph(bundle, ledger, entities, relations)
    const loop = g.diff.find(d => d.reason === 'self_loop')!
    expect(loop.kind).toBe('dropped')
    expect(loop.edgeId).toBeUndefined()
    expect(loop.nodeId).toBe('threat-actor--a')
  })

  it('reports review changes the stored bundle predates', () => {
    const { bundle, entities, ledger } = fixture()
    const relations = [
      rel('APT29', 'uses', 'WINELOADER', false),       // rejected after the build
      rel('WINELOADER', 'uses', 'Mimikatz'),
      rel('APT29', 'targets', 'Atlantis'),
      rel('APT29', 'related-to', 'apt29'),
      rel('Mimikatz', 'related-to', 'evil.example'),   // added after the build
    ]
    const g = buildBundleGraph(bundle, ledger, [...entities, entity('NewOne', 'malware')], relations)
    const stale = g.diff.filter(d => d.kind === 'stale')
    expect(stale.map(d => d.reason).sort()).toEqual(['added_since_build', 'added_since_build', 'removed_since_build'])
    expect(stale.find(d => d.reason === 'removed_since_build')?.edgeId).toBe('relationship--1')
    expect(g.nodes.find(n => n.name === 'NewOne')?.ghost).toBe(true)
  })

  it('does not report a relationship stix2 refused at build time as removed since (#997)', () => {
    const { bundle, entities, relations, ledger } = fixture()
    const refused = {
      source_value: 'Sigma rule: Emotet dropper', relationship_type: 'indicates', target_value: 'Emotet',
      outcome: 'dropped' as const, reason: 'stix2_refused', changes: [], detail: 'refused',
    }
    const g = buildBundleGraph(bundle, { ...ledger, relationships: [...ledger.relationships, refused] },
                               entities, relations)
    expect(g.diff.filter(d => d.kind === 'stale' && d.reason === 'removed_since_build')).toEqual([])
  })

  it('reports a date changed since the build, and nothing when the dates match (ADR-0063)', () => {
    const { bundle, entities, relations, ledger } = fixture()
    const built = { ...ledger, relationships: ledger.relationships.map(l => l.stix_id === 'relationship--1'
      ? { ...l, times: [{ kind: 'time' as const, id: 't1', role: 'start' as const, value: '2023-03',
                          status: 'verified' as const, outcome: 'withheld' as const }] }
      : l) }
    const withDate = (value: string) => relations.map((r, i) => i === 0
      ? { ...r, times: [{ id: 't1', role: 'start' as const, value, status: 'verified' as const,
                           origin: 'llm' as const }] }
      : r)
    const same = buildBundleGraph(bundle, built, entities, withDate('2023-03'))
    expect(same.diff.filter(d => d.kind === 'stale')).toEqual([])
    const edited = buildBundleGraph(bundle, built, entities, withDate('2023-02'))
    const stale = edited.diff.filter(d => d.kind === 'stale')
    expect(stale.map(d => [d.reason, d.edgeId])).toEqual([['dates_changed_since_build', 'relationship--1']])
    // A withheld date is not a rewrite of the row.
    expect(edited.edges.find(e => e.id === 'relationship--1')?.changed).toBe(false)
  })

  it('draws an object’s own reference properties as embedded links', () => {
    const bundle: StixBundle = { id: 'b', type: 'bundle', objects: [
      { id: 'domain-name--d', type: 'domain-name', value: 'evil.example', resolves_to_refs: ['ipv4-addr--i'] },
      { id: 'ipv4-addr--i', type: 'ipv4-addr', value: '1.2.3.4' },
    ] }
    const g = buildBundleGraph(bundle, null, [], [])
    expect(g.edges).toHaveLength(1)
    expect(g.edges[0]).toMatchObject({ kind: 'embedded', rel: 'resolves_to_refs', source: 'domain-name--d' })
  })

  it('without a ledger, classifies from the SRO’s own provenance and invents no ghosts', () => {
    const { bundle, entities, relations } = fixture()
    const g = buildBundleGraph(bundle, null, entities, relations)
    expect(g.hasLedger).toBe(false)
    expect(g.nodes.some(n => n.ghost)).toBe(false)
    expect(g.edges.find(e => e.id === 'relationship--4')?.kind).toBe('policy')
    expect(g.edges.find(e => e.id === 'relationship--1')?.kind).toBe('unknown')
    expect(g.diff).toEqual([])
  })

  it('flags the objects the analyst’s STIX bundle supplied (ADR-0090)', () => {
    const { bundle, entities, relations, ledger } = fixture()
    bundle.objects.push(obj('threat-actor--b', 'threat-actor', { name: 'APT28' }))
    ledger.objects['threat-actor--b'] = { origin: 'baseline', status: 'only' }
    const g = buildBundleGraph(bundle, ledger, entities, relations)
    const flag = Object.fromEntries(g.nodes.filter(n => !n.ghost).map(n => [n.id, !!n.baseline]))
    expect(flag['threat-actor--b']).toBe(true)
    expect(flag['threat-actor--a']).toBe(false)
    expect(g.nodes.filter(n => n.ghost).every(n => !n.baseline)).toBe(true)
  })

  it('draws a relationship of the analyst’s STIX bundle as from the bundle, not unclassified (ADR-0090)', () => {
    const { bundle, entities, relations, ledger } = fixture()
    ledger.objects['relationship--1'] = { origin: 'baseline' }
    const g = buildBundleGraph(bundle, ledger, entities, relations)
    expect(g.edges.find(e => e.id === 'relationship--1')?.kind).toBe('baseline')
    expect(g.kindCounts.baseline).toBe(1)
    expect(g.kindCounts.unknown).toBeUndefined()
  })

  it('lists an object the analyst’s STIX bundle lost as an object, with its reason (ADR-0090)', () => {
    const { bundle, entities, relations, ledger } = fixture()
    ledger.removed = [{ stix_id: 'indicator--gone', reason: 'baseline_rejected', kind: 'baseline' }]
    const g = buildBundleGraph(bundle, ledger, entities, relations)
    const item = g.diff.find(d => d.reason === 'baseline_rejected')!
    expect(item.kind).toBe('removed')
    expect(item.subject).toBe('object')
    expect(item.nodeId).toBeUndefined()
  })

  it('lists a relationship added since the build once when two review rows share its key (#569)', () => {
    const { bundle, entities, relations, ledger } = fixture()
    const added = [rel('Mimikatz', 'related-to', 'evil.example'), rel('Mimikatz', 'related-to', 'evil.example')]
    const g = buildBundleGraph(bundle, ledger, entities, [...relations, ...added])
    const stale = g.diff.filter(d => d.kind === 'stale' && d.reason === 'added_since_build')
    expect(stale).toHaveLength(1)
    expect(stale[0].title).toBe('Mimikatz related-to evil.example')
  })

  it('lists an entity rejected since the build once when two review rows share its key (#569)', () => {
    const { bundle, entities, relations, ledger } = fixture()
    const rejected = entities.map(e => e.value === 'APT29' ? { ...e, accepted: false } : e)
    rejected.push(entity('APT29', 'threat_actor', false))
    const g = buildBundleGraph(bundle, ledger, rejected, relations)
    const stale = g.diff.filter(d => d.kind === 'stale' && d.reason === 'removed_since_build' && d.subject === 'entity')
    expect(stale).toHaveLength(1)
    expect(stale[0].title).toBe('APT29')
  })
})

describe('stixLabel', () => {
  it('names objects that have no name', () => {
    expect(stixLabel({ id: 'file--1', type: 'file', hashes: { 'SHA-256': 'abc' } })).toBe('abc')
    expect(stixLabel({ id: 'autonomous-system--1', type: 'autonomous-system', number: 15169 })).toBe('AS15169')
    expect(stixLabel({ id: 'windows-registry-key--1', type: 'windows-registry-key', key: 'HKEY_X' })).toBe('HKEY_X')
  })
})

describe('buildGraphData with a ledger', () => {
  it('marks each review row with what the bundle made of it', () => {
    const { entities, relations, ledger } = fixture()
    const g = buildGraphData(entities, relations, ledger)
    const byRow = Object.fromEntries(g.edges.map(e => [e.id, e]))
    const [uses, rewritten, dropped] = relations
    expect(byRow[uses.id].kind).toBeUndefined()
    expect(byRow[rewritten.id].changed).toBe(true)
    expect(byRow[dropped.id].kind).toBe('dropped')
    expect(g.fate?.get(dropped.id)?.reason).toBe('unresolved_target')
  })

  it('has no fate map without a ledger', () => {
    const { entities, relations } = fixture()
    expect(buildGraphData(entities, relations).fate).toBeUndefined()
  })
})

describe('buildBundleGraph — rows imported from the analyst’s bundle (ADR-0090)', () => {
  // The analyst's malware ships as received; their IP left with a rejection;
  // neither row went through Stage 4, so the ledger has no entity entry for them.
  const imported = (value: string, entity_type: string, baseline_stix_id: string,
                    enrichment_status: 'baseline_only' | 'baseline_in_text', accepted = true): Entity =>
    ({ ...entity(value, entity_type, accepted), enrichment_status, baseline_stix_id })
  const bundle: StixBundle = {
    id: 'bundle--1', type: 'bundle',
    objects: [
      obj('malware--w', 'malware', { name: 'WellMess' }),
      obj('intrusion-set--a', 'intrusion-set', { name: 'APT29' }),
      sro('relationship--k', 'intrusion-set--a', 'uses', 'malware--w'),
    ],
  }
  const ledger: BundleLedger = {
    version: 1,
    objects: {
      'malware--w': { origin: 'baseline', status: 'only' },
      'intrusion-set--a': { origin: 'baseline', status: 'only' },
      'relationship--k': { origin: 'baseline', status: 'only' },
    },
    entities: [], relationships: [],
    removed: [{ stix_id: 'ipv4-addr--ip', kind: 'baseline', reason: 'baseline_rejected' }],
  }
  const importedRel = (accepted: boolean): Relationship => ({
    ...rel('APT29', 'uses', 'WellMess', accepted), enrichment_status: 'baseline_only', baseline_stix_id: 'relationship--k',
  })

  it('joins an imported row to its bundle object by id: no ghost, nothing stale', () => {
    const g = buildBundleGraph(bundle, ledger,
      [imported('WellMess', 'malware', 'malware--w', 'baseline_only')], [importedRel(true)])!
    expect(g.nodes.some(n => n.ghost)).toBe(false)
    expect(g.diff.filter(d => d.kind === 'stale')).toEqual([])
  })

  it('places a dropped edge on its baseline ends and gives the node its row (#345)', () => {
    const dropped = rel('APT29', 'targets', 'WellMess')
    const withDrop: BundleLedger = { ...ledger, relationships: [
      lrel('APT29', 'targets', 'WellMess', { outcome: 'dropped', reason: 'invalid_for_types' })] }
    const g = buildBundleGraph(bundle, withDrop, [
      imported('WellMess', 'malware', 'malware--w', 'baseline_only'),
      imported('APT29', 'intrusion-set', 'intrusion-set--a', 'baseline_in_text'),
    ], [dropped])!
    const edge = g.edges.find(e => e.kind === 'dropped')
    expect(edge && [edge.source, edge.target]).toEqual(['intrusion-set--a', 'malware--w'])
    expect(g.nodeInfo.get('malware--w')?.rows.map(r => r.entity.value)).toEqual(['WellMess'])
  })

  it('leaves an imported object the ledger removed to the removed list, not a ghost', () => {
    const g = buildBundleGraph(bundle, ledger,
      [imported('198.18.12.77', 'ipv4', 'ipv4-addr--ip', 'baseline_only', false)], [])!
    expect(g.nodes.some(n => n.ghost)).toBe(false)
    expect(g.diff.filter(d => d.kind === 'stale')).toEqual([])
    expect(g.diff.filter(d => d.kind === 'removed').map(d => d.reason)).toEqual(['baseline_rejected'])
  })

  it('calls an imported row rejected after the build stale while its object still ships', () => {
    const g = buildBundleGraph(bundle, ledger,
      [imported('WellMess', 'malware', 'malware--w', 'baseline_only', false)], [importedRel(false)])!
    const stale = g.diff.filter(d => d.kind === 'stale')
    expect(stale.map(d => [d.subject, d.reason])).toEqual([
      ['entity', 'removed_since_build'], ['relationship', 'removed_since_build']])
    expect(stale[1].edgeId).toBe('relationship--k')
  })

  it('leaves an accepted imported row the ledger removed by closure to the removed list, not a ghost', () => {
    const closed: BundleLedger = { ...ledger, removed: [
      { stix_id: 'ipv4-addr--ip', kind: 'baseline', reason: 'baseline_refs_closure:indicator--x' }] }
    const g = buildBundleGraph(bundle, closed,
      [imported('198.18.12.77', 'ipv4', 'ipv4-addr--ip', 'baseline_only')], [])!
    expect([...g.nodeInfo.values()].some(i => i.object === null)).toBe(false)
    expect(g.nodes.some(n => n.ghost)).toBe(false)
    expect(g.diff.filter(d => d.kind === 'stale')).toEqual([])
    const removed = g.diff.filter(d => d.kind === 'removed')
    expect(removed).toHaveLength(1)
    expect(removed[0]).toMatchObject({ reason: 'baseline_refs_closure:indicator--x', title: '198.18.12.77' })
  })

  it('calls an imported row re-accepted after a rejection stale, drawn as a ghost (a rebuild would ship it)', () => {
    const g = buildBundleGraph(bundle, ledger,
      [imported('198.18.12.77', 'ipv4', 'ipv4-addr--ip', 'baseline_only')], [])!
    const ghost = g.nodes.find(n => n.ghost)!
    expect(ghost.name).toBe('198.18.12.77')
    expect(g.nodeInfo.get(ghost.id)?.ghostReason).toBe('added_since_build')
    const stale = g.diff.filter(d => d.kind === 'stale')
    expect(stale).toEqual([expect.objectContaining({
      subject: 'entity', reason: 'added_since_build', title: '198.18.12.77', nodeId: ghost.id })])
    expect(g.diff.filter(d => d.kind === 'removed').map(d => d.reason)).toEqual(['baseline_rejected'])
  })

  it('calls an accepted imported relationship the bundle does not ship stale, with no ledger record', () => {
    const unshipped: Relationship = { ...importedRel(true), baseline_stix_id: 'relationship--gone' }
    const g = buildBundleGraph(bundle, ledger, [], [unshipped])!
    expect(g.diff.filter(d => d.kind === 'stale')).toEqual([expect.objectContaining({
      subject: 'relationship', reason: 'added_since_build', title: 'APT29 uses WellMess' })])
  })

  it('titles removed objects of the analyst’s bundle from their row, else by type and id (ADR-0090)', () => {
    const removedLedger: BundleLedger = { ...ledger, removed: [
      { stix_id: 'ipv4-addr--ip', kind: 'baseline', reason: 'baseline_rejected' },
      { stix_id: 'relationship--9f8e7d6c-aaaa', kind: 'baseline', reason: 'baseline_refs_closure:x' },
      { stix_id: 'ipv4-addr--0123456789abcdef', kind: 'baseline', reason: 'baseline_rejected' },
      { stix_id: 'relationship--ffeeddcc-bbbb', kind: 'baseline', reason: 'baseline_rejected' },
    ] }
    const withRow = { ...importedRel(true), baseline_stix_id: 'relationship--9f8e7d6c-aaaa' }
    const g = buildBundleGraph(bundle, removedLedger,
      [imported('198.18.12.77', 'ipv4', 'ipv4-addr--ip', 'baseline_only', false)], [withRow])!
    const removed = g.diff.filter(d => d.kind === 'removed')
    expect(removed.map(d => [d.subject, d.title])).toEqual([
      ['object', '198.18.12.77'],
      ['relationship', 'APT29 uses WellMess'],
      ['object', 'IPv4 01234567'],
      ['relationship', 'relationship ffeeddcc'],
    ])
  })

  it('titles a removed object of a baseline match from the ledger entity that replaced it (#880)', () => {
    const { bundle, entities, relations, ledger } = fixture()
    const merged: BundleLedger = {
      ...ledger,
      entities: [...ledger.entities,
        lent('Lazarus', 'malware', { stix_id: 'malware--baseline', reason: 'baseline_match' })],
      removed: [{ stix_id: 'malware--ctip', kind: 'object', reason: 'baseline_match', replaced_by: 'malware--baseline' }],
    }
    const g = buildBundleGraph(bundle, merged, entities, relations)
    expect(g.diff.filter(d => d.kind === 'removed').map(d => d.title)).toEqual(['Lazarus'])
  })

  it('titles a removed object with no name and no row by its type and id, not its raw id (#880)', () => {
    const { bundle, entities, relations, ledger } = fixture()
    const removedLedger: BundleLedger = { ...ledger, removed: [
      { stix_id: 'malware--0123456789abcdef', kind: 'object', reason: 'rule_does_not_compile' },
    ] }
    const g = buildBundleGraph(bundle, removedLedger, entities, relations)
    expect(g.diff.filter(d => d.kind === 'removed').map(d => d.title))
      .toEqual([`${typeLabel('malware')} 01234567`])
  })
})

describe('buildBundleGraph — an SRO’s quote and justification (ADR-0093)', () => {
  const bundleWith = (extra: Record<string, unknown>): StixBundle => ({ id: 'bundle--1', type: 'bundle', objects: [
    obj('threat-actor--a', 'threat-actor', { name: 'APT29' }),
    obj('malware--w', 'malware', { name: 'WINELOADER', description: 'Mentioned in *report*:\n\n> APT29 deployed WINELOADER' }),
    sro('relationship--1', 'threat-actor--a', 'uses', 'malware--w', extra),
  ] })

  it('takes an edge’s evidence from x_evidence_text, never from its Markdown description', () => {
    const g = buildBundleGraph(bundleWith({
      x_evidence_text: 'APT29 deployed WINELOADER',
      description: '### APT29 uses WINELOADER\n\n> APT29 deployed WINELOADER\n\n**Why:** the report names both.',
    }), null, [], [])
    expect(g.edges.find(e => e.id === 'relationship--1')?.evidence).toBe('APT29 deployed WINELOADER')
  })

  it('leaves the evidence empty for an analyst’s relationship that has only a description', () => {
    const g = buildBundleGraph(bundleWith({ description: 'Analyst note: same actor' }), null, [], [])
    expect(g.edges.find(e => e.id === 'relationship--1')?.evidence).toBe('')
  })

  it('keeps an object’s description as its node context', () => {
    const g = buildBundleGraph(bundleWith({}), null, [], [])
    const node = g.nodes.find(n => n.id === 'malware--w')
    expect(node?.context).toBe('Mentioned in *report*:\n\n> APT29 deployed WINELOADER')
  })
})

describe('buildBundleGraph — malformed, duplicate, huge and hostile bundles (#1094)', () => {
  it('skips non-objects and entries missing text id/type, and counts skippedObjects', () => {
    const valid = obj('malware--valid', 'malware', { name: 'ValidMal' })
    const malformed = {
      id: 'bundle--bad',
      type: 'bundle',
      objects: [null, 'x', 42, {}, { id: 1, type: 'malware' }, valid],
    } as unknown as StixBundle

    const g = buildBundleGraph(malformed, null, [], [])
    expect(g.nodes.map(n => n.id)).toEqual(['malware--valid'])
    expect(g.skippedObjects).toBe(5)
  })

  it('skips empty/whitespace id or type, arrays, and treats non-array objects as empty', () => {
    const valid = obj('malware--ok', 'malware', { name: 'OK' })
    const malformed = {
      id: 'bundle--bad2',
      type: 'bundle',
      objects: [[], { id: '', type: 'malware' }, { id: '   ', type: 'malware' }, { id: 'malware--x', type: '' }, valid],
    } as unknown as StixBundle

    const g = buildBundleGraph(malformed, null, [], [])
    expect(g.nodes.map(n => n.id)).toEqual(['malware--ok'])
    expect(g.skippedObjects).toBe(4)

    const empty = buildBundleGraph({ id: 'b', type: 'bundle', objects: [] }, null, [], [])
    expect(empty.nodes).toEqual([])
    expect(empty.skippedObjects).toBe(0)

    const nonArray = buildBundleGraph({ id: 'b', type: 'bundle', objects: 'not-array' } as unknown as StixBundle, null, [], [])
    expect(nonArray.nodes).toEqual([])
    expect(nonArray.skippedObjects).toBe(0)
  })

  it('does not throw when ledger fields are non-arrays or contain non-objects', () => {
    const { bundle, entities, relations } = fixture()
    const badLedger = {
      version: 1,
      objects: 'not-an-object',
      entities: { bad: true },
      removed: 'not-a-list',
      withheld: 42,
      relationships: { not: 'a-list' },
    } as unknown as BundleLedger

    const g1 = buildBundleGraph(bundle, badLedger, entities, relations)
    expect(g1.nodes.length).toBeGreaterThan(0)

    const badItemsLedger = {
      version: 1,
      objects: { 'threat-actor--a': null, 'malware--w': 'bad' },
      entities: [null, 'x', { value: 123, entity_type: null }],
      removed: [null, 'bad', {}],
      withheld: [null, 42, { source_ref: 5, target_ref: 'malware--w' }],
      relationships: [
        null,
        'bad',
        { source_value: 'APT29', relationship_type: 'uses', target_value: 'WINELOADER', outcome: 'emitted', changes: 'not-array', times: 'not-array' },
        { source_value: 'WINELOADER', relationship_type: 'uses', target_value: 'Mimikatz', outcome: 'emitted', changes: { bad: 1 }, times: { bad: 1 } },
      ],
    } as unknown as BundleLedger

    const g2 = buildBundleGraph(bundle, badItemsLedger, entities, relations)
    expect(g2.edges.length).toBeGreaterThan(0)
  })

  it('ignores non-textual references without throwing or creating edges to non-text ids', () => {
    const bundle = {
      id: 'bundle--refs',
      type: 'bundle',
      objects: [
        { id: '5', type: 'malware', name: 'NumericIdTarget', hashes: 'not-an-object', external_references: [null, 42] },
        { id: 'malware--src', type: 'malware', name: 'Src', created_by_ref: 5, some_ref: 5, other_refs: [null, 3, {}], resolves_to_refs: '5' },
        { id: 'report--r', type: 'report', name: 'R', object_refs: [null, 3] },
        { id: 'relationship--bad1', type: 'relationship', source_ref: {}, relationship_type: 'uses', target_ref: '5' },
        { id: 'relationship--bad2', type: 'relationship', source_ref: 5, relationship_type: 'uses', target_ref: 'malware--src' },
      ],
    } as unknown as StixBundle

    const g = buildBundleGraph(bundle, null, [], [])
    expect(g.skippedObjects).toBe(0)
    expect(g.edges).toEqual([])
    expect(g.unmatchedCount).toBe(2)
  })

  it('deduplicates repeated STIX ids keeping the last valid version in bundle order', () => {
    const bundle: StixBundle = {
      id: 'bundle--dup',
      type: 'bundle',
      objects: [
        obj('malware--1', 'malware', { name: 'First Name', modified: '2025-01-02T00:00:00Z' }),
        obj('malware--1', 'malware', { name: 'Last Name', modified: '2025-01-01T00:00:00Z' }),
        { id: 'malware--1', type: 99 } as unknown as StixObject,
        obj('report--1', 'report', { name: 'First Report', object_refs: [] }),
        obj('report--1', 'report', { name: 'Last Report', object_refs: ['malware--1'] }),
        sro('relationship--1', 'malware--1', 'uses', 'malware--1'),
        sro('relationship--1', 'malware--1', 'related-to', 'malware--1'),
      ],
    }

    const g = buildBundleGraph(bundle, null, [], [])
    expect(g.nodes).toHaveLength(1)
    expect(g.nodes[0].name).toBe('Last Name')
    expect(g.meta).toHaveLength(1)
    expect(g.meta[0].name).toBe('Last Report')
    expect(g.edges).toHaveLength(1)
    expect(g.edges[0].rel).toBe('related-to')
    // Duplicate valid ids are not counted as skippedObjects; only the invalid 3rd entry is.
    expect(g.skippedObjects).toBe(1)
  })

  it('handles 10,000 objects including 1,000 invalid ones in reasonable time', () => {
    const objects: unknown[] = []
    for (let i = 0; i < 9000; i++) {
      objects.push(obj(`malware--${i}`, 'malware', { name: `Mal-${i}` }))
    }
    for (let i = 0; i < 1000; i++) {
      objects.push(i % 2 === 0 ? null : { id: i, type: 'malware' })
    }
    const t0 = performance.now()
    const g = buildBundleGraph({ id: 'bundle--big', type: 'bundle', objects } as StixBundle, null, [], [])
    const elapsedMs = performance.now() - t0
    expect(g.nodes).toHaveLength(9000)
    expect(g.skippedObjects).toBe(1000)
    expect(elapsedMs).toBeLessThan(2000)
  })

  it('safely handles hostile keys (__proto__, constructor, toString) and long strings without prototype pollution', () => {
    const longStr = 'A'.repeat(50_000)
    const bundle = JSON.parse(JSON.stringify({
      id: 'bundle--hostile',
      type: 'bundle',
      objects: [
        { id: '__proto__', type: 'malware', name: 'ProtoMal' },
        { id: 'constructor', type: 'tool', name: 'CtorTool' },
        { id: 'toString', type: '__proto__', name: longStr },
        { id: 'relationship--p', type: 'relationship', source_ref: '__proto__', relationship_type: 'uses', target_ref: 'constructor' },
      ],
    })) as StixBundle
    const ledger = JSON.parse(
      '{"version":1,"objects":{"__proto__":{"origin":"baseline"},"constructor":{"origin":"entity"}},"entities":[],"relationships":[],"removed":[]}',
    ) as BundleLedger

    const g = buildBundleGraph(bundle, ledger, [], [])
    expect(({} as Record<string, unknown>).origin).toBeUndefined()
    expect(g.byId.get('__proto__')?.name).toBe('ProtoMal')
    expect(g.nodeInfo.get('__proto__')?.origin).toBe('baseline')
    expect(g.byId.get('constructor')?.name).toBe('CtorTool')
    expect(g.byId.get('toString')?.name).toBe(longStr)
    expect(g.deg['__proto__']).toBe(1)
    expect(g.adj['__proto__']?.has('constructor')).toBe(true)
    expect(g.typeCounts['__proto__']).toBe(1)
  })

  it('stixLabel handles malformed objects without throwing', () => {
    expect(stixLabel(null as unknown as StixObject)).toBe('')
    expect(stixLabel({ type: 'malware' } as unknown as StixObject)).toBe('malware ')
    expect(stixLabel({ id: 'file--1', type: 'file', hashes: null } as unknown as StixObject)).toBe('file')
  })

  it('normalizeLedger strips non-string reason on entities and relationships and avoids String() on non-string external_references', () => {
    const normalized = normalizeLedger({
      version: 1,
      objects: {},
      entities: [{ value: 'Mal', entity_type: 'malware', outcome: 'dropped', reason: 42 }],
      relationships: [{ source_value: 'A', relationship_type: 'uses', target_value: 'B', outcome: 'dropped', reason: { bad: 1 } }],
      removed: [],
    })
    expect(normalized?.entities[0].reason).toBeUndefined()
    expect(normalized?.relationships[0].reason).toBeUndefined()

    const hostileRefs = {
      id: 'bundle--ext',
      type: 'bundle',
      objects: [{
        id: 'attack-pattern--1',
        type: 'attack-pattern',
        name: 'Phishing',
        external_references: [
          { source_name: { toString: 1 }, external_id: 'T1566' },
          { source_name: 'mitre-attack', external_id: { toString: 1 } },
        ],
      }],
    } as unknown as StixBundle
    const g = buildBundleGraph(hostileRefs, null, [], [])
    expect(g.nodes[0].mitre_id).toBeNull()
  })

  it('D-R2-1: leaves missing or non-string ledger object origin undefined so unknown and policy_pin fallbacks work', () => {
    const bundle: StixBundle = {
      id: 'b',
      type: 'bundle',
      objects: [
        { id: 'malware--1', type: 'malware', name: 'Mal' },
        {
          id: 'relationship--1',
          type: 'relationship',
          source_ref: 'malware--1',
          relationship_type: 'uses',
          target_ref: 'malware--1',
          x_policy_rule: 'malware uses malware',
        },
      ],
    }
    const ledger = {
      version: 1,
      objects: { 'malware--1': { origin: 42 }, 'relationship--1': {} },
      entities: [],
      relationships: [],
      removed: [],
    } as unknown as BundleLedger

    const norm = normalizeLedger(ledger)
    expect(norm?.objects['malware--1'].origin).toBeUndefined()
    expect(norm?.objects['relationship--1'].origin).toBeUndefined()

    const g = buildBundleGraph(bundle, ledger, [], [])
    expect(g.nodeInfo.get('malware--1')?.origin).toBe('unknown')
    expect(g.edgeInfo.get('relationship--1')?.origin).toBe('policy_pin')
  })

  it('avoids id collision when a bundle object uses a ghost:entity:<id> id', () => {
    const bundle: StixBundle = {
      id: 'b',
      type: 'bundle',
      objects: [{ id: 'ghost:entity:e1', type: 'malware', name: 'BundleFakeGhost' }],
    }
    const droppedEnt: Entity = {
      id: 'e1', job_id: 'j', value: 'RealDropped', entity_type: 'malware',
      context: '', confidence: 1, mitre_id: null, accepted: true, source: 'llm',
    }
    const ledger: BundleLedger = {
      version: 1,
      objects: {},
      entities: [lent('RealDropped', 'malware', { outcome: 'dropped', reason: 'no_iso_country' })],
      relationships: [],
      removed: [],
    }
    const g = buildBundleGraph(bundle, ledger, [droppedEnt], [])
    const ids = g.nodes.map(n => n.id)
    expect(new Set(ids).size).toBe(ids.length)
    expect(ids).toHaveLength(2)
    expect(g.nodeInfo.get('ghost:entity:e1')?.object?.name).toBe('BundleFakeGhost')
    expect(g.nodes.find(n => n.name === 'RealDropped')?.ghost).toBe(true)
  })

  it('draws a ghost edge and links DiffItem to it even when a bundle SRO has id ghost:rel:<row.id>', () => {
    const bundle: StixBundle = {
      id: 'b',
      type: 'bundle',
      objects: [
        obj('malware--a', 'malware', { name: 'MalA' }),
        obj('malware--b', 'malware', { name: 'MalB' }),
        sro('ghost:rel:r1', 'malware--a', 'related-to', 'malware--b'),
      ],
    }
    const e1 = { ...entity('MalA', 'malware'), id: 'e1' }
    const e2 = { ...entity('MalB', 'malware'), id: 'e2' }
    const r1 = { ...rel('MalA', 'uses', 'MalB'), id: 'r1' }
    const ledger: BundleLedger = {
      version: 1,
      objects: { 'malware--a': { origin: 'entity' }, 'malware--b': { origin: 'entity' }, 'ghost:rel:r1': { origin: 'baseline' } },
      entities: [
        lent('MalA', 'malware', { stix_id: 'malware--a' }),
        lent('MalB', 'malware', { stix_id: 'malware--b' }),
      ],
      relationships: [
        lrel('MalA', 'uses', 'MalB', { outcome: 'dropped', reason: 'invalid' }),
      ],
      removed: [],
    }

    const g = buildBundleGraph(bundle, ledger, [e1, e2], [r1])
    const droppedEdge = g.edges.find(e => e.kind === 'dropped')
    const droppedDiff = g.diff.find(d => d.kind === 'dropped' && d.subject === 'relationship')
    expect(droppedEdge).toBeDefined()
    expect(droppedDiff?.edgeId).toBe(droppedEdge?.id)
    expect(droppedDiff?.edgeId).not.toBe('ghost:rel:r1')
    expect(g.edgeInfo.get('ghost:rel:r1')?.origin).toBe('baseline')
  })

  it('draws a withheld edge even when a bundle SRO has id withheld:<rule>:<src>:<tgt>', () => {
    const bundle: StixBundle = {
      id: 'b',
      type: 'bundle',
      objects: [
        obj('malware--a', 'malware', { name: 'MalA' }),
        obj('attack-pattern--t', 'attack-pattern', { name: 'Phishing' }),
        sro('withheld:uses:malware--a:attack-pattern--t', 'malware--a', 'uses', 'attack-pattern--t'),
      ],
    }
    const ledger: BundleLedger = {
      version: 1,
      objects: {
        'malware--a': { origin: 'entity' },
        'attack-pattern--t': { origin: 'entity' },
        'withheld:uses:malware--a:attack-pattern--t': { origin: 'baseline' },
      },
      entities: [],
      relationships: [],
      removed: [],
      withheld: [
        { source_ref: 'malware--a', relationship_type: 'uses', target_ref: 'attack-pattern--t' },
      ],
    }

    const g = buildBundleGraph(bundle, ledger, [], [])
    expect(g.edges.filter(e => e.kind === 'dropped')).toHaveLength(1)
  })

  it('draws an embedded ref edge even when a bundle SRO has id ref:<id>:<prop>:<t>', () => {
    const bundle: StixBundle = {
      id: 'b',
      type: 'bundle',
      objects: [
        obj('indicator--1', 'indicator', { name: 'Ind1', x_sample_ref: 'file--1' }),
        obj('file--1', 'file', { name: 'a.exe' }),
        sro('ref:indicator--1:x_sample_ref:file--1', 'indicator--1', 'based-on', 'file--1'),
      ],
    }

    const g = buildBundleGraph(bundle, null, [], [])
    expect(g.edges.filter(e => e.kind === 'embedded')).toHaveLength(1)
    expect(g.edges.find(e => e.kind === 'embedded')?.id).not.toBe('ref:indicator--1:x_sample_ref:file--1')
  })

  it('avoids id collision with a meta object (report) carrying id ghost:entity:<id>', () => {
    const bundle: StixBundle = {
      id: 'b',
      type: 'bundle',
      objects: [
        { id: 'ghost:entity:e1', type: 'report', name: 'MyReport', object_refs: [] },
      ],
    }
    const droppedEnt: Entity = {
      id: 'e1', job_id: 'j', value: 'DroppedMal', entity_type: 'malware',
      context: '', confidence: 1, mitre_id: null, accepted: true, source: 'llm',
    }
    const ledger: BundleLedger = {
      version: 1,
      objects: {},
      entities: [{ value: 'DroppedMal', entity_type: 'malware', outcome: 'dropped', reason: 'no_iso_country' }],
      relationships: [],
      removed: [],
    }

    const g = buildBundleGraph(bundle, ledger, [droppedEnt], [])
    const ghost = g.nodes.find(n => n.ghost)
    expect(ghost).toBeDefined()
    expect(ghost?.id).not.toBe('ghost:entity:e1')
    expect(makeLabelOf(g.byId, bundle.objects)('ghost:entity:e1')).toBe('MyReport')
  })
})
