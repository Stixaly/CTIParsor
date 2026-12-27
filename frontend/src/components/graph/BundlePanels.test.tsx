import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { BundleMeta, BundleNodeDetail, EdgeDetail, FateChip, ReviewEdgeDetail, makeLabelOf } from './BundlePanels'
import { buildBundleGraph } from './buildBundleGraph'
import { normalizeLedger } from './buildGraphData'
import type { BundleLedger, LedgerRelationship, StixBundle, StixObject } from '../../types'

const AUTHOR = 'identity--ctiparsor'
const obj = (id: string, type: string, extra: Record<string, unknown> = {}): StixObject =>
  ({ id, type, created_by_ref: AUTHOR, ...extra })

// Two relationships of one actor: one CTIParsor built (a quote and a Markdown
// justification), one the analyst's own bundle carried (a free description, no quote).
const bundle: StixBundle = {
  id: 'bundle--1', type: 'bundle',
  objects: [
    obj('threat-actor--a', 'threat-actor', { name: 'APT29' }),
    obj('malware--w', 'malware', { name: 'WINELOADER' }),
    obj('relationship--1', 'relationship', {
      source_ref: 'threat-actor--a', relationship_type: 'uses', target_ref: 'malware--w', confidence: 85,
      x_evidence_text: 'APT29 deployed WINELOADER in 2023',
      description: '### APT29 uses WINELOADER\n\n> APT29 deployed WINELOADER in 2023\n\n**Why:** the report names both.',
    }),
    obj('relationship--2', 'relationship', {
      source_ref: 'threat-actor--a', relationship_type: 'related-to', target_ref: 'malware--w',
      description: 'Analyst note: same actor',
    }),
  ],
}

function renderEdge(edgeId: string) {
  const g = buildBundleGraph(bundle, null, [], [])
  const edge = g.edges.find(e => e.id === edgeId)!
  return render(
    <EdgeDetail edge={edge} info={g.edgeInfo.get(edgeId)} byId={g.byId} onClose={vi.fn()} onPick={vi.fn()}
      onPickEdge={vi.fn()} labelOf={s => s} />,
  )
}

describe('EdgeDetail — quote and justification (ADR-0093)', () => {
  it('shows the quote as plain text and the description as Markdown, in two blocks', () => {
    renderEdge('relationship--1')

    expect(screen.getByText('Quoted evidence').nextElementSibling?.textContent)
      .toBe('APT29 deployed WINELOADER in 2023')
    const description = screen.getByText('Description').parentElement!
    expect(description.querySelector('.md-preview')).toHaveClass('md-compact')
    expect(screen.getByText('Why:').tagName).toBe('STRONG')
  })

  it('shows no quote for a relationship that has only a description', () => {
    renderEdge('relationship--2')

    expect(screen.queryByText('Quoted evidence')).not.toBeInTheDocument()
    expect(screen.getByText('Analyst note: same actor')).toBeInTheDocument()
  })
})

describe('BundleNodeDetail — an object’s description is Markdown, whole (ADR-0093)', () => {
  const nodeBundle = (description: string): StixBundle => ({
    id: 'bundle--2', type: 'bundle',
    objects: [obj('malware--w', 'malware', { name: 'WINELOADER', description })],
  })
  function renderNode(description: string) {
    const g = buildBundleGraph(nodeBundle(description), null, [], [])
    return render(
      <BundleNodeDetail node={g.byId.get('malware--w')!} info={g.nodeInfo.get('malware--w')} edges={g.edges}
        byId={g.byId} onClose={vi.fn()} onPickEdge={vi.fn()} />,
    )
  }

  it('draws the description as Markdown, and keeps it out of the STIX properties', () => {
    const { container } = renderNode('Mentioned in *R*:\n\n> A sentence.')

    expect(screen.getByText('Description')).toBeInTheDocument()
    expect(container.querySelector('blockquote')?.textContent?.trim()).toBe('A sentence.')
    expect(container.querySelector('em')?.textContent).toBe('R')
    expect(screen.getByText('STIX properties').parentElement?.textContent).not.toContain('description')
  })

  it('does not cut a long description', () => {
    const { container } = renderNode('Long note. '.repeat(60) + 'THE END.')

    expect(container.querySelector('.md-preview')?.textContent).toContain('THE END.')
  })
})

describe('makeLabelOf & panels — malformed objects and ledger fields (#1094)', () => {
  it('makeLabelOf ignores invalid entries in objects and resolves valid ones', () => {
    const valid = obj('malware--w', 'malware', { name: 'WINELOADER' })
    const malformed = [null, 'x', 42, {}, { id: 1, type: 'malware' }, valid] as unknown as StixObject[]
    const labelOf = makeLabelOf(new Map(), malformed)
    expect(labelOf('malware--w')).toBe('WINELOADER')
    expect(labelOf('missing--id')).toBe('missing--id')
  })

  it('does not throw when ReviewEdgeDetail / FateChip receive malformed changes', () => {
    const badFate = {
      source_value: 'APT29', relationship_type: 'uses', target_value: 'WINELOADER',
      outcome: 'emitted', changes: 'not-a-list', times: 'not-a-list',
    } as unknown as LedgerRelationship
    const edge = {
      id: 'r1', source: 'a', target: 'b', rel: 'uses', confidence: 0.9, accepted: true, evidence: '',
    }
    expect(() => render(
      <>
        <FateChip fate={badFate} hasLedger={true} labelOf={s => s} />
        <ReviewEdgeDetail edge={edge} fate={badFate} hasLedger={true} byId={new Map()}
          onClose={vi.fn()} onPick={vi.fn()} onShowInBundle={vi.fn()} labelOf={s => s} />
      </>,
    )).not.toThrow()
  })

  it('does not throw when ReviewEdgeDetail / FateChip / EdgeDetail receive non-string fields or {toString: 1} objects', () => {
    const badObj = { toString: 1 }
    const badFate = {
      source_value: 'APT29', relationship_type: 'uses', target_value: 'WINELOADER',
      outcome: 'emitted', final_type: badObj, source_ref: badObj, target_ref: badObj,
      changes: [{ kind: 'verb', from: badObj, to: badObj, reason: badObj }],
      times: [{ kind: 'time', id: '1', role: badObj, value: badObj, precision: badObj, status: badObj, outcome: 'withheld', reason: badObj }],
    } as unknown as LedgerRelationship
    const sro = {
      id: 'relationship--bad', type: 'relationship', source_ref: 'a', target_ref: 'b', relationship_type: 'uses',
      x_temporal_assertions: [{ id: '1', role: badObj, time_text: badObj, origin: badObj, value: badObj, precision: badObj, status: badObj, native: badObj }],
    } as unknown as StixObject
    const edge = {
      id: 'relationship--bad', source: 'a', target: 'b', rel: 'uses', confidence: 0.9, accepted: true, evidence: '',
    }
    expect(() => render(
      <>
        <FateChip fate={badFate} hasLedger={true} labelOf={s => s} />
        <ReviewEdgeDetail edge={edge} fate={badFate} hasLedger={true} byId={new Map()}
          onClose={vi.fn()} onPick={vi.fn()} onShowInBundle={vi.fn()} labelOf={s => s} />
        <EdgeDetail edge={edge} info={{ sro, origin: 'extracted', rows: [{ rel: null, ledger: badFate }] }}
          byId={new Map()} onClose={vi.fn()} onPick={vi.fn()} onPickEdge={vi.fn()} labelOf={s => s} />
      </>,
    )).not.toThrow()
  })

  it('does not throw on objects with non-callable {toString: 1} in BundleMeta, BundleNodeDetail and makeLabelOf', () => {
    const badVal = { toString: 1 }
    const hostileReport = { id: 'report--1', type: 'report', name: badVal, object_refs: [] } as unknown as StixObject
    const hostileNodeObj = {
      id: 'malware--h', type: 'malware', name: badVal, value: badVal, hashes: { 'SHA-256': badVal },
    } as unknown as StixObject
    const g = buildBundleGraph({ id: 'b', type: 'bundle', objects: [hostileReport, hostileNodeObj] }, null, [], [])
    expect(() => render(
      <>
        <BundleMeta meta={g.meta} />
        <BundleNodeDetail
          node={g.byId.get('malware--h')!}
          info={{ object: hostileNodeObj, origin: 'embedded_rule', originInfo: { retyped_from: badVal, pattern_type: badVal }, rows: [] }}
          edges={[]} byId={g.byId} onClose={vi.fn()} onPickEdge={vi.fn()} />
      </>,
    )).not.toThrow()
    const labelOf = makeLabelOf(g.byId, [hostileNodeObj])
    expect(() => labelOf(badVal as unknown as string)).not.toThrow()
  })

  it('says why a technique has no tactic (#976)', () => {
    const object = { id: 'attack-pattern--1', type: 'attack-pattern', name: 'From a later release' } as StixObject
    render(
      <BundleNodeDetail
        node={{ id: object.id, type: 'attack-pattern', name: 'From a later release', confidence: 1, source: '', mitre_id: null, context: '', accepted: true }}
        info={{ object, origin: 'entity', originInfo: { origin: 'entity', no_tactic: 'not_in_release' }, rows: [] }}
        edges={[]}
        byId={new Map()}
        onClose={vi.fn()}
        onPickEdge={vi.fn()}
      />,
    )
    expect(screen.getByText(/No tactic: the ATT&CK release of the analysis does not hold its id/)).toBeInTheDocument()
  })

  it('falls back to Unrecorded in BundleNodeDetail and EdgeDetail when ledger origin is missing or non-string', () => {
    const norm = normalizeLedger({
      version: 1,
      objects: { 'malware--1': { origin: 42 } },
      entities: [],
      relationships: [],
      removed: [],
    } as unknown as BundleLedger)!
    const nodeObj = { id: 'malware--1', type: 'malware', name: 'Mal' } as StixObject
    render(
      <BundleNodeDetail
        node={{ id: 'malware--1', type: 'malware', name: 'Mal', confidence: 1, source: '', mitre_id: null, context: '', accepted: true }}
        info={{ object: nodeObj, origin: norm.objects['malware--1'].origin, originInfo: {}, rows: [] }}
        edges={[]}
        byId={new Map()}
        onClose={vi.fn()}
        onPickEdge={vi.fn()}
      />,
    )
    expect(screen.getByText('Unrecorded')).toBeInTheDocument()

    const g = buildBundleGraph(
      {
        id: 'b',
        type: 'bundle',
        objects: [nodeObj, { id: 'relationship--1', type: 'relationship', source_ref: 'malware--1', relationship_type: 'uses', target_ref: 'malware--1' } as StixObject],
      },
      { version: 1, objects: { 'relationship--1': { origin: 42 } }, entities: [], relationships: [], removed: [] } as unknown as BundleLedger,
      [],
      [],
    )
    render(
      <EdgeDetail
        edge={g.edges[0]}
        info={g.edgeInfo.get('relationship--1')}
        byId={g.byId}
        onClose={vi.fn()}
        onPick={vi.fn()}
        onPickEdge={vi.fn()}
        labelOf={s => s}
      />,
    )
    expect(screen.getAllByText('Unrecorded').length).toBeGreaterThanOrEqual(2)
  })
})
