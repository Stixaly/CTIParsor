/**
 * Panels of the bundle view (ADR-0061): the provenance legend, the bundle's
 * metadata, node and edge detail with where each came from, and the list of
 * everything Stage 4 did to the review rows.
 */
import { useMemo, useState } from 'react'
import { X, ArrowRight } from 'lucide-react'
import type { BundleLedger, LedgerEntity, LedgerRelationship, StixObject } from '../../types'
import type { EdgeKind, GraphEdge, GraphNode } from './graphLayout'
import type { BundleEdgeInfo, BundleNodeInfo, DiffItem, DiffKind } from './buildBundleGraph'
import { isStixObject, stixLabel } from './buildBundleGraph'
import { asArray, asObjectArray, isRecord, normalizeLedgerRel, ownGet, safeText } from './buildGraphData'
import {
  EDGE_KIND_ORDER, EDGE_KIND_STYLE, EDGE_ORIGIN_LABEL, NO_TACTIC_LABEL, OBJECT_ORIGIN_LABEL,
  benignReason, describeChange, describeTime, entityReason, entryReason, isRenamed, relationshipReason,
  roleReason,
} from './provenance'
import MarkdownPreview from '../MarkdownPreview'

/** One row of an SRO's x_temporal_assertions (ADR-0063), as shipped. */
type ShippedTime = {
  id?: string; role?: string; time_text?: string; value?: string; precision?: string
  status?: string; reason?: string; origin?: string; native?: string; projection?: string
}

function shippedTimes(sro: StixObject | null): ShippedTime[] {
  const out: ShippedTime[] = []
  for (const t of asObjectArray<Record<string, unknown>>(sro?.x_temporal_assertions)) {
    out.push({
      id: typeof t.id === 'string' ? t.id : undefined,
      role: typeof t.role === 'string' ? t.role : undefined,
      time_text: typeof t.time_text === 'string' ? t.time_text : undefined,
      value: typeof t.value === 'string' ? t.value : undefined,
      precision: typeof t.precision === 'string' ? t.precision : undefined,
      status: typeof t.status === 'string' ? t.status : undefined,
      reason: typeof t.reason === 'string' ? t.reason : undefined,
      origin: typeof t.origin === 'string' ? t.origin : undefined,
      native: typeof t.native === 'string' ? t.native : undefined,
      projection: typeof t.projection === 'string' ? t.projection : undefined,
    })
  }
  return out
}
import { EVIDENCE_LABEL_HINT, typeDot, typeInk, typeLabel, typeSoft } from '../review/tokens'

const MONO: React.CSSProperties = { fontFamily: "'JetBrains Mono', ui-monospace, monospace" }
const SERIF: React.CSSProperties = { fontFamily: "'Source Serif 4', Georgia, serif" }
const HEAD: React.CSSProperties = {
  fontSize: 10, fontWeight: 600, letterSpacing: '0.1em', textTransform: 'uppercase',
  color: 'var(--ink-3)', marginBottom: 7,
}

const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v : null)

function KindSwatch({ kind }: { kind: EdgeKind }) {
  const s = EDGE_KIND_STYLE[kind]
  return (
    <svg width={22} height={8} style={{ flexShrink: 0 }} aria-hidden>
      <line x1={1} y1={4} x2={21} y2={4} stroke={s.stroke} strokeWidth={2}
        strokeDasharray={s.dash} strokeLinecap="round" />
    </svg>
  )
}

// ── Left rail: edge provenance legend ─────────────────────────────────────────

export function ProvenanceLegend({
  kindCounts, hiddenKinds, onToggle, changedCount,
}: {
  kindCounts: Partial<Record<EdgeKind, number>>
  hiddenKinds: Set<EdgeKind>
  onToggle: (k: EdgeKind) => void
  changedCount: number
}) {
  const kinds = EDGE_KIND_ORDER.filter(k => (kindCounts[k] ?? 0) > 0)
  return (
    <div>
      <div style={HEAD}>Links · why they exist</div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
        {kinds.map(k => {
          const on = !hiddenKinds.has(k)
          return (
            <button key={k} onClick={() => onToggle(k)} title={EDGE_KIND_STYLE[k].hint}
              aria-pressed={on}
              style={{
                display: 'flex', alignItems: 'center', gap: 6, padding: '3px 5px',
                borderRadius: 5, border: 'none', background: 'none', cursor: 'pointer',
                opacity: on ? 1 : 0.35, textAlign: 'left', width: '100%',
              }}
              onMouseEnter={e => (e.currentTarget.style.background = 'var(--bg-soft)')}
              onMouseLeave={e => (e.currentTarget.style.background = 'transparent')}
            >
              <KindSwatch kind={k} />
              <span style={{ flex: 1, fontSize: 11, color: 'var(--ink-2)' }}>{EDGE_KIND_STYLE[k].label}</span>
              <span style={{ fontSize: 10, color: 'var(--ink-4)', ...MONO }}>{kindCounts[k]}</span>
            </button>
          )
        })}
        {changedCount > 0 && (
          <div title="A row whose verb or endpoint Stage 4 rewrote" style={{
            display: 'flex', alignItems: 'center', gap: 6, padding: '3px 5px', fontSize: 11, color: 'var(--ink-2)',
          }}>
            <svg width={22} height={8} aria-hidden>
              <line x1={1} y1={4} x2={21} y2={4} stroke="var(--warn)" strokeWidth={2} strokeLinecap="round" />
            </svg>
            <span style={{ flex: 1 }}>Rewritten by Stage 4</span>
            <span style={{ fontSize: 10, color: 'var(--ink-4)', ...MONO }}>{changedCount}</span>
          </div>
        )}
      </div>
    </div>
  )
}

// ── Left rail: where the objects came from (ADR-0090) ─────────────────────────

/** The two node marks of an enrich job's bundle.  The baseline mark is the
 *  thin outer ring GraphCanvas draws round the analyst's own objects. */
export function BaselineLegend({ fromBundle, added }: { fromBundle: number; added: number }) {
  const rows = [
    { label: 'From your STIX bundle', n: fromBundle, ring: true },
    { label: 'Added by CTIParsor', n: added, ring: false },
  ]
  return (
    <div>
      <div style={HEAD}>Objects · origin</div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
        {rows.map(r => (
          <div key={r.label} style={{ display: 'flex', alignItems: 'center', gap: 6, padding: '3px 5px', fontSize: 11, color: 'var(--ink-2)' }}>
            <svg width={22} height={12} style={{ flexShrink: 0 }} aria-hidden>
              {r.ring && <circle cx={11} cy={6} r={5.5} fill="none" stroke="var(--ink-3)" strokeWidth={1} opacity={0.6} />}
              <circle cx={11} cy={6} r={3.5} fill="var(--ink-3)" />
            </svg>
            <span style={{ flex: 1 }}>{r.label}</span>
            <span style={{ fontSize: 10, color: 'var(--ink-4)', ...MONO }}>{r.n}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

// ── Left rail: what else the bundle carries ───────────────────────────────────

export function BundleMeta({ meta }: { meta: StixObject[] }) {
  const items = asArray(meta).filter(isStixObject)
  if (items.length === 0) return null
  const line = (o: StixObject) => {
    switch (o.type) {
      case 'report': {
        const n = Array.isArray(o.object_refs) ? o.object_refs.length : 0
        return `Report “${safeText(o.name)}” — references ${n} objects`
      }
      case 'marking-definition': {
        const def = isRecord(o.definition) ? o.definition : undefined
        return `Marking: ${safeText(o.name ?? def?.tlp ?? o.definition_type ?? 'statement')}`
      }
      case 'identity':           return `Author: ${safeText(o.name)}`
      case 'artifact': {
        // The page's bundle carries the size of the file, not its bytes (#1405).
        const bytes = typeof o.x_ctiparsor_size_bytes === 'number' ? o.x_ctiparsor_size_bytes
          : typeof o.payload_bin === 'string' ? o.payload_bin.length * 0.75 : 0
        const size = Math.round(bytes / 1024)
        return `Source document embedded (${safeText(o.mime_type, 'file')}, ${size} KB)`
      }
      default: return `${o.type}`
    }
  }
  return (
    <div>
      <div style={HEAD}>Also in the bundle</div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
        {items.map(o => (
          <div key={o.id} title={o.id} style={{ fontSize: 10.5, color: 'var(--ink-3)', lineHeight: 1.35 }}>
            {line(o)}
          </div>
        ))}
      </div>
    </div>
  )
}

// ── Shared bits ───────────────────────────────────────────────────────────────

export function PanelHeader({ kicker, title, sub, onClose }: {
  kicker: React.ReactNode; title: React.ReactNode; sub?: React.ReactNode; onClose: () => void
}) {
  return (
    <div style={{ padding: '14px 16px 12px', borderBottom: '1px solid var(--rule)', flexShrink: 0 }}>
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ marginBottom: 4 }}>{kicker}</div>
          <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--ink)', lineHeight: 1.3, wordBreak: 'break-word', ...SERIF }}>
            {title}
          </div>
          {sub && <div style={{ fontSize: 10, color: 'var(--ink-3)', marginTop: 3, wordBreak: 'break-all', ...MONO }}>{sub}</div>}
        </div>
        <button onClick={onClose} aria-label="Close"
          style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--ink-4)', display: 'flex', flexShrink: 0, padding: 2 }}>
          <X size={14} />
        </button>
      </div>
    </div>
  )
}

function TypeChip({ type }: { type: string }) {
  return (
    <span style={{ fontSize: 10, fontWeight: 600, color: typeInk(type), background: typeSoft(type),
                   display: 'inline-block', padding: '1px 6px', borderRadius: 4 }}>
      {typeLabel(type)}
    </span>
  )
}

export function Note({ tone, children }: { tone: 'no' | 'warn' | 'ok' | 'info'; children: React.ReactNode }) {
  const c = tone === 'info' ? 'var(--frost)' : `var(--${tone})`
  return (
    <div style={{
      fontSize: 11, color: 'var(--ink-2)', lineHeight: 1.45,
      background: `color-mix(in oklab, ${c} 8%, transparent)`,
      borderLeft: `2px solid ${c}`, borderRadius: 4, padding: '6px 8px', marginBottom: 8,
    }}>{children}</div>
  )
}

function Row({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div style={{ display: 'flex', gap: 8, fontSize: 11 }}>
      <dt style={{ color: 'var(--ink-4)', flexShrink: 0, width: 82, paddingTop: 1 }}>{k}</dt>
      <dd style={{ margin: 0, color: 'var(--ink)', wordBreak: 'break-word', flex: 1 }}>{children}</dd>
    </div>
  )
}

function EdgeLine({ e, fromId, byId, onPick }: {
  e: GraphEdge; fromId: string; byId: Map<string, GraphNode>; onPick: (edgeId: string) => void
}) {
  const out = e.source === fromId
  const other = byId.get(out ? e.target : e.source)
  if (!other) return null
  const kind = e.kind ?? 'unknown'
  return (
    <button onClick={() => onPick(e.id)}
      style={{
        display: 'flex', alignItems: 'center', gap: 6, padding: '5px 7px', borderRadius: 6,
        border: 'none', background: 'var(--bg-soft)', cursor: 'pointer', textAlign: 'left', fontSize: 11,
      }}
      onMouseEnter={ev => (ev.currentTarget.style.background = 'var(--bg)')}
      onMouseLeave={ev => (ev.currentTarget.style.background = 'var(--bg-soft)')}
      title={EDGE_KIND_STYLE[kind].label}
    >
      <KindSwatch kind={kind} />
      <span style={{ color: out ? 'var(--accent)' : 'var(--ink-3)', flexShrink: 0, fontSize: 13 }}>{out ? '→' : '←'}</span>
      <span style={{
        color: kind === 'dropped' ? 'var(--no)' : e.changed ? 'var(--warn)' : 'var(--ink-3)',
        textDecoration: kind === 'dropped' ? 'line-through' : undefined,
        flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', ...MONO, fontSize: 10,
      }}>{e.rel}</span>
      <span style={{ width: 7, height: 7, borderRadius: '50%', background: typeDot(other.type), flexShrink: 0 }} />
      <span style={{ color: 'var(--ink)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 100 }}>
        {other.name}
      </span>
    </button>
  )
}

// ── Right panel: one object ───────────────────────────────────────────────────

const SHOWN_PROPS = ['value', 'name', 'pattern', 'pattern_type', 'key', 'user_id', 'number',
                     'country', 'identity_class', 'is_family', 'mime_type']

export function BundleNodeDetail({
  node, info, edges, byId, onClose, onPickEdge,
}: {
  node: GraphNode
  info: BundleNodeInfo | undefined
  edges: GraphEdge[]
  byId: Map<string, GraphNode>
  onClose: () => void
  onPickEdge: (id: string) => void
}) {
  const incident = edges.filter(e => e.source === node.id || e.target === node.id)
  const o = info?.object ?? null
  const description = str(o?.description)
  const hashes = isRecord(o?.hashes) ? Object.entries(o.hashes) : []
  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <PanelHeader
        kicker={<TypeChip type={node.type} />}
        title={node.name}
        sub={o ? o.id : 'not in the bundle'}
        onClose={onClose}
      />
      <div style={{ flex: 1, overflowY: 'auto', padding: '12px 16px' }}>
        {node.ghost ? (
          <Note tone={info?.ghostReason === 'added_since_build' ? 'warn' : 'no'}>
            {info?.ghostReason === 'added_since_build'
              ? 'This entity was added or restored after the bundle was built. Rebuild the bundle to include it.'
              : <>This review entity is <b>not in the bundle</b>: {entityReason(info?.ghostReason)}.</>}
          </Note>
        ) : (
          <div style={{ marginBottom: 14 }}>
            <div style={HEAD}>Why it is in the bundle</div>
            {(() => {
              const originText = typeof info?.origin === 'string' && info.origin ? info.origin : undefined
              return (
                <div style={{ fontSize: 11.5, color: 'var(--ink)' }}>
                  {(originText ? ownGet(OBJECT_ORIGIN_LABEL, originText) : undefined) ?? originText ?? 'Unrecorded'}
                </div>
              )
            })()}
            {typeof info?.originInfo.ioc_value === 'string' && (
              <div style={{ fontSize: 10.5, color: 'var(--ink-3)', marginTop: 2 }}>from IoC {info.originInfo.ioc_value}</div>
            )}
            {typeof info?.originInfo.no_tactic === 'string' && (
              <Note tone="warn">
                No tactic: {ownGet(NO_TACTIC_LABEL, info.originInfo.no_tactic) ?? 'the reason is not recorded'}.
              </Note>
            )}
            {info?.originInfo.no_indicator === 'benign' && (
              <Note tone="warn">
                No Indicator: the report names this value without accusing it ({benignReason(info.originInfo.benign)}).
              </Note>
            )}
            {typeof info?.originInfo.no_indicator === 'string' && info.originInfo.no_indicator.startsWith('role:') && (
              <Note tone="warn">
                No Indicator: the report cites this value as {roleReason(info.originInfo.no_indicator)}
                {typeof info.originInfo.role_reason === 'string' ? ` (${info.originInfo.role_reason})` : ''} (ADR-0116).
              </Note>
            )}
            {typeof info?.originInfo.no_indicator === 'string' && info.originInfo.no_indicator !== 'benign'
              && !info.originInfo.no_indicator.startsWith('role:') && (
              <Note tone="warn">No Indicator was built for this observable: no STIX pattern exists for it.</Note>
            )}
            {typeof info?.originInfo.rejoined_lines === 'number' && (
              <Note tone="warn">
                Repaired: the report's layout cut a quoted <code>meta</code> string; {info.originInfo.rejoined_lines} line(s)
                were joined back with a space so the rule compiles.
              </Note>
            )}
            {Array.isArray(info?.originInfo.added_imports) && (
              <Note tone="warn">
                The report declares <code>{(info.originInfo.added_imports as unknown[]).filter((m): m is string => typeof m === 'string').map(m => `import "${m}"`).join(', ')}</code> outside
                the rule; it was added to the pattern.
              </Note>
            )}
            {typeof info?.originInfo.retyped_from === 'string' && (
              <Note tone="warn">
                Typed {safeText(info.originInfo.pattern_type)}: the report called it {info.originInfo.retyped_from}, but
                only the {safeText(info.originInfo.pattern_type)} parser OpenCTI uses accepts this rule.
              </Note>
            )}
            {info?.originInfo.pattern_check === 'unverified' && (
              <Note tone="warn">Not checked: the parser OpenCTI uses for this rule type was not installed where this bundle was built, so OpenCTI may refuse it.</Note>
            )}
          </div>
        )}

        {info && info.rows.length > 0 && (
          <div style={{ marginBottom: 14 }}>
            <div style={HEAD}>Review rows · {info.rows.length}</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              {info.rows.map(({ entity, ledger }) => (
                <div key={entity.id} style={{ fontSize: 11, color: 'var(--ink-2)', lineHeight: 1.4 }}>
                  <span style={{ color: 'var(--ink)' }}>{entity.value}</span>
                  <span style={{ color: 'var(--ink-4)' }}> · {typeLabel(entity.entity_type)} · {typeof entity.source === 'string' ? entity.source : ''}</span>
                  {ledger.outcome === 'merged' && <div style={{ color: 'var(--warn)' }}>merged: {entryReason(ledger)}</div>}
                  {ledger.outcome === 'emitted' && isRenamed(ledger.reason) && (
                    <div style={{ color: 'var(--warn)' }}>renamed “{typeof ledger.stix_name === 'string' ? ledger.stix_name : ''}”: {entryReason(ledger)}</div>
                  )}
                  {ledger.outcome === 'emitted' && ledger.reason === 'type_conflict' && (() => {
                    const mitreIds = asArray(ledger.mitre_ids).filter((x): x is string => typeof x === 'string')
                    const mitreTypes = asArray(ledger.mitre_types).filter((x): x is string => typeof x === 'string')
                    return (
                      <div style={{ color: 'var(--warn)' }}>
                        type conflict{mitreIds.length ? ` (MITRE ${mitreIds.join(', ')}: ${mitreTypes.join(', ')})` : ''}: {entityReason(ledger.reason)}
                      </div>
                    )
                  })()}
                </div>
              ))}
            </div>
          </div>
        )}

        {description && (
          <div style={{ marginBottom: 14 }}>
            <div style={HEAD}>Description</div>
            <MarkdownPreview source={description} compact />
          </div>
        )}

        {o && (
          <div style={{ marginBottom: 14 }}>
            <div style={HEAD}>STIX properties</div>
            <dl style={{ display: 'flex', flexDirection: 'column', gap: 4, margin: 0 }}>
              {SHOWN_PROPS.filter(p => o[p] !== undefined && o[p] !== '').map(p => (
                <Row key={p} k={p}>
                  <span style={p === 'pattern' ? MONO : undefined}>
                    {safeText(o[p])}
                  </span>
                </Row>
              ))}
              {hashes.map(([alg, h]) => <Row key={alg} k={alg}><span style={MONO}>{safeText(h)}</span></Row>)}
              {typeof node.mitre_id === 'string' && node.mitre_id && <Row k="external id"><span style={MONO}>{node.mitre_id}</span></Row>}
            </dl>
          </div>
        )}

        <div>
          <div style={HEAD}>Links · {incident.length}</div>
          {incident.length === 0 && <p style={{ fontSize: 11, color: 'var(--ink-4)', margin: 0 }}>No links</p>}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
            {incident.map(e => <EdgeLine key={e.id} e={e} fromId={node.id} byId={byId} onPick={onPickEdge} />)}
          </div>
        </div>
      </div>
    </div>
  )
}

// ── Right panel: one edge ─────────────────────────────────────────────────────

export function EdgeDetail({
  edge, info, byId, onClose, onPick, onPickEdge, labelOf,
}: {
  edge: GraphEdge
  info: BundleEdgeInfo | undefined
  byId: Map<string, GraphNode>
  onClose: () => void
  onPick: (nodeId: string) => void
  onPickEdge: (edgeId: string) => void
  labelOf: (stixId: string) => string
}) {
  const src = byId.get(edge.source), tgt = byId.get(edge.target)
  const sro = info?.sro ?? null
  const kind = edge.kind ?? 'unknown'
  const premises = asArray(sro?.x_inferred_from).filter((p): p is string => typeof p === 'string')
  // The quote is x_evidence_text; `description` is the Markdown justification (ADR-0093).
  const quote = str(sro?.x_evidence_text) ?? (typeof edge.evidence === 'string' ? edge.evidence : '')
  const description = str(sro?.description)
  const endpoint = (n: GraphNode | undefined) => n && (
    <button onClick={() => onPick(n.id)}
      style={{ display: 'inline-flex', alignItems: 'center', gap: 4, padding: '2px 7px', borderRadius: 4, border: 'none',
               cursor: 'pointer', background: typeSoft(n.type), color: typeInk(n.type), fontSize: 11, fontWeight: 500,
               maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
      <span style={{ width: 6, height: 6, borderRadius: '50%', background: typeDot(n.type), flexShrink: 0 }} />
      {n.name}
    </button>
  )
  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <PanelHeader
        kicker={<span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 10, color: 'var(--ink-3)' }}>
          <KindSwatch kind={kind} /> {EDGE_KIND_STYLE[kind].label}</span>}
        title={<span style={{ ...MONO, fontSize: 14, textDecoration: kind === 'dropped' ? 'line-through' : undefined }}>{edge.rel}</span>}
        sub={sro ? sro.id : kind === 'embedded' ? `property ${info?.property}` : 'not in the bundle'}
        onClose={onClose}
      />
      <div style={{ flex: 1, overflowY: 'auto', padding: '12px 16px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 12 }}>
          {endpoint(src)} <ArrowRight size={12} style={{ color: 'var(--ink-4)' }} /> {endpoint(tgt)}
        </div>

        {kind === 'dropped' && info?.rows[0] && (
          <Note tone="no">
            This review row is <b>not in the bundle</b>: {relationshipReason(info.rows[0].ledger.reason)}.
          </Note>
        )}

        {sro && (
          <div style={{ marginBottom: 14 }}>
            <div style={HEAD}>Why it is in the bundle</div>
            {(() => {
              const originText = typeof info?.origin === 'string' && info.origin ? info.origin : undefined
              return (
                <div style={{ fontSize: 11.5, color: 'var(--ink)', marginBottom: 6 }}>
                  {(originText ? ownGet(EDGE_ORIGIN_LABEL, originText) : undefined) ?? originText ?? EDGE_ORIGIN_LABEL.unknown}
                </div>
              )
            })()}
            <dl style={{ display: 'flex', flexDirection: 'column', gap: 4, margin: 0 }}>
              {typeof sro.x_evidence_label === 'string' && <Row k="stated as"><span title={EVIDENCE_LABEL_HINT}>{sro.x_evidence_label}</span></Row>}
              {typeof sro.confidence === 'number' && <Row k="confidence">{sro.confidence}</Row>}
              {typeof sro.x_policy_rule === 'string' && <Row k="policy rule"><span style={MONO}>{sro.x_policy_rule}</span></Row>}
              {typeof sro.x_pin_evidence === 'string' && <Row k="pin evidence">{sro.x_pin_evidence}</Row>}
              {typeof sro.x_inference_rule === 'string' && <Row k="rule"><span style={MONO}>{sro.x_inference_rule}</span></Row>}
              {typeof sro.start_time === 'string' && <Row k="start_time">{sro.start_time}</Row>}
              {typeof sro.stop_time === 'string' && <Row k="stop_time">{sro.stop_time}</Row>}
            </dl>
            {shippedTimes(sro).length > 0 && (
              <div style={{ marginTop: 8 }}>
                <div style={{ fontSize: 10.5, color: 'var(--ink-3)', marginBottom: 3 }}>
                  Dates (x_temporal_assertions)
                </div>
                {shippedTimes(sro).map((t, i) => (
                  <div key={t.id ?? i} style={{ fontSize: 11, lineHeight: 1.45, color: 'var(--ink-2)' }}
                       title={t.reason ? `${t.status}: ${t.reason}` : t.status}>
                    <span style={MONO}>{t.role}</span>{' '}
                    {t.time_text ? <i>“{t.time_text}”</i> : <span style={{ color: 'var(--ink-3)' }}>{t.origin}</span>}{' '}
                    <span style={MONO}>{t.value ?? '—'}{t.precision ? ` · ${t.precision}` : ''}</span>{' '}
                    <span style={{ color: t.status === 'verified' ? 'var(--ok)' : t.status === 'conflict' ? 'var(--no)' : 'var(--warn)' }}>
                      {t.status}
                    </span>
                    {t.native && <span style={{ color: 'var(--ink-3)' }}> → {t.native}{t.projection ? ' (projected)' : ''}</span>}
                  </div>
                ))}
              </div>
            )}
            {premises.length > 0 && (
              <div style={{ marginTop: 8 }}>
                <div style={{ fontSize: 10.5, color: 'var(--ink-3)', marginBottom: 3 }}>Composed from</div>
                {premises.map((p, i) => (
                  <button key={`${p}-${i}`} onClick={() => onPickEdge(p)}
                    style={{ display: 'block', fontSize: 10.5, color: 'var(--accent)', background: 'none', border: 'none',
                             padding: '1px 0', cursor: 'pointer', textAlign: 'left', ...MONO }}>
                    {labelOf(p)}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {quote && (
          <div style={{ marginBottom: 14 }}>
            <div style={HEAD}>Quoted evidence</div>
            <blockquote style={{ margin: 0, fontSize: 11.5, color: 'var(--ink-2)', lineHeight: 1.5,
                                 borderLeft: '2px solid var(--rule)', paddingLeft: 8, ...SERIF }}>
              {quote}
            </blockquote>
          </div>
        )}

        {description && (
          <div style={{ marginBottom: 14 }}>
            <div style={HEAD}>Description</div>
            <MarkdownPreview source={description} compact />
          </div>
        )}

        {info && info.rows.length > 0 && kind !== 'dropped' && (
          <div>
            <div style={HEAD}>Review rows behind it · {info.rows.length}</div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {info.rows.map(({ rel, ledger }, i) => {
                const safeRel = normalizeLedgerRel(ledger) ?? ledger
                const rowChanges = safeRel === ledger ? asObjectArray<LedgerRelationship['changes'][number]>(ledger.changes) : safeRel.changes
                const rowTimes = safeRel === ledger ? asObjectArray<NonNullable<LedgerRelationship['times']>[number]>(ledger.times) : (safeRel.times ?? [])
                return (
                  <div key={rel?.id ?? i} style={{ fontSize: 11, lineHeight: 1.45, color: 'var(--ink-2)',
                                                   background: 'var(--bg-soft)', borderRadius: 6, padding: '6px 8px' }}>
                    <div style={{ color: 'var(--ink)' }}>
                      {safeText(safeRel.source_value)} <span style={MONO}>{safeText(safeRel.relationship_type)}</span> {safeText(safeRel.target_value)}
                    </div>
                    {safeRel.outcome === 'merged' && (
                      <div style={{ color: 'var(--ink-3)' }}>Same edge as another row or a Stage 4 edge — merged into this one.</div>
                    )}
                    {rowChanges.map((c, j) => (
                      <div key={j} style={{ color: 'var(--warn)' }}>{describeChange(c, labelOf)}</div>
                    ))}
                    {rowTimes.map((t, j) => (
                      <div key={`t${j}`} style={{ color: t.outcome === 'withheld' ? 'var(--ink-3)' : 'var(--ink-2)' }}>
                        {describeTime(t)}
                      </div>
                    ))}
                    {rel === null && <div style={{ color: 'var(--no)' }}>Rejected or deleted since the bundle was built.</div>}
                  </div>
                )
              })}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

// ── Right panel: everything Stage 4 did to the review rows ────────────────────

const DIFF_GROUPS: Array<{ kind: DiffKind; title: string; hint: string; tone: 'no' | 'warn' | 'info' }> = [
  { kind: 'stale',   title: 'Not yet in the stored bundle', tone: 'warn',
    hint: 'Review changes made after the bundle was built. Rebuild to apply them.' },
  { kind: 'dropped', title: 'Dropped from the bundle', tone: 'no',
    hint: 'Review rows Stage 4 did not ship.' },
  { kind: 'changed', title: 'Rewritten', tone: 'warn',
    hint: 'Rows that ship with another verb, or with an observable replaced by its Indicator.' },
  { kind: 'merged',  title: 'Merged', tone: 'info',
    hint: 'Rows that resolved to an object or an edge that already existed (duplicates, aliases).' },
  { kind: 'removed', title: 'Removed', tone: 'no',
    hint: 'Objects and edges that do not ship: the Stage 4b alias merge absorbed them, OpenCTI’s parser refuses a detection rule quoted in the report, or, on an enrich job, they matched or left the analyst’s STIX bundle.' },
]

function diffReason(d: DiffItem, labelOf: (id: string) => string): string {
  if (d.reason === 'added_since_build') return 'added or restored after the build'
  if (d.reason === 'removed_since_build') return 'rejected or deleted after the build — still in the stored bundle'
  if (d.reason === 'dates_changed_since_build') return 'its dates changed after the build'
  if (d.reason === 'merged_into_edge') return 'same edge as another row or a Stage 4 edge'
  if (d.kind === 'changed' && d.ledgerRel) {
    const changes = normalizeLedgerRel(d.ledgerRel)?.changes ?? []
    return changes.map(c => describeChange(c, labelOf)).join(' · ')
  }
  if (d.subject === 'entity' || d.subject === 'object') return entityReason(d.reason)
  return relationshipReason(d.reason)
}

export function DiffPanel({
  diff, onClose, onPickNode, onPickEdge, labelOf,
}: {
  diff: DiffItem[]
  onClose: () => void
  onPickNode: (id: string) => void
  onPickEdge: (id: string) => void
  labelOf: (id: string) => string
}) {
  const [open, setOpen] = useState<Set<DiffKind>>(() => new Set(['stale', 'dropped', 'changed']))
  const groups = useMemo(() => DIFF_GROUPS.map(g => ({ ...g, items: diff.filter(d => d.kind === g.kind) }))
    .filter(g => g.items.length > 0), [diff])
  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <PanelHeader
        kicker={<span style={{ fontSize: 10, color: 'var(--ink-3)' }}>Review rows → bundle</span>}
        title="What Stage 4 changed"
        onClose={onClose}
      />
      <div style={{ flex: 1, overflowY: 'auto', padding: '10px 12px' }}>
        {groups.length === 0 && (
          <p style={{ fontSize: 11.5, color: 'var(--ink-3)', margin: '12px 4px' }}>
            Every review row ships as drawn: nothing was dropped, rewritten or merged.
          </p>
        )}
        {groups.map(g => {
          const isOpen = open.has(g.kind)
          return (
            <section key={g.kind} style={{ marginBottom: 10 }}>
              <button
                onClick={() => setOpen(prev => { const n = new Set(prev); if (n.has(g.kind)) n.delete(g.kind); else n.add(g.kind); return n })}
                aria-expanded={isOpen}
                style={{ display: 'flex', alignItems: 'center', gap: 6, width: '100%', border: 'none', background: 'none',
                         cursor: 'pointer', padding: '4px 4px', textAlign: 'left' }}>
                <span style={{ width: 8, height: 8, borderRadius: 2, flexShrink: 0,
                               background: g.tone === 'info' ? 'var(--frost)' : `var(--${g.tone})` }} />
                <span style={{ flex: 1, fontSize: 12, fontWeight: 600, color: 'var(--ink)' }}>{g.title}</span>
                <span style={{ fontSize: 10.5, color: 'var(--ink-4)', ...MONO }}>{g.items.length}</span>
              </button>
              {isOpen && (
                <>
                  <div style={{ fontSize: 10.5, color: 'var(--ink-4)', margin: '0 4px 6px 18px' }}>{g.hint}</div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
                    {g.items.map((d, i) => {
                      const target = d.edgeId ?? d.nodeId
                      return (
                        <button key={i} disabled={!target}
                          onClick={() => d.edgeId ? onPickEdge(d.edgeId) : d.nodeId && onPickNode(d.nodeId)}
                          style={{ textAlign: 'left', border: 'none', borderRadius: 6, padding: '5px 8px',
                                   background: 'var(--bg-soft)', cursor: target ? 'pointer' : 'default' }}>
                          <div style={{ fontSize: 11, color: 'var(--ink)', wordBreak: 'break-word' }}>
                            {d.subject === 'object' ? labelOf(d.title) : d.title}
                          </div>
                          <div style={{ fontSize: 10.5, color: 'var(--ink-3)', lineHeight: 1.4 }}>{diffReason(d, labelOf)}</div>
                          {d.error && (
                            <div style={{ fontSize: 10, color: 'var(--ink-4)', marginTop: 2, ...MONO }}>{d.error}</div>
                          )}
                        </button>
                      )
                    })}
                  </div>
                </>
              )}
            </section>
          )
        })}
      </div>
    </div>
  )
}

// ── Right panel: one review row, and what the bundle made of it ──────────────

export function ReviewEdgeDetail({
  edge, fate, hasLedger, byId, onClose, onPick, onShowInBundle, labelOf,
}: {
  edge: GraphEdge
  fate: LedgerRelationship | undefined
  hasLedger: boolean
  byId: Map<string, GraphNode>
  onClose: () => void
  onPick: (nodeId: string) => void
  onShowInBundle: (stixId: string) => void
  labelOf: (id: string) => string
}) {
  const src = byId.get(edge.source), tgt = byId.get(edge.target)
  const status = edge.accepted === false ? 'rejected' : edge.accepted === null ? 'pending' : 'accepted'
  const endpoint = (n: GraphNode | undefined) => n && (
    <button onClick={() => onPick(n.id)}
      style={{ display: 'inline-flex', alignItems: 'center', gap: 4, padding: '2px 7px', borderRadius: 4, border: 'none',
               cursor: 'pointer', background: typeSoft(n.type), color: typeInk(n.type), fontSize: 11, fontWeight: 500 }}>
      <span style={{ width: 6, height: 6, borderRadius: '50%', background: typeDot(n.type) }} />
      {n.name}
    </button>
  )
  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <PanelHeader
        kicker={<span style={{ fontSize: 10, color: 'var(--ink-3)' }}>Review row · {status}</span>}
        title={<span style={{ ...MONO, fontSize: 14 }}>{safeText(edge.rel)}</span>}
        onClose={onClose}
      />
      <div style={{ flex: 1, overflowY: 'auto', padding: '12px 16px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 12 }}>
          {endpoint(src)} <ArrowRight size={12} style={{ color: 'var(--ink-4)' }} /> {endpoint(tgt)}
        </div>
        <div style={HEAD}>In the bundle</div>
        {!hasLedger ? (
          <Note tone="info">The stored bundle predates provenance tracking — rebuild it to see what it does with this row.</Note>
        ) : edge.accepted === false ? (
          <Note tone="info">Rejected: not sent to the bundle.</Note>
        ) : !fate ? (
          <Note tone="warn">Added or restored after the bundle was built — the next rebuild includes it.</Note>
        ) : fate.outcome === 'dropped' ? (
          <Note tone="no"><b>Not in the bundle</b>: {relationshipReason(fate.reason)}.</Note>
        ) : (() => {
          const norm = normalizeLedgerRel(fate)
          const safeFate = norm ?? fate
          const changes = norm?.changes ?? asObjectArray<LedgerRelationship['changes'][number]>(fate.changes)
          const finalType = typeof safeFate.final_type === 'string' ? safeFate.final_type : safeText(safeFate.final_type)
          const srcRef = typeof safeFate.source_ref === 'string' ? safeFate.source_ref : undefined
          const tgtRef = typeof safeFate.target_ref === 'string' ? safeFate.target_ref : undefined
          return (
            <>
              <Note tone={changes.length ? 'warn' : 'ok'}>
                {safeFate.outcome === 'merged' ? 'Merged into an edge that already exists' : 'Ships'} as{' '}
                <span style={MONO}>{finalType}</span>
                {srcRef && tgtRef && <> — {labelOf(srcRef)} → {labelOf(tgtRef)}</>}
                {changes.map((c, i) => <div key={i} style={{ marginTop: 4 }}>{describeChange(c, labelOf)}</div>)}
              </Note>
              {typeof safeFate.stix_id === 'string' && safeFate.stix_id && (
                <button onClick={() => onShowInBundle(safeFate.stix_id!)} className="btn-ghost" style={{ fontSize: 11 }}>
                  Show it in the bundle view
                </button>
              )}
            </>
          )
        })()}
        {typeof edge.evidence === 'string' && edge.evidence && (
          <div style={{ marginTop: 14 }}>
            <div style={HEAD}>Quoted evidence</div>
            <blockquote style={{ margin: 0, fontSize: 11.5, color: 'var(--ink-2)', lineHeight: 1.5,
                                 borderLeft: '2px solid var(--rule)', paddingLeft: 8, ...SERIF }}>
              {edge.evidence}
            </blockquote>
          </div>
        )}
      </div>
    </div>
  )
}

/** A review row's fate in the stored bundle, for the review graph's lists. */
export function FateChip({ fate, hasLedger, rejected, labelOf }: {
  fate: LedgerRelationship | undefined
  hasLedger: boolean
  rejected?: boolean
  labelOf: (id: string) => string
}) {
  if (!hasLedger || rejected) return null
  let text: string, tone: string, title: string
  const norm = fate ? normalizeLedgerRel(fate) : null
  const safeFate = norm ?? fate
  const changes = norm ? norm.changes : (fate ? asObjectArray<LedgerRelationship['changes'][number]>(fate.changes) : [])
  if (!safeFate) {
    text = 'not built yet'; tone = 'var(--warn)'
    title = 'Added or restored after the bundle was built — the next rebuild includes it.'
  } else if (safeFate.outcome === 'dropped') {
    text = 'not in bundle'; tone = 'var(--no)'; title = relationshipReason(safeFate.reason)
  } else if (changes.length > 0) {
    text = `ships as ${safeText(safeFate.final_type)}`; tone = 'var(--warn)'
    title = changes.map(c => describeChange(c, labelOf)).join('\n')
  } else if (safeFate.outcome === 'merged') {
    text = 'merged'; tone = 'var(--frost)'; title = 'Same edge as another row or a Stage 4 edge'
  } else {
    text = 'in bundle'; tone = 'var(--ok)'; title = 'Ships as drawn'
  }
  return (
    <span title={title} style={{
      fontSize: 9, color: tone, ...MONO, border: `1px solid color-mix(in oklab, ${tone} 35%, transparent)`,
      borderRadius: 4, padding: '0 4px', whiteSpace: 'nowrap', flexShrink: 0,
    }}>{text}</span>
  )
}

/** Label for any STIX id: the drawn node's name, else the object's own, else the one
 *  the ledger gives (the review view does not fetch the bundle, #1405). */
export function makeLabelOf(byId: Map<string, GraphNode>, objects: StixObject[], ledger?: BundleLedger | null) {
  const inLedger = new Map<string, string>()
  for (const e of asObjectArray<LedgerEntity>(ledger?.entities)) {
    if (typeof e.stix_id === 'string') inLedger.set(e.stix_id, safeText(e.stix_name ?? e.value))
  }
  // An Indicator has no row of its own: it goes by the observable it stands for.
  for (const r of asObjectArray<LedgerRelationship>(ledger?.relationships)) {
    for (const c of asObjectArray<LedgerRelationship['changes'][number]>(r.changes)) {
      const name = c.kind === 'reroute' ? inLedger.get(safeText(c.from)) : undefined
      if (name && !inLedger.has(safeText(c.to))) inLedger.set(safeText(c.to), name)
    }
  }
  const byStix = new Map<string, StixObject>()
  for (const o of asArray(objects)) {
    if (isStixObject(o)) byStix.set(o.id, o)
  }
  return (id: string) => {
    if (typeof id !== 'string') return safeText(id)
    const n = byId.get(id)
    if (n) return n.name
    const o = byStix.get(id)
    if (!o) return inLedger.get(id) ?? id
    if (o.type === 'relationship') {
      const srcRef = typeof o.source_ref === 'string' ? o.source_ref : ''
      const tgtRef = typeof o.target_ref === 'string' ? o.target_ref : ''
      const relType = typeof o.relationship_type === 'string' ? o.relationship_type : ''
      const s = srcRef ? byStix.get(srcRef) : undefined
      const t = tgtRef ? byStix.get(tgtRef) : undefined
      return `${s ? stixLabel(s) : srcRef} ${relType} ${t ? stixLabel(t) : tgtRef}`
    }
    return stixLabel(o)
  }
}
