/**
 * Graph.tsx — native d3-force STIX relationship graph, in two views.
 *
 * Bundle view (default, ADR-0061): the STIX bundle as it ships, each link
 * classified by why it exists (a report row, Stage 4 mapping, a policy pin,
 * ATT&CK, inference), plus every review row the bundle does NOT ship as
 * drawn — dropped rows as hollow/dashed ghosts, rewritten ones in amber, and
 * the full list under "Differences".  Built from the stored bundle and the
 * ledger Stage 4 wrote beside it.
 *
 * Review view: fetchEntities + fetchRelationships — the rows the analyst
 * edits.  Relationships reference entities by VALUE (source_value /
 * target_value), not by id: we build a value→entityId map and skip edges whose
 * endpoints don't resolve.  With a ledger, each row also says what the bundle
 * made of it.
 *
 * Link edits in either view schedule a quick bundle rebuild.
 */

import { useState, useMemo, useRef, useCallback, useEffect } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import {
  ArrowLeft, Download, Eye, Link2, X, Search, RotateCcw,
  Maximize2, Tag, Network, AlignCenter, CircleDot, Check, Trash2,
  Plus, ChevronLeft, GitCompare, GitMerge, RefreshCw, ClipboardCheck, Scissors,
} from 'lucide-react'

import {
  fetchJob, fetchEntities, fetchRelationships, fetchBundle, fetchBundleLedger, fetchBundleLint,
  fetchBundleStatus, createRelationship, updateRelationship, deleteRelationship,
  createEntity, req, BundleRefusedError, errorDetail,
} from '../api/client'
import { downloadBundle } from '../stix/downloadBundle'
import { useDebouncedFinalize } from '../stix/useDebouncedFinalize'
import { isImported, type Entity, type LedgerRelationship } from '../types'
import { typeDot, typeSoft, typeInk, typeLabel, REL_TYPES, suggestRelType, confPct, TYPE_GROUPS, verbsForPair } from '../components/review/tokens'
import GraphCanvas, { type GraphCanvasHandle } from '../components/graph/GraphCanvas'
import { type GraphNode, type GraphEdge, type EdgeKind, getTier } from '../components/graph/graphLayout'
import { buildGraphData, filterEntities, filterRelations, findSharedValues, isRecord, normalizeLedger, safeText, type GraphData } from '../components/graph/buildGraphData'
import { buildBundleGraph } from '../components/graph/buildBundleGraph'
import {
  BaselineLegend, BundleMeta, BundleNodeDetail, DiffPanel, EdgeDetail, FateChip, ProvenanceLegend,
  ReviewEdgeDetail, makeLabelOf,
} from '../components/graph/BundlePanels'
import { BaselinePanel } from '../components/graph/BaselinePanel'
import { BundleLintPanel } from '../components/graph/BundleLintPanel'
import { useCanWrite } from '../context/AuthContext'

// ── Deduped relationship-type list for <select> ───────────────────────────────

// ── Mono font shorthand ───────────────────────────────────────────────────────
const MONO: React.CSSProperties = { fontFamily: "'JetBrains Mono', ui-monospace, monospace" }
const SERIF: React.CSSProperties = { fontFamily: "'Source Serif 4', Georgia, serif" }

// ─────────────────────────────────────────────────────────────────────────────
// Sub-components
// ─────────────────────────────────────────────────────────────────────────────

// ── Search ────────────────────────────────────────────────────────────────────

function GraphSearch({ nodes, onPick }: { nodes: GraphNode[]; onPick: (id: string) => void }) {
  const [q, setQ]       = useState('')
  const [open, setOpen] = useState(false)
  // #1251: values shared by several nodes — their by-value links land on one
  // of them (last writer wins), so the homonyms are flagged in the results.
  const sharedByValue = useMemo(() => findSharedValues(nodes), [nodes])
  const results = useMemo(() => {
    if (!q.trim()) return []
    const s = q.toLowerCase()
    return nodes
      .filter(n => n.name.toLowerCase().includes(s) || typeLabel(n.type).toLowerCase().includes(s))
      .slice(0, 8)
  }, [q, nodes])

  return (
    <div style={{ position: 'relative' }}>
      <div className="field-ring" style={{
        display: 'flex', alignItems: 'center', gap: 6,
        background: 'var(--bg-soft)', border: '1px solid var(--rule)',
        borderRadius: 7, padding: '5px 8px',
      }}>
        <Search size={12} style={{ color: 'var(--ink-4)', flexShrink: 0 }} />
        <input
          value={q}
          onChange={e => { setQ(e.target.value); setOpen(true) }}
          onFocus={() => setOpen(true)}
          onBlur={() => setTimeout(() => setOpen(false), 150)}
          placeholder="Search nodes…"
          style={{
            flex: 1, border: 'none', background: 'transparent',
            fontSize: 11, color: 'var(--ink)', outline: 'none',
            fontFamily: 'inherit',
          }}
        />
        {q && (
          <button onClick={() => setQ('')}
            style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--ink-4)', padding: 0, display: 'flex' }}>
            <X size={11} />
          </button>
        )}
      </div>
      {open && results.length > 0 && (
        <div style={{
          position: 'absolute', top: '100%', left: 0, right: 0, zIndex: 40,
          background: 'var(--bg-elev)', border: '1px solid var(--rule)',
          borderRadius: 8, marginTop: 3, boxShadow: 'var(--shadow-pop)',
          overflow: 'hidden',
        }}>
          {results.map(n => {
            // #1251: homonym flag when another node shares this value.
            const twins = sharedByValue.get(n.name.trim().toLowerCase())?.filter(t => t.id !== n.id) ?? []
            return (
              <button key={n.id} onMouseDown={() => { onPick(n.id); setQ(''); setOpen(false) }}
                style={{
                  width: '100%', display: 'flex', alignItems: 'center', gap: 7,
                  padding: '6px 10px', border: 'none', background: 'none',
                  cursor: 'pointer', textAlign: 'left', fontSize: 12,
                }}
                onMouseEnter={e => (e.currentTarget.style.background = 'var(--bg-soft)')}
                onMouseLeave={e => (e.currentTarget.style.background = 'transparent')}
              >
                <span style={{ width: 8, height: 8, borderRadius: '50%', background: typeDot(n.type), flexShrink: 0 }} />
                <span style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'var(--ink)' }}>{n.name}</span>
                {twins.length > 0 && (
                  <span role="status" title={`This value is also held by: ${twins.map(t => typeLabel(t.type)).join(', ')} — links by value attach to one of these nodes`}
                    style={{ fontSize: 9, color: 'var(--warn)', flexShrink: 0 }}>
                    ⚠ {twins.length} homonym{twins.length > 1 ? 's' : ''}
                  </span>
                )}
                <span style={{ fontSize: 10, color: 'var(--ink-4)', ...MONO }}>{typeLabel(n.type)}</span>
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}

// ── Type Legend ───────────────────────────────────────────────────────────────

function TypeLegend({
  typeCounts, hiddenTypes, onToggle, onSolo, onReset,
}: {
  typeCounts: Record<string, number>
  hiddenTypes: Set<string>
  onToggle: (t: string) => void
  onSolo: (t: string) => void
  onReset: () => void
}) {
  const types = Object.keys(typeCounts)
    .sort((a, b) => getTier(a) - getTier(b) || typeCounts[b] - typeCounts[a])

  return (
    <div>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6 }}>
        <span style={{ fontSize: 10, fontWeight: 600, letterSpacing: '0.1em', textTransform: 'uppercase', color: 'var(--ink-3)' }}>
          Types
        </span>
        {hiddenTypes.size > 0 && (
          <button onClick={onReset}
            style={{ fontSize: 10, color: 'var(--accent)', background: 'none', border: 'none', cursor: 'pointer', padding: 0 }}>
            Reset
          </button>
        )}
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
        {types.map(t => {
          const on  = !hiddenTypes.has(t)
          const dot = typeDot(t)
          return (
            <button
              key={t}
              onClick={() => onToggle(t)}
              onDoubleClick={() => onSolo(t)}
              title="Click to toggle · double-click to solo"
              style={{
                display: 'flex', alignItems: 'center', gap: 6,
                padding: '3px 5px', borderRadius: 5,
                border: 'none', background: 'none', cursor: 'pointer',
                opacity: on ? 1 : 0.35, textAlign: 'left', width: '100%',
                transition: 'opacity .12s',
              }}
              onMouseEnter={e => (e.currentTarget.style.background = 'var(--bg-soft)')}
              onMouseLeave={e => (e.currentTarget.style.background = 'transparent')}
            >
              <span style={{ width: 7, height: 7, borderRadius: '50%', background: dot, flexShrink: 0 }} />
              <span style={{ flex: 1, fontSize: 11, color: 'var(--ink-2)' }}>{typeLabel(t)}</span>
              <span style={{ fontSize: 10, color: 'var(--ink-4)', ...MONO }}>{typeCounts[t]}</span>
            </button>
          )
        })}
      </div>
    </div>
  )
}

// ── Confidence bar ────────────────────────────────────────────────────────────

function ConfBar({ value }: { value: number }) {
  const pct  = confPct(value)
  const tone = pct >= 85 ? 'var(--ok)' : pct >= 65 ? 'var(--warn)' : 'var(--no)'
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
      <span style={{
        display: 'inline-block', width: 44, height: 4, borderRadius: 2,
        background: 'var(--rule-soft)', overflow: 'hidden', flexShrink: 0,
      }}>
        <span style={{ display: 'block', width: `${pct}%`, height: '100%', background: tone, borderRadius: 2 }} />
      </span>
      <span style={{ fontSize: 10, color: tone, ...MONO }}>{pct}</span>
    </span>
  )
}

// ── Detail Panel ──────────────────────────────────────────────────────────────

function DetailPanel({
  node, edges, byId, onClose, onPick, onPickEdge, fate, labelOf, canEdit, onMerge, onSplit, sharedValues,
}: {
  node: GraphNode
  edges: GraphEdge[]
  byId: Map<string, GraphNode>
  onClose: () => void
  onPick: (id: string) => void
  onPickEdge: (id: string) => void
  /** What the stored bundle did with each row (absent without a ledger). */
  fate?: Map<string, LedgerRelationship>
  labelOf: (id: string) => string
  /** #704: an analyst (not a reader) gets the merge/split operations on the node. */
  canEdit?: boolean
  onMerge?: (id: string) => void
  onSplit?: (id: string) => void
  /** #1251: value key → nodes sharing it, when several do (homonyms). */
  sharedValues?: Map<string, GraphNode[]>
}) {
  const incident = edges.filter(e => e.source === node.id || e.target === node.id)
  // #1251: another visible node holds the same value — links resolve by value
  // (last writer wins), so this node may look orphaned through no fault of its own.
  const twins = sharedValues?.get(valKey(node.name))?.filter(n => n.id !== node.id) ?? []

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      {/* Header */}
      <div style={{
        padding: '14px 16px 12px', borderBottom: '1px solid var(--rule)',
        flexShrink: 0,
      }}>
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, marginBottom: 4 }}>
          <span style={{ width: 12, height: 12, borderRadius: '50%', background: typeDot(node.type), flexShrink: 0, marginTop: 2 }} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ fontSize: 10, fontWeight: 600, color: typeInk(node.type), background: typeSoft(node.type), display: 'inline-block', padding: '1px 6px', borderRadius: 4, marginBottom: 4 }}>
              {typeLabel(node.type)}
            </div>
            <div style={{ fontSize: 15, fontWeight: 600, color: 'var(--ink)', lineHeight: 1.3, wordBreak: 'break-word', ...SERIF }}>
              {safeText(node.name)}
            </div>
          </div>
          <button onClick={onClose}
            style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--ink-4)', display: 'flex', flexShrink: 0, padding: 2 }}>
            <X size={14} />
          </button>
        </div>
        {typeof node.mitre_id === 'string' && node.mitre_id && (
          <div style={{ fontSize: 10, color: 'var(--ink-3)', ...MONO }}>{node.mitre_id}</div>
        )}
        {twins.length > 0 && (
          <div role="status" style={{
            fontSize: 10, color: 'var(--warn)', marginTop: 6,
            background: 'color-mix(in oklab, var(--warn) 10%, transparent)',
            borderRadius: 5, padding: '4px 7px',
          }}>
            ⚠ “{safeText(node.name)}” is also the value of{' '}
            {twins.map(t => `${typeLabel(t.type)} “${safeText(t.name)}”`).join(', ')} — relationships resolve by value
            and attach to one of these nodes ({twins.length + 1} sharing “{safeText(node.name)}”).
          </div>
        )}
      </div>

      {/* Scrollable body */}
      <div style={{ flex: 1, overflowY: 'auto', padding: '12px 16px' }}>
        {/* Properties */}
        <div style={{ marginBottom: 14 }}>
          <div style={{ fontSize: 10, fontWeight: 600, letterSpacing: '0.1em', textTransform: 'uppercase', color: 'var(--ink-3)', marginBottom: 7 }}>
            Properties
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            {(([
              ['Value',      safeText(node.name)],
              ['Confidence', ''],
              ['Source',     safeText(node.source)],
              ...(typeof node.context === 'string' && node.context ? [['Context', node.context]] : []),
            ] as [string, string][])).map(([k, v]) => (
              <div key={k} style={{ display: 'flex', gap: 8, fontSize: 11 }}>
                <dt style={{ color: 'var(--ink-4)', flexShrink: 0, width: 72, paddingTop: 1 }}>{k}</dt>
                <dd style={{ margin: 0, color: 'var(--ink)', wordBreak: 'break-word', flex: 1 }}>
                  {k === 'Confidence' ? <ConfBar value={node.confidence} /> : v}
                </dd>
              </div>
            ))}
          </div>
        </div>

        {/* Graph operations (#704): merge this node into another, or split it */}
        {canEdit && (onMerge || onSplit) && (
          <div style={{ marginBottom: 14 }}>
            <div style={{ fontSize: 10, fontWeight: 600, letterSpacing: '0.1em', textTransform: 'uppercase', color: 'var(--ink-3)', marginBottom: 7 }}>
              Graph operations
            </div>
            <div style={{ display: 'flex', gap: 6 }}>
              {onMerge && (
                <button onClick={() => onMerge(node.id)} className="btn-ghost"
                  title="Absorb this entity into another one: its links are rewired"
                  style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 11, padding: '4px 9px' }}>
                  <GitMerge size={11} /> Merge into…
                </button>
              )}
              {onSplit && (
                <button onClick={() => onSplit(node.id)} className="btn-ghost"
                  title="Move some of this entity's links to a new entity"
                  style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: 11, padding: '4px 9px' }}>
                  <Scissors size={11} /> Split…
                </button>
              )}
            </div>
          </div>
        )}

        {/* Relationships */}
        <div>
          <div style={{ fontSize: 10, fontWeight: 600, letterSpacing: '0.1em', textTransform: 'uppercase', color: 'var(--ink-3)', marginBottom: 7 }}>
            Relationships · {incident.length}
          </div>
          {incident.length === 0 && (
            <p style={{ fontSize: 11, color: 'var(--ink-4)', margin: 0 }}>No relationships</p>
          )}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
            {incident.map(e => {
              const out   = e.source === node.id
              const other = byId.get(out ? e.target : e.source)
              if (!other) return null
              return (
                <button key={e.id} onClick={() => onPickEdge(e.id)}
                  onDoubleClick={() => onPick(other.id)}
                  title="Click: this link · double-click: go to the other end"
                  style={{
                    display: 'flex', alignItems: 'center', gap: 6,
                    padding: '5px 7px', borderRadius: 6, border: 'none',
                    background: 'var(--bg-soft)', cursor: 'pointer', textAlign: 'left',
                    fontSize: 11,
                  }}
                  onMouseEnter={ev => (ev.currentTarget.style.background = 'var(--bg)')}
                  onMouseLeave={ev => (ev.currentTarget.style.background = 'var(--bg-soft)')}
                >
                  <span style={{ color: out ? 'var(--accent)' : 'var(--ink-3)', flexShrink: 0, fontSize: 13 }}>
                    {out ? '→' : '←'}
                  </span>
                  <span style={{ color: 'var(--ink-3)', flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', ...MONO, fontSize: 10 }}>
                    {e.rel}
                  </span>
                  <span style={{ width: 7, height: 7, borderRadius: '50%', background: typeDot(other.type), flexShrink: 0 }} />
                  <span style={{ color: 'var(--ink)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 100 }}>
                    {other.name}
                  </span>
                  {e.accepted === null && (
                    <span style={{ fontSize: 9, color: 'var(--warn)', ...MONO, flexShrink: 0 }}>pending</span>
                  )}
                  <FateChip fate={fate?.get(e.id)} hasLedger={!!fate} rejected={e.accepted === false} labelOf={labelOf} />
                </button>
              )
            })}
          </div>
        </div>
      </div>
    </div>
  )
}

// ── Relationship Editor ───────────────────────────────────────────────────────

export function RelEditor({
  nodes, edges, byId, fate, imported, deleteError, relError, labelOf, onClose, onPick,
  onAccept, onReject, onReset, onDelete, onCreate, onAddEntity, creating, deleting = false,
}: {
  jobId: string
  nodes: GraphNode[]
  edges: GraphEdge[]
  byId: Map<string, GraphNode>
  fate?: Map<string, LedgerRelationship>
  /** Rows the analyst's STIX bundle supplied: the server refuses to delete them (ADR-0090). */
  imported: Set<string>
  deleteError: string | null
  /** The server's reason for a refused accept, reject, reset or new link (#811). */
  relError: string | null
  labelOf: (id: string) => string
  onClose: () => void
  onPick: (id: string) => void
  onAccept: (id: string) => void
  onReject: (id: string) => void
  onReset:  (id: string) => void
  onDelete: (id: string) => void
  /** Resolves true once the link is saved, false when it was refused. */
  onCreate: (srcValue: string, tgtValue: string, rel: string, evidence: string) => Promise<boolean>
  onAddEntity: (value: string, type: string) => Promise<void>
  /** A new link is being saved: Add is off until it is, so a second click sends nothing. */
  creating: boolean
  /** A delete is in flight: Delete is off until it is, so a second click sends nothing (#1644). */
  deleting?: boolean
}) {
  const [filter, setFilter] = useState('')
  const [adding, setAdding] = useState(false)

  const pending = edges.filter(e => e.accepted === null).length
  const shown   = edges.filter(e => {
    if (!filter.trim()) return true
    const s = filter.toLowerCase()
    return (byId.get(e.source)?.name ?? '').toLowerCase().includes(s)
        || (byId.get(e.target)?.name ?? '').toLowerCase().includes(s)
        || e.rel.includes(s)
  })

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      {/* Header */}
      <div style={{ padding: '13px 16px 10px', borderBottom: '1px solid var(--rule)', flexShrink: 0 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Link2 size={14} style={{ color: 'var(--accent)', flexShrink: 0 }} />
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--ink)' }}>Edit relationships</div>
            <div style={{ fontSize: 10, color: 'var(--ink-3)', ...MONO }}>
              {edges.length} links · {pending} pending
            </div>
          </div>
          <button onClick={onClose}
            style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--ink-4)', display: 'flex', padding: 2 }}>
            <X size={14} />
          </button>
        </div>
      </div>

      {/* Toolbar */}
      <div style={{
        padding: '8px 12px', borderBottom: '1px solid var(--rule-soft)',
        display: 'flex', gap: 6, alignItems: 'center', flexShrink: 0,
      }}>
        <div className="field-ring" style={{
          display: 'flex', alignItems: 'center', gap: 5, flex: 1,
          background: 'var(--bg-soft)', border: '1px solid var(--rule)',
          borderRadius: 6, padding: '4px 8px',
        }}>
          <Search size={11} style={{ color: 'var(--ink-4)' }} />
          <input value={filter} onChange={e => setFilter(e.target.value)}
            placeholder="Filter links…"
            style={{ flex: 1, border: 'none', background: 'transparent', fontSize: 11, color: 'var(--ink)', outline: 'none', fontFamily: 'inherit' }}
          />
        </div>
        <button onClick={() => setAdding(a => !a)} className="btn-primary"
          style={{ fontSize: 11, padding: '4px 9px', gap: 4, display: 'flex', alignItems: 'center' }}>
          <Plus size={11} /> New
        </button>
      </div>

      {/* Add form */}
      {adding && (
        <AddRelForm
          nodes={nodes}
          byId={byId}
          onAddEntity={onAddEntity}
          onCreate={async (sv, tv, rel, ev) => { if (await onCreate(sv, tv, rel, ev)) setAdding(false) }}
          onCancel={() => setAdding(false)}
          creating={creating}
        />
      )}

      {/* List */}
      <div style={{ flex: 1, overflowY: 'auto', padding: '8px 10px' }}>
        {deleteError && (
          <p role="alert" style={{ fontSize: 11, color: 'var(--no)', margin: '0 0 8px' }}>
            Not deleted: {deleteError}
          </p>
        )}
        {relError && (
          <p role="alert" style={{ fontSize: 11, color: 'var(--no)', margin: '0 0 8px' }}>
            Not saved: {relError}
          </p>
        )}
        {shown.length === 0 && (
          <p style={{ fontSize: 11, color: 'var(--ink-4)', textAlign: 'center', padding: '24px 0' }}>
            No relationships
          </p>
        )}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          {shown.map(e => {
            const src  = byId.get(e.source)
            const tgt  = byId.get(e.target)
            if (!src || !tgt) return null
            const pend = e.accepted === null
            const rej  = e.accepted === false
            const fromBundle = imported.has(e.id)
            return (
              <div key={e.id} style={{
                background: pend ? 'color-mix(in oklab, var(--warn) 6%, var(--bg-elev))' : 'var(--bg-elev)',
                border: `1px solid ${pend ? 'color-mix(in oklab, var(--warn) 30%, var(--rule))' : rej ? 'color-mix(in oklab, var(--no) 30%, var(--rule))' : 'var(--rule)'}`,
                borderRadius: 8, padding: '8px 10px',
                opacity: rej ? 0.5 : 1,
              }}>
                {/* Endpoints + type */}
                <div style={{ display: 'flex', alignItems: 'center', gap: 5, marginBottom: 6, flexWrap: 'wrap' }}>
                  <button onClick={() => onPick(e.source)}
                    style={{ display: 'flex', alignItems: 'center', gap: 4, padding: '2px 7px', borderRadius: 4, border: 'none', cursor: 'pointer', background: typeSoft(src.type), color: typeInk(src.type), fontSize: 10.5, fontWeight: 500 }}>
                    <span style={{ width: 6, height: 6, borderRadius: '50%', background: typeDot(src.type) }} />
                    {src.name.length > 18 ? src.name.slice(0, 16) + '…' : src.name}
                  </button>
                  <span style={{ fontSize: 10, color: 'var(--ink-4)', ...MONO, flex: 1, textAlign: 'center' }}>{e.rel}</span>
                  <button onClick={() => onPick(e.target)}
                    style={{ display: 'flex', alignItems: 'center', gap: 4, padding: '2px 7px', borderRadius: 4, border: 'none', cursor: 'pointer', background: typeSoft(tgt.type), color: typeInk(tgt.type), fontSize: 10.5, fontWeight: 500 }}>
                    <span style={{ width: 6, height: 6, borderRadius: '50%', background: typeDot(tgt.type) }} />
                    {tgt.name.length > 18 ? tgt.name.slice(0, 16) + '…' : tgt.name}
                  </button>
                </div>
                {/* Footer: confidence, fate in the bundle, actions */}
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                  <ConfBar value={e.confidence} />
                  <FateChip fate={fate?.get(e.id)} hasLedger={!!fate} rejected={rej} labelOf={labelOf} />
                  <span style={{ flex: 1 }} />
                  <div style={{ display: 'flex', gap: 3 }}>
                    {pend && (
                      <>
                        <button onClick={() => onAccept(e.id)} title="Accept"
                          style={{ width: 24, height: 24, display: 'flex', alignItems: 'center', justifyContent: 'center', borderRadius: 5, border: 'none', cursor: 'pointer', background: 'color-mix(in oklab, var(--ok) 14%, var(--bg-soft))', color: 'var(--ok)' }}>
                          <Check size={11} />
                        </button>
                      </>
                    )}
                    {rej && (
                      <button onClick={() => onReset(e.id)} title="Restore"
                        style={{ width: 24, height: 24, display: 'flex', alignItems: 'center', justifyContent: 'center', borderRadius: 5, border: 'none', cursor: 'pointer', background: 'var(--bg-soft)', color: 'var(--ink-3)' }}>
                        <RotateCcw size={11} />
                      </button>
                    )}
                    {!pend && !rej && (
                      <span style={{ fontSize: 9, color: 'var(--ok)', ...MONO, display: 'flex', alignItems: 'center', gap: 3 }}>
                        <Check size={9} /> accepted
                      </span>
                    )}
                    {/* Reject is offered on a pending or accepted row (#452); a rejected one is restored instead. */}
                    {!rej && (
                      <button onClick={() => onReject(e.id)} title="Reject"
                        style={{ width: 24, height: 24, display: 'flex', alignItems: 'center', justifyContent: 'center', borderRadius: 5, border: 'none', cursor: 'pointer', background: 'color-mix(in oklab, var(--no) 12%, var(--bg-soft))', color: 'var(--no)' }}>
                        <X size={11} />
                      </button>
                    )}
                    <button onClick={() => onDelete(e.id)} disabled={fromBundle || deleting}
                      title={fromBundle ? 'From your STIX bundle: reject it in the review instead' : 'Delete'}
                      style={{ width: 24, height: 24, display: 'flex', alignItems: 'center', justifyContent: 'center', borderRadius: 5, border: 'none', cursor: fromBundle ? 'not-allowed' : 'pointer', opacity: fromBundle ? 0.35 : 1, background: 'var(--bg-soft)', color: 'var(--no)' }}>
                      <Trash2 size={11} />
                    </button>
                  </div>
                </div>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}

// ── GraphNodePicker ───────────────────────────────────────────────────────────
// Searchable entity picker for the graph relationship editor.
// Mirrors the RcEntityPicker from RelationshipCreator (Review page) but
// operates on GraphNode[] and tracks selections by entity value + type.

function GraphNodePicker({
  label, pickedValue, pickedType, query, setQuery,
  options, onPick, onClear, onAddEntity,
}: {
  label: string
  pickedValue: string | null
  pickedType:  string | null
  query: string
  setQuery: (q: string) => void
  options: GraphNode[]
  onPick: (value: string, type: string) => void
  onClear: () => void
  onAddEntity: (value: string, type: string) => Promise<void>
}) {
  const [open,     setOpen]     = useState(false)
  const [showForm, setShowForm] = useState(false)
  const [newType,  setNewType]  = useState('malware')
  const [adding,   setAdding]   = useState(false)
  const [addError, setAddError] = useState('')

  useEffect(() => { if (!query) { setShowForm(false); setAddError('') } }, [query])

  const handleAdd = async () => {
    const val = query.trim()
    if (!val) return
    setAdding(true)
    setAddError('')
    try {
      await onAddEntity(val, newType)
      onPick(val, newType)
      setShowForm(false)
      setOpen(false)
    } catch (err) {
      setAddError(err instanceof Error ? err.message : 'Failed to create entity')
    } finally {
      setAdding(false)
    }
  }

  const inputStyle: React.CSSProperties = {
    width: '100%', fontSize: 11, padding: '5px 7px', borderRadius: 6,
    border: '1px solid var(--rule)', background: 'var(--bg-soft)',
    color: 'var(--ink)', fontFamily: 'inherit', outline: 'none', boxSizing: 'border-box',
  }

  return (
    <div style={{ position: 'relative' }}>
      <div style={{ fontSize: 10, color: 'var(--ink-4)', marginBottom: 2, fontWeight: 500 }}>
        {label}
      </div>

      {pickedValue ? (
        /* ── Selected chip ──────────────────────────────────────────────── */
        <div style={{
          display: 'flex', alignItems: 'center', gap: 6,
          padding: '5px 7px', background: 'var(--bg-soft)',
          border: '1px solid var(--rule)', borderRadius: 6, fontSize: 11,
        }}>
          <span style={{ width: 7, height: 7, borderRadius: '50%',
                         background: typeDot(pickedType ?? ''), flexShrink: 0 }} />
          <span style={{ color: 'var(--ink-3)', fontSize: 9.5, flexShrink: 0 }}>
            {typeLabel(pickedType ?? '')}
          </span>
          <span style={{ flex: 1, color: 'var(--ink)', overflow: 'hidden',
                         textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {pickedValue}
          </span>
          <button onClick={onClear}
            style={{ background: 'none', border: 'none', cursor: 'pointer',
                     color: 'var(--ink-4)', padding: 0, fontSize: 14, lineHeight: 1 }}>
            ×
          </button>
        </div>
      ) : (
        /* ── Search input + dropdown ──────────────────────────────────────── */
        <>
          <input
            value={query}
            className="field-ring"
            style={inputStyle}
            placeholder="Search entities…"
            onChange={e => { setQuery(e.target.value); setOpen(true); setShowForm(false) }}
            onFocus={() => setOpen(true)}
            onBlur={() => setTimeout(() => setOpen(false), 160)}
          />

          {/* Results list */}
          {open && options.length > 0 && (
            <div style={{
              position: 'absolute', top: 'calc(100% + 3px)', left: 0, right: 0, zIndex: 40,
              background: 'var(--bg-elev)', border: '1px solid var(--rule)',
              borderRadius: 6, boxShadow: 'var(--shadow-pop)', maxHeight: 180, overflowY: 'auto',
            }}>
              {options.map(n => (
                <button key={n.id}
                  onMouseDown={() => { onPick(n.name, n.type); setOpen(false) }}
                  style={{
                    display: 'flex', alignItems: 'center', gap: 6, width: '100%',
                    padding: '5px 9px', border: 'none', background: 'transparent',
                    cursor: 'pointer', textAlign: 'left', fontSize: 11, color: 'var(--ink)',
                  }}
                  onMouseEnter={ev => (ev.currentTarget.style.background = 'var(--accent-soft)')}
                  onMouseLeave={ev => (ev.currentTarget.style.background = 'transparent')}
                >
                  <span style={{ width: 7, height: 7, borderRadius: '50%',
                                 background: typeDot(n.type), flexShrink: 0 }} />
                  <span style={{ color: 'var(--ink-3)', fontSize: 9.5, flexShrink: 0, marginRight: 2 }}>
                    {typeLabel(n.type)}
                  </span>
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {n.name}
                  </span>
                </button>
              ))}
            </div>
          )}

          {/* No-matches → "Add new entity" */}
          {open && options.length === 0 && query.trim() && (
            <div style={{
              position: 'absolute', top: 'calc(100% + 3px)', left: 0, right: 0, zIndex: 40,
              background: 'var(--bg-elev)', border: '1px solid var(--rule)',
              borderRadius: 6, boxShadow: 'var(--shadow-pop)',
            }}>
              <button
                onMouseDown={() => { setShowForm(true); setOpen(false) }}
                style={{
                  display: 'flex', alignItems: 'center', gap: 6, width: '100%',
                  padding: '6px 9px', border: 'none', background: 'transparent',
                  cursor: 'pointer', textAlign: 'left', fontSize: 11,
                  color: 'var(--accent)', fontStyle: 'italic',
                }}
              >
                <span style={{ fontStyle: 'normal', fontSize: 13 }}>＋</span>
                Add &ldquo;{query.trim()}&rdquo; as new entity
              </button>
            </div>
          )}

          {/* Inline mini-form for type selection */}
          {showForm && (
            <div style={{
              marginTop: 4, padding: '7px 9px',
              background: 'color-mix(in oklab, var(--accent) 5%, var(--bg-soft))',
              border: '1px solid color-mix(in oklab, var(--accent) 25%, var(--rule))',
              borderRadius: 6,
            }}>
              <div style={{ fontSize: 10, color: 'var(--ink-3)', marginBottom: 5 }}>
                Type for &ldquo;{query.trim()}&rdquo;
              </div>
              <div style={{ display: 'flex', gap: 5, alignItems: 'center' }}>
                <select value={newType} onChange={e => setNewType(e.target.value)}
                  style={{ ...inputStyle, flex: 1 }}>
                  {TYPE_GROUPS.map(grp => (
                    <optgroup key={grp.label} label={grp.label}>
                      {grp.types.map(t => (
                        <option key={t} value={t}>{typeLabel(t)}</option>
                      ))}
                    </optgroup>
                  ))}
                </select>
                <button className="btn-primary" onClick={handleAdd} disabled={adding}
                  style={{ fontSize: 10, padding: '4px 9px', flexShrink: 0 }}>
                  {adding ? '…' : 'Add'}
                </button>
                <button className="btn-ghost" onClick={() => { setShowForm(false); setAddError('') }}
                  style={{ fontSize: 10, padding: '4px 7px', flexShrink: 0 }}>
                  ✕
                </button>
              </div>
              {addError && (
                <div style={{ fontSize: 10, color: 'var(--no)', marginTop: 4 }}>{addError}</div>
              )}
            </div>
          )}
        </>
      )}
    </div>
  )
}


// ── AddRelForm ────────────────────────────────────────────────────────────────
// Now uses GraphNodePicker (searchable + "Add new entity" inline) instead of
// plain <select> dropdowns.  Tracks source/target by entity VALUE string
// (matching the API's source_value/target_value fields) and by type (for
// automatic relationship type suggestion).

function AddRelForm({
  nodes, onCreate, onCancel, onAddEntity, creating,
}: {
  nodes: GraphNode[]
  byId: Map<string, GraphNode>
  onCreate: (srcValue: string, tgtValue: string, rel: string, evidence: string) => Promise<void>
  onCancel: () => void
  onAddEntity: (value: string, type: string) => Promise<void>
  creating: boolean
}) {
  const sorted = useMemo(
    () => [...nodes].sort((a, b) => getTier(a.type) - getTier(b.type)),
    [nodes],
  )

  const [srcValue, setSrcValue] = useState<string | null>(null)
  const [srcType,  setSrcType]  = useState<string | null>(null)
  const [tgtValue, setTgtValue] = useState<string | null>(null)
  const [tgtType,  setTgtType]  = useState<string | null>(null)
  const [srcQuery, setSrcQuery] = useState('')
  const [tgtQuery, setTgtQuery] = useState('')
  const [rel,      setRel]      = useState('related-to')
  const [evidence, setEvidence] = useState('')
  // Set once the analyst picks a verb: a verb they picked is not replaced (#1880, as #555)
  const verbPicked = useRef(false)

  // Auto-suggest relationship type whenever both endpoints are known; a picked verb
  // is kept while the new pair still allows it
  useEffect(() => {
    if (srcType && tgtType) {
      const { valid } = verbsForPair(srcType, tgtType)
      setRel(cur => (verbPicked.current && valid.includes(cur))
        ? cur
        : suggestRelType(srcType, tgtType))
    }
  }, [srcType, tgtType])

  const filterNodes = (q: string, excludeValue: string | null) => {
    const qq = q.toLowerCase()
    return sorted.filter(n =>
      n.name !== excludeValue &&
      (qq === '' || n.name.toLowerCase().includes(qq) || n.type.includes(qq))
    ).slice(0, 8)
  }

  const canAdd = srcValue && tgtValue && rel && srcValue !== tgtValue

  const add = () => {
    if (creating || !canAdd || !srcValue || !tgtValue) return
    void onCreate(srcValue, tgtValue, rel, evidence)
  }

  const selStyle: React.CSSProperties = {
    width: '100%', fontSize: 11, padding: '5px 7px', borderRadius: 6,
    border: '1px solid var(--rule)', background: 'var(--bg-soft)',
    color: 'var(--ink)', fontFamily: 'inherit',
  }

  return (
    <div style={{
      padding: '10px 12px', borderBottom: '1px solid var(--rule-soft)',
      background: 'color-mix(in oklab, var(--accent) 5%, var(--bg-elev))',
    }}>
      <div style={{
        fontSize: 10, fontWeight: 600, color: 'var(--ink-3)',
        letterSpacing: '0.1em', textTransform: 'uppercase', marginBottom: 8,
      }}>
        New relationship
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        <GraphNodePicker
          label="Source"
          pickedValue={srcValue}
          pickedType={srcType}
          query={srcQuery}
          setQuery={setSrcQuery}
          options={filterNodes(srcQuery, tgtValue)}
          onPick={(v, t) => { setSrcValue(v); setSrcType(t); setSrcQuery('') }}
          onClear={() => { setSrcValue(null); setSrcType(null) }}
          onAddEntity={onAddEntity}
        />
        {/* Verb select — filtered to spec-valid verbs when both types are known */}
        {(() => {
          const { valid, constrained } = srcType && tgtType
            ? verbsForPair(srcType, tgtType)
            : { valid: REL_TYPES, constrained: false }
          return (
            <select value={rel} onChange={e => { verbPicked.current = true; setRel(e.target.value) }} style={{
              ...selStyle,
              color: constrained && !valid.includes(rel) ? 'var(--warn)' : selStyle.color,
            }}>
              {/* Show only spec-valid verbs for a known pair; all verbs otherwise.
                  The current verb stays selectable even if `valid` lacks it (#1880) */}
              {Array.from(new Set([...valid, rel])).map(r => <option key={r} value={r}>{r}</option>)}
            </select>
          )
        })()}
        <GraphNodePicker
          label="Target"
          pickedValue={tgtValue}
          pickedType={tgtType}
          query={tgtQuery}
          setQuery={setTgtQuery}
          options={filterNodes(tgtQuery, srcValue)}
          onPick={(v, t) => { setTgtValue(v); setTgtType(t); setTgtQuery('') }}
          onClear={() => { setTgtValue(null); setTgtType(null) }}
          onAddEntity={onAddEntity}
        />
        <input
          value={evidence} onChange={e => setEvidence(e.target.value)}
          placeholder="Evidence text (optional)"
          style={selStyle}
        />
      </div>
      <div style={{ display: 'flex', gap: 6, marginTop: 8 }}>
        <button onClick={onCancel} className="btn-ghost"
          style={{ flex: 1, fontSize: 11, padding: '5px 0', justifyContent: 'center' }}>
          Cancel
        </button>
        <button onClick={add} disabled={!canAdd || creating} className="btn-primary"
          style={{ flex: 1, fontSize: 11, padding: '5px 0', justifyContent: 'center' }}>
          Add link
        </button>
      </div>
    </div>
  )
}

// ── Graph edition: merge / split of entities (#704, ADR-0126) ──────────────────
// The server owns the semantics (api/routes/relationships.py); these helpers only
// preview them from the already-loaded review rows, so the analyst sees what a
// merge or a split will do before confirming.  Relationships reference entities
// by VALUE, so an edge "touches" a node when one of its ends' value matches.

export interface GraphMergeResult {
  keep_id: string
  absorb_id: string
  absorbed_value: string
  rewired: string[]
  dropped_self_loops: string[]
  duplicates: string[][]
  skipped_imported: string[]
  revision: number
}

export interface GraphSplitResult {
  entity_id: string
  target_id: string
  created: boolean
  moved: string[]
  duplicates: string[][]
  revision: number
}

/** The value key the server rewires on (lower-cased, trimmed). */
const valKey = (v: string) => v.trim().toLowerCase()

export interface MergePreview {
  /** Why the merge cannot run at all (type mismatch, baseline row…): shown, confirm off. */
  conflict: string | null
  rewired: GraphEdge[]
  /** Rewired edges that would become self-loops: the server deletes and reports them. */
  selfLoops: GraphEdge[]
  /** Groups of edges sharing (source, verb, target) after the merge, left in place. */
  duplicates: GraphEdge[][]
  /** Baseline rows referencing the absorbed value, already rejected: left untouched. */
  skippedImported: GraphEdge[]
}

export function computeMergePreview(
  absorb: GraphNode,
  keep: GraphNode | null,
  edges: GraphEdge[],
  byId: Map<string, GraphNode>,
  importedRelIds: Set<string>,
  importedEntIds: Set<string>,
): MergePreview {
  const aKey = valKey(absorb.name)
  const touches = (e: GraphEdge) =>
    valKey(byId.get(e.source)?.name ?? '') === aKey || valKey(byId.get(e.target)?.name ?? '') === aKey
  const rewiredAll = edges.filter(touches)
  const skippedImported = rewiredAll.filter(e => importedRelIds.has(e.id) && e.accepted === false)
  const shippingImported = rewiredAll.filter(e => importedRelIds.has(e.id) && e.accepted !== false)
  const rewired = rewiredAll.filter(e => !importedRelIds.has(e.id))
  const kKey = keep ? valKey(keep.name) : null
  // After the rewire, an edge's ends become the kept value where they were the absorbed one.
  const endAfter = (id: string) => {
    const n = byId.get(id)
    const k = n ? valKey(n.name) : ''
    return k === aKey ? (kKey ?? k) : k
  }
  const selfLoops = rewired.filter(e => endAfter(e.source) === endAfter(e.target))
  // Duplicate groups over the rows that would ship (not rejected), after the rewire.
  const groups = new Map<string, GraphEdge[]>()
  for (const e of edges) {
    if (e.accepted === false) continue
    const key = [endAfter(e.source), e.rel.trim().toLowerCase(), endAfter(e.target)].join('\u0000')
    const arr = groups.get(key) ?? []
    arr.push(e)
    groups.set(key, arr)
  }
  const duplicates = [...groups.values()].filter(g => g.length > 1)
  let conflict: string | null = null
  if (importedEntIds.has(absorb.id)) {
    conflict = `“${absorb.name}” is a row of your STIX bundle (ADR-0090): accept or reject it, do not merge it`
  } else if (shippingImported.length > 0) {
    conflict = `${shippingImported.length} relationship(s) of your STIX bundle reference “${absorb.name}” and cannot be rewired — reject them first`
  } else if (keep && keep.type !== absorb.type) {
    conflict = `alias collision: “${keep.name}” is ${typeLabel(keep.type)} but “${absorb.name}” is ${typeLabel(absorb.type)} — edit one of them first`
  }
  return { conflict, rewired, selfLoops, duplicates, skippedImported }
}

export interface SplitPreview {
  moved: GraphEdge[]
  /** Moved edges whose both ends are the split entity: they stay self-loops on the new value. */
  selfLoops: GraphEdge[]
  duplicates: GraphEdge[][]
}

export function computeSplitPreview(
  entity: GraphNode,
  edges: GraphEdge[],
  byId: Map<string, GraphNode>,
  movedIds: Set<string>,
  newValue: string,
): SplitPreview {
  const eKey = valKey(entity.name)
  const nKey = valKey(newValue)
  const endAfter = (id: string) => {
    const n = byId.get(id)
    const k = n ? valKey(n.name) : ''
    return k === eKey ? nKey : k
  }
  const moved = edges.filter(e => movedIds.has(e.id))
  const selfLoops = moved.filter(e => endAfter(e.source) === endAfter(e.target) && endAfter(e.source) === nKey)
  const groups = new Map<string, GraphEdge[]>()
  for (const e of edges) {
    if (e.accepted === false) continue
    const inMove = movedIds.has(e.id)
    const sk = inMove ? endAfter(e.source) : valKey(byId.get(e.source)?.name ?? '')
    const tk = inMove ? endAfter(e.target) : valKey(byId.get(e.target)?.name ?? '')
    const key = [sk, e.rel.trim().toLowerCase(), tk].join('\u0000')
    const arr = groups.get(key) ?? []
    arr.push(e)
    groups.set(key, arr)
  }
  const duplicates = [...groups.values()].filter(g => g.length > 1)
  return { moved, selfLoops, duplicates }
}

export interface SplitTargetCheck {
  /** True when the server would refuse the split: the value is the entity's own,
   *  or another entity holds it with a different type (409 alias collision). */
  conflict: boolean
  /** Alert text shown when `conflict` is true. */
  message: string | null
  /** Another entity (not the split one) already holding the new value with the
   *  chosen type, rejected or not: the server attaches the moved relationships to
   *  it (created=false) instead of creating a new entity — announced, not hidden (#1251). */
  existing: Entity | null
}

/** What the server will do with a split's `newValue` (api/routes/relationships.py):
 *  among ALL the job's entities, rejected ones included (`entities`, not the drawn
 *  nodes), an existing one of the same value AND type receives the moved
 *  relationships (created=false); the value held only under other types is
 *  refused (409).  Mirrors
 *  that here so the preview says "attached to the existing entity" instead of
 *  implying a new one will be created (#1251). */
export function checkSplitTarget(
  entity: GraphNode,
  entities: Entity[],
  newValue: string,
  newType: string,
): SplitTargetCheck {
  const nKey = valKey(newValue)
  if (!nKey) return { conflict: false, message: null, existing: null }
  if (nKey === valKey(entity.name)) {
    return { conflict: true, message: `The new value must differ from “${safeText(entity.name)}”`, existing: null }
  }
  const twins = entities.filter(e => e.id !== entity.id && valKey(e.value) === nKey)
  if (twins.length === 0) return { conflict: false, message: null, existing: null }
  // A same-type holder wins over one of another type, whatever their order.
  const existing = twins.find(e => e.entity_type === newType) ?? null
  if (!existing) {
    const rejected = twins[0].accepted === false ? ' (a rejected entity)' : ''
    return {
      conflict: true,
      message: `“${newValue.trim()}” already exists as ${typeLabel(twins[0].entity_type)}${rejected}, not ${typeLabel(newType)} — the server refuses this alias collision`,
      existing: null,
    }
  }
  return { conflict: false, message: null, existing }
}

// ── MergePanel ────────────────────────────────────────────────────────────────

export function MergePanel({
  jobId, absorb, initialKeepId, nodes, edges, byId, importedRelIds, importedEntIds, revision,
  revisionError, onRetryRevision, onClose, onDone,
}: {
  jobId: string
  absorb: GraphNode
  initialKeepId: string | null
  nodes: GraphNode[]
  edges: GraphEdge[]
  byId: Map<string, GraphNode>
  importedRelIds: Set<string>
  importedEntIds: Set<string>
  /** jobs.review_revision as loaded — the CAS token of the merge request. */
  revision: number | undefined
  /** #1239: why the revision is unknown (the bundle-status request failed). */
  revisionError?: string | null
  /** #1239: reload the revision so the merge can be sent with its token. */
  onRetryRevision?: () => void
  onClose: () => void
  onDone: (result: GraphMergeResult) => void
}) {
  const [keepId, setKeepId] = useState<string | null>(initialKeepId)
  const [query, setQuery] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  // #1239: without the loaded revision there is no CAS token — the merge must not be
  // sent at all (the server would apply it without a conflict check).
  const revisionMissing = revision === undefined
  const keep = keepId ? byId.get(keepId) ?? null : null
  const preview = useMemo(
    () => computeMergePreview(absorb, keep, edges, byId, importedRelIds, importedEntIds),
    [absorb, keep, edges, byId, importedRelIds, importedEntIds],
  )
  const options = useMemo(() => {
    const q = query.trim().toLowerCase()
    return nodes
      .filter(n => n.id !== absorb.id && (!q || n.name.toLowerCase().includes(q) || n.type.includes(q)))
      .slice(0, 8)
  }, [nodes, absorb.id, query])

  const confirm = async () => {
    if (!keep || busy || preview.conflict || revisionMissing) return
    setBusy(true)
    setError(null)
    try {
      const res = await req<GraphMergeResult>(`/jobs/${encodeURIComponent(jobId)}/relationships/merge`, {
        method: 'POST',
        body: JSON.stringify({
          keep_id: keep.id,
          absorb_id: absorb.id,
          ...(revision !== undefined ? { expected_revision: revision } : {}),
        }),
      })
      onDone(res)
    } catch (err) {
      // A 409 (another session changed the rows) or a refusal is shown here, not swallowed.
      setError(errorDetail(err))
    } finally {
      setBusy(false)
    }
  }

  const inputStyle: React.CSSProperties = {
    width: '100%', fontSize: 11, padding: '5px 7px', borderRadius: 6,
    border: '1px solid var(--rule)', background: 'var(--bg-soft)',
    color: 'var(--ink)', fontFamily: 'inherit', outline: 'none', boxSizing: 'border-box',
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <div style={{ padding: '13px 16px 10px', borderBottom: '1px solid var(--rule)', flexShrink: 0 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <GitMerge size={14} style={{ color: 'var(--accent)', flexShrink: 0 }} />
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--ink)' }}>Merge entities</div>
            <div style={{ fontSize: 10, color: 'var(--ink-3)' }}>
              <span style={{ color: 'var(--ink-2)' }}>{safeText(absorb.name)}</span> is absorbed into the entity you pick
            </div>
          </div>
          <button onClick={onClose}
            style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--ink-4)', display: 'flex', padding: 2 }}>
            <X size={14} />
          </button>
        </div>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: '12px 16px' }}>
        <div style={{ fontSize: 10, color: 'var(--ink-4)', marginBottom: 2, fontWeight: 500 }}>
          Keep (surviving entity)
        </div>
        {keep ? (
          <div style={{
            display: 'flex', alignItems: 'center', gap: 6,
            padding: '5px 7px', background: 'var(--bg-soft)',
            border: '1px solid var(--rule)', borderRadius: 6, fontSize: 11,
          }}>
            <span style={{ width: 7, height: 7, borderRadius: '50%', background: typeDot(keep.type), flexShrink: 0 }} />
            <span style={{ color: 'var(--ink-3)', fontSize: 9.5, flexShrink: 0 }}>{typeLabel(keep.type)}</span>
            <span style={{ flex: 1, color: 'var(--ink)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {safeText(keep.name)}
            </span>
            <button onClick={() => setKeepId(null)}
              style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--ink-4)', padding: 0, fontSize: 14, lineHeight: 1 }}>
              ×
            </button>
          </div>
        ) : (
          <>
            <input value={query} onChange={e => setQuery(e.target.value)} className="field-ring"
              placeholder="Search entities…" style={inputStyle} />
            {options.length > 0 && (
              <div style={{
                marginTop: 3, background: 'var(--bg-elev)', border: '1px solid var(--rule)',
                borderRadius: 6, boxShadow: 'var(--shadow-pop)', maxHeight: 180, overflowY: 'auto',
              }}>
                {options.map(n => (
                  <button key={n.id} onClick={() => { setKeepId(n.id); setQuery('') }}
                    style={{
                      display: 'flex', alignItems: 'center', gap: 6, width: '100%',
                      padding: '5px 9px', border: 'none', background: 'transparent',
                      cursor: 'pointer', textAlign: 'left', fontSize: 11, color: 'var(--ink)',
                    }}
                    onMouseEnter={ev => (ev.currentTarget.style.background = 'var(--accent-soft)')}
                    onMouseLeave={ev => (ev.currentTarget.style.background = 'transparent')}
                  >
                    <span style={{ width: 7, height: 7, borderRadius: '50%', background: typeDot(n.type), flexShrink: 0 }} />
                    <span style={{ color: 'var(--ink-3)', fontSize: 9.5, flexShrink: 0 }}>{typeLabel(n.type)}</span>
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{safeText(n.name)}</span>
                  </button>
                ))}
              </div>
            )}
          </>
        )}

        {revisionMissing && (
          <p role={revisionError ? 'alert' : undefined}
             style={{ fontSize: 11, color: revisionError ? 'var(--no)' : 'var(--ink-4)', margin: '10px 0 0', wordBreak: 'break-word' }}>
            {revisionError ? (
              <>
                Not merged: the report’s revision could not be loaded ({revisionError}) — nothing is sent
                without it, so another session’s changes cannot be silently overwritten.{' '}
                {onRetryRevision && (
                  <button onClick={onRetryRevision} className="btn-ghost" style={{ fontSize: 10, padding: '1px 8px' }}>
                    Retry
                  </button>
                )}
              </>
            ) : 'Loading the report’s revision…'}
          </p>
        )}
        {error && (
          <p role="alert" style={{ fontSize: 11, color: 'var(--no)', margin: '10px 0 0', wordBreak: 'break-word' }}>
            Not merged: {error}
          </p>
        )}
        {preview.conflict && (
          <p role="alert" style={{ fontSize: 11, color: 'var(--no)', margin: '10px 0 0', wordBreak: 'break-word' }}>
            {preview.conflict}
          </p>
        )}

        {keep && (
          <div style={{ marginTop: 12, fontSize: 11, color: 'var(--ink-2)', display: 'flex', flexDirection: 'column', gap: 4 }}>
            <div>{preview.rewired.length} relationship(s) will be rewired to “{safeText(keep.name)}”</div>
            {preview.selfLoops.length > 0 && (
              <div style={{ color: 'var(--warn)' }}>
                {preview.selfLoops.length} will become self-loop(s) and be deleted
              </div>
            )}
            {preview.duplicates.length > 0 && (
              <div style={{ color: 'var(--warn)' }}>
                {preview.duplicates.length} duplicate group(s) after the merge (kept, shown parallel)
              </div>
            )}
            {preview.skippedImported.length > 0 && (
              <div style={{ color: 'var(--ink-4)' }}>
                {preview.skippedImported.length} rejected baseline row(s) left untouched
              </div>
            )}
          </div>
        )}
      </div>

      <div style={{ display: 'flex', gap: 6, padding: '10px 16px', borderTop: '1px solid var(--rule-soft)', flexShrink: 0 }}>
        <button onClick={onClose} className="btn-ghost" style={{ flex: 1, fontSize: 11, padding: '5px 0', justifyContent: 'center' }}>
          Cancel
        </button>
        <button onClick={() => void confirm()} disabled={!keep || busy || !!preview.conflict || revisionMissing}
          title={revisionMissing ? 'The report’s revision is not loaded — Merge stays off until it is' : undefined}
          className="btn-primary"
          style={{ flex: 1, fontSize: 11, padding: '5px 0', justifyContent: 'center' }}>
          {busy ? 'Merging…' : 'Merge'}
        </button>
      </div>
    </div>
  )
}

// ── SplitPanel ────────────────────────────────────────────────────────────────

export function SplitPanel({
  jobId, entity, edges, byId, entities, revision, revisionError, onRetryRevision, onClose, onDone,
}: {
  jobId: string
  entity: GraphNode
  edges: GraphEdge[]
  byId: Map<string, GraphNode>
  /** Every entity of the job, rejected ones included — what the server searches. */
  entities: Entity[]
  revision: number | undefined
  /** #1239: why the revision is unknown (the bundle-status request failed). */
  revisionError?: string | null
  /** #1239: reload the revision so the split can be sent with its token. */
  onRetryRevision?: () => void
  onClose: () => void
  onDone: (result: GraphSplitResult) => void
}) {
  const [newValue, setNewValue] = useState('')
  const [newType, setNewType] = useState(entity.type)
  const [moved, setMoved] = useState<Set<string>>(new Set())
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  // #1239: without the loaded revision there is no CAS token — the split must not be
  // sent at all (the server would apply it without a conflict check).
  const revisionMissing = revision === undefined

  const eKey = valKey(entity.name)
  const incident = useMemo(
    () => edges.filter(e =>
      valKey(byId.get(e.source)?.name ?? '') === eKey || valKey(byId.get(e.target)?.name ?? '') === eKey),
    [edges, byId, eKey],
  )
  const preview = useMemo(
    () => computeSplitPreview(entity, edges, byId, moved, newValue),
    [entity, edges, byId, moved, newValue],
  )
  // #1251: the new value may already belong to another entity — same type → the
  // server attaches the moved links to it (announced below); other type → 409.
  const target = useMemo(
    () => checkSplitTarget(entity, entities, newValue, newType),
    [entity, entities, newValue, newType],
  )
  const valueConflict = target.conflict

  const toggle = (id: string) => setMoved(prev => {
    const next = new Set(prev)
    if (next.has(id)) next.delete(id); else next.add(id)
    return next
  })

  const confirm = async () => {
    if (busy || !newValue.trim() || valueConflict || revisionMissing) return
    setBusy(true)
    setError(null)
    try {
      const res = await req<GraphSplitResult>(`/jobs/${encodeURIComponent(jobId)}/relationships/split`, {
        method: 'POST',
        body: JSON.stringify({
          entity_id: entity.id,
          new_value: newValue.trim(),
          new_entity_type: newType,
          move_relationship_ids: [...moved],
          ...(revision !== undefined ? { expected_revision: revision } : {}),
        }),
      })
      onDone(res)
    } catch (err) {
      setError(errorDetail(err))
    } finally {
      setBusy(false)
    }
  }

  const inputStyle: React.CSSProperties = {
    width: '100%', fontSize: 11, padding: '5px 7px', borderRadius: 6,
    border: '1px solid var(--rule)', background: 'var(--bg-soft)',
    color: 'var(--ink)', fontFamily: 'inherit', outline: 'none', boxSizing: 'border-box',
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%' }}>
      <div style={{ padding: '13px 16px 10px', borderBottom: '1px solid var(--rule)', flexShrink: 0 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <Scissors size={14} style={{ color: 'var(--accent)', flexShrink: 0 }} />
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--ink)' }}>Split entity</div>
            <div style={{ fontSize: 10, color: 'var(--ink-3)' }}>
              <span style={{ color: 'var(--ink-2)' }}>{safeText(entity.name)}</span> keeps its rows; the selected links move to the new value (a new entity, or the existing one with that value)
            </div>
          </div>
          <button onClick={onClose}
            style={{ background: 'none', border: 'none', cursor: 'pointer', color: 'var(--ink-4)', display: 'flex', padding: 2 }}>
            <X size={14} />
          </button>
        </div>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: '12px 16px' }}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div>
            <div style={{ fontSize: 10, color: 'var(--ink-4)', marginBottom: 2, fontWeight: 500 }}>New entity value</div>
            <input value={newValue} onChange={e => setNewValue(e.target.value)} placeholder="e.g. APT29 Cluster"
              className="field-ring" style={inputStyle} />
            {target.message && (
              <div role="alert" style={{ fontSize: 10, color: 'var(--no)', marginTop: 3 }}>
                {target.message}
              </div>
            )}
            {target.existing && (
              <div role="status" style={{ fontSize: 10, color: 'var(--warn)', marginTop: 3 }}>
                “{safeText(target.existing.value)}” already exists as {typeLabel(target.existing.entity_type)}
                {target.existing.accepted === false ? ' and is REJECTED' : ''} — the moved links will be
                attached to that {target.existing.accepted === false ? 'rejected ' : ''}entity, no new one will be created
              </div>
            )}
          </div>
          <div>
            <div style={{ fontSize: 10, color: 'var(--ink-4)', marginBottom: 2, fontWeight: 500 }}>New entity type</div>
            <select value={newType} onChange={e => setNewType(e.target.value)} style={inputStyle}>
              {TYPE_GROUPS.map(grp => (
                <optgroup key={grp.label} label={grp.label}>
                  {grp.types.map(t => <option key={t} value={t}>{typeLabel(t)}</option>)}
                </optgroup>
              ))}
            </select>
          </div>
        </div>

        <div style={{ marginTop: 12 }}>
          <div style={{ fontSize: 10, fontWeight: 600, letterSpacing: '0.1em', textTransform: 'uppercase', color: 'var(--ink-3)', marginBottom: 6 }}>
            Move to the new entity · {moved.size}/{incident.length}
          </div>
          {incident.length === 0 && (
            <p style={{ fontSize: 11, color: 'var(--ink-4)', margin: 0 }}>No relationships touch this entity</p>
          )}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
            {incident.map(e => {
              const out = valKey(byId.get(e.source)?.name ?? '') === eKey
              const other = byId.get(out ? e.target : e.source)
              return (
                <label key={e.id} style={{
                  display: 'flex', alignItems: 'center', gap: 7, padding: '5px 7px',
                  borderRadius: 6, background: 'var(--bg-soft)', cursor: 'pointer', fontSize: 11,
                }}>
                  <input type="checkbox" checked={moved.has(e.id)} onChange={() => toggle(e.id)} />
                  <span style={{ color: out ? 'var(--accent)' : 'var(--ink-3)', flexShrink: 0, fontSize: 13 }}>
                    {out ? '→' : '←'}
                  </span>
                  <span style={{ color: 'var(--ink-3)', ...MONO, fontSize: 10, flexShrink: 0 }}>{e.rel}</span>
                  <span style={{ color: 'var(--ink)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {other ? safeText(other.name) : '?'}
                  </span>
                </label>
              )
            })}
          </div>
        </div>

        {revisionMissing && (
          <p role={revisionError ? 'alert' : undefined}
             style={{ fontSize: 11, color: revisionError ? 'var(--no)' : 'var(--ink-4)', margin: '10px 0 0', wordBreak: 'break-word' }}>
            {revisionError ? (
              <>
                Not split: the report’s revision could not be loaded ({revisionError}) — nothing is sent
                without it, so another session’s changes cannot be silently overwritten.{' '}
                {onRetryRevision && (
                  <button onClick={onRetryRevision} className="btn-ghost" style={{ fontSize: 10, padding: '1px 8px' }}>
                    Retry
                  </button>
                )}
              </>
            ) : 'Loading the report’s revision…'}
          </p>
        )}
        {error && (
          <p role="alert" style={{ fontSize: 11, color: 'var(--no)', margin: '10px 0 0', wordBreak: 'break-word' }}>
            Not split: {error}
          </p>
        )}
        {preview.moved.length > 0 && (
          <div style={{ marginTop: 10, fontSize: 11, color: 'var(--ink-2)', display: 'flex', flexDirection: 'column', gap: 4 }}>
            <div>
              {preview.moved.length} relationship(s) will point at “{newValue.trim() || '…'}”
              {target.existing
                ? ` (the existing ${target.existing.accepted === false ? 'rejected ' : ''}${typeLabel(target.existing.entity_type)} entity)`
                : ' (a new entity)'}
            </div>
            {preview.selfLoops.length > 0 && (
              <div style={{ color: 'var(--warn)' }}>{preview.selfLoops.length} moved link(s) stay self-loops on the new entity</div>
            )}
            {preview.duplicates.length > 0 && (
              <div style={{ color: 'var(--warn)' }}>{preview.duplicates.length} duplicate group(s) after the split (kept, shown parallel)</div>
            )}
          </div>
        )}
      </div>

      <div style={{ display: 'flex', gap: 6, padding: '10px 16px', borderTop: '1px solid var(--rule-soft)', flexShrink: 0 }}>
        <button onClick={onClose} className="btn-ghost" style={{ flex: 1, fontSize: 11, padding: '5px 0', justifyContent: 'center' }}>
          Cancel
        </button>
        <button onClick={() => void confirm()} disabled={busy || !newValue.trim() || valueConflict || revisionMissing}
          title={revisionMissing ? 'The report’s revision is not loaded — Split stays off until it is' : undefined}
          className="btn-primary"
          style={{ flex: 1, fontSize: 11, padding: '5px 0', justifyContent: 'center' }}>
          {busy ? 'Splitting…' : 'Split'}
        </button>
      </div>
    </div>
  )
}

// ─────────────────────────────────────────────────────────────────────────────
// Main Graph page
// ─────────────────────────────────────────────────────────────────────────────

type LayoutMode = 'force' | 'hierarchical' | 'radial'
/** review: the stored rows the analyst edits.  bundle: the STIX bundle that
 *  ships, with every row it does not ship as drawn (ADR-0061). */
type ViewMode = 'review' | 'bundle'

const MODE_KEY = 'ctiparsor.graph.mode'

function readMode(): ViewMode {
  try {
    return localStorage.getItem(MODE_KEY) === 'review' ? 'review' : 'bundle'
  } catch {
    return 'bundle'
  }
}

export default function Graph() {
  const { jobId }  = useParams<{ jobId: string }>()
  const navigate   = useNavigate()
  const qc         = useQueryClient()
  const canvasRef  = useRef<GraphCanvasHandle>(null)
  // A reader sees the graph read-only: linking, deciding and rebuilding are
  // analyst writes (api/auth.ts `canWrite`), and the server refuses them (403).
  const readOnly   = !useCanWrite()

  // ── Data fetching ──────────────────────────────────────────────────────────

  const { data: job }           = useQuery({ queryKey: ['job', jobId],           queryFn: () => fetchJob(jobId!),           enabled: !!jobId })
  const { data: rawEntities  = [], isLoading: entLoading, isError: entFailed, error: entFailure, refetch: refetchEntities } = useQuery({ queryKey: ['entities', jobId], queryFn: () => fetchEntities(jobId!), enabled: !!jobId })
  const { data: rawRelations = [], isLoading: relLoading, isError: relFailed, error: relFailure, refetch: refetchRelations } = useQuery({ queryKey: ['relationships', jobId], queryFn: () => fetchRelationships(jobId!), enabled: !!jobId })
  // A failed load is an error to retry, not an empty graph (#812).
  const loadError = entFailed ? entFailure : relFailed ? relFailure : null
  const retryLoad = () => { void refetchEntities(); void refetchRelations() }
  const [mode, setModeState] = useState<ViewMode>(readMode)
  // Only the bundle view reads the bundle (#1405); a rebuild made while the
  // review view is open marks it stale, and the switch then fetches it again.
  // A missing bundle is a state to show, not an error to retry.  So is a
  // refused one (the STIX schemas said no): it exists, but it is not served.
  const { data: served = null, isLoading: bundleLoading, error: bundleError } = useQuery({
    queryKey: ['bundle', jobId], enabled: !!jobId && mode === 'bundle', retry: false,
    queryFn: () => fetchBundle(jobId!).catch((e: unknown) => {
      if (e instanceof BundleRefusedError) throw e
      return null
    }),
  })
  // After a refused rebuild, `served` is the previous build's: not what the server serves now.
  const refused = bundleError instanceof BundleRefusedError ? bundleError : null
  const bundle  = refused ? null : served
  const graphBundle = isRecord(bundle) && Array.isArray(bundle.objects) ? bundle : undefined
  const { data: rawLedger = null } = useQuery({
    queryKey: ['bundle-ledger', jobId], enabled: !!jobId, retry: false,
    queryFn: () => fetchBundleLedger(jobId!),
  })
  const ledger = useMemo(() => normalizeLedger(rawLedger), [rawLedger])
  const entities = useMemo(() => filterEntities(rawEntities), [rawEntities])
  const relations = useMemo(() => filterRelations(rawRelations), [rawRelations])

  // ── Derive graph data ──────────────────────────────────────────────────────
  // The review data always exists: the link editor works on the stored rows in
  // both views.  The bundle view is derived from the bundle + its ledger.

  const review = useMemo(
    () => buildGraphData(entities, relations, ledger),
    [entities, relations, ledger],
  )
  // Rows the analyst's STIX bundle supplied (ADR-0090): the server refuses to delete them.
  const importedRows = useMemo(
    () => new Set(relations.filter(r => isImported(r.enrichment_status)).map(r => r.id)),
    [relations],
  )
  // #704: baseline entity rows (ADR-0090) — the merge preview refuses to absorb one.
  const importedEntIds = useMemo(
    () => new Set(entities.filter(e => isImported(e.enrichment_status)).map(e => e.id)),
    [entities],
  )
  const bundleData = useMemo(
    () => mode === 'bundle' ? buildBundleGraph(graphBundle, ledger, entities, relations) : null,
    [mode, graphBundle, ledger, entities, relations],
  )
  const view: GraphData = bundleData ?? review
  const { nodes, edges, byId, deg, adj, typeCounts, unmatchedCount } = view

  // ── UI state ───────────────────────────────────────────────────────────────

  const [selectedId,   setSelectedId]   = useState<string | null>(null)
  const [selectedEdge, setSelectedEdge] = useState<string | null>(null)
  const [hoverId,      setHoverId]       = useState<string | null>(null)
  const [layout,       setLayout]        = useState<LayoutMode>('force')
  // Types switched off in the legend.  Empty = all shown; hiding the last one
  // shows none (a "visible" set used empty for "all" re-showed everything).
  const [hiddenTypes,  setHiddenTypes]   = useState<Set<string>>(new Set())
  const [hiddenKinds,  setHiddenKinds]   = useState<Set<EdgeKind>>(new Set())
  const [editMode,     setEditMode]      = useState(false)
  const [diffOpen,     setDiffOpen]      = useState(false)
  const [baselineOpen, setBaselineOpen]  = useState(false)
  const [lintOpen,     setLintOpen]      = useState(false)
  // #704: the merge/split panels (review view only).  mergeSel's absorbId is
  // absorbed into keepId; splitId is the entity to split.
  const [mergeSel,     setMergeSel]      = useState<{ absorbId: string; keepId: string | null } | null>(null)
  const [splitId,      setSplitId]       = useState<string | null>(null)
  const lint = useQuery({
    queryKey: ['bundle', jobId, 'lint'], enabled: !!jobId && mode === 'bundle' && lintOpen, retry: false,
    queryFn: () => fetchBundleLint(jobId!),
  })
  // The job's review_revision (ADR-0086): the CAS token the merge/split requests send
  // as expected_revision, so a second session's write is a visible 409, not an overwrite.
  // Fetched lazily, only while a merge/split panel is open (#704).  #1239: when this
  // request fails (retry: false) there is no token — the panels then keep their confirm
  // button off, show the failure and offer a retry, so no merge/split is ever sent
  // without its conflict token.
  const bundleStatusQ = useQuery({
    queryKey: ['bundle-status', jobId],
    enabled: !!jobId && (mergeSel !== null || splitId !== null), retry: false,
    queryFn: () => fetchBundleStatus(jobId!),
  })
  const bundleStatus = bundleStatusQ.data
  const [deleteError,  setDeleteError]   = useState<string | null>(null)
  const [relError,     setRelError]      = useState<string | null>(null)
  const [showLabels,   setShowLabels]    = useState(false)
  const [focusSignal,  setFocusSignal]   = useState<{ id: string; seq: number } | null>(null)
  const focusSeq = useRef(0)

  // Ids differ between the views (entity ids vs STIX ids): a switch drops the
  // selection.  The choice is remembered per viewer, written here rather than
  // from an effect on `mode` (see memory note on localStorage persistence).
  const setMode = useCallback((m: ViewMode) => {
    setModeState(m)
    setSelectedId(null)
    setSelectedEdge(null)
    setMergeSel(null)
    setSplitId(null)
    setHiddenTypes(new Set())
    // The differences and baseline panels and the provenance filter belong to
    // the bundle view: kept across a switch, they left an empty drawer and
    // hidden edges the review view has no control to show again (#346).
    setDiffOpen(false)
    setBaselineOpen(false)
    setLintOpen(false)
    setHiddenKinds(new Set())
    try { localStorage.setItem(MODE_KEY, m) } catch { /* private mode: not remembered */ }
  }, [])

  // Right panel: an explicit panel (merge/split, editor, differences) wins over selection.
  const editing = editMode && !readOnly
  const rightPanel = mergeSel ? 'merge' : splitId ? 'split' : editing ? 'editor'
                   : diffOpen && bundleData ? 'diff' : baselineOpen && bundleData ? 'baseline'
                   : lintOpen ? 'lint' : selectedEdge ? 'edge' : selectedId ? 'detail' : null
  const selectedNode = selectedId ? byId.get(selectedId) ?? null : null
  const selectedEdgeObj = selectedEdge ? edges.find(e => e.id === selectedEdge) ?? null : null

  const labelOf = useMemo(() => makeLabelOf(byId, graphBundle?.objects ?? [], ledger), [byId, graphBundle, ledger])

  // ── Legend toggle helpers ──────────────────────────────────────────────────

  const toggleType = useCallback((t: string) => {
    setHiddenTypes(prev => {
      const next = new Set(prev)
      if (next.has(t)) next.delete(t); else next.add(t)
      return next
    })
  }, [])

  const soloType = useCallback((t: string) => {
    setHiddenTypes(new Set(Object.keys(typeCounts).filter(x => x !== t)))
  }, [typeCounts])

  const resetTypes = useCallback(() => setHiddenTypes(new Set()), [])

  const toggleKind = useCallback((k: EdgeKind) => {
    setHiddenKinds(prev => {
      const next = new Set(prev)
      if (next.has(k)) next.delete(k); else next.add(k)
      return next
    })
  }, [])

  // ── Focus a searched node / pick an edge ───────────────────────────────────

  const focusNode = useCallback((id: string) => {
    setSelectedEdge(null)
    setDiffOpen(false)
    setBaselineOpen(false)
    setLintOpen(false)
    setSelectedId(id)
    focusSeq.current++
    setFocusSignal({ id, seq: focusSeq.current })
  }, [])

  const pickEdge = useCallback((id: string) => {
    const e = edges.find(x => x.id === id)
    if (!e) return
    setEditMode(false)
    setDiffOpen(false)
    setBaselineOpen(false)
    setLintOpen(false)
    setSelectedId(null)
    setSelectedEdge(id)
    focusSeq.current++
    setFocusSignal({ id: e.source, seq: focusSeq.current })
  }, [edges])

  // The link editor works on review rows: in the bundle view, an entity id is
  // shown as the object it became, or as its ghost.
  const pickEntity = useCallback((entityId: string) => {
    if (!bundleData) { focusNode(entityId); return }
    for (const [id, info] of bundleData.nodeInfo) {
      if (info.rows.some(r => r.entity.id === entityId)) { focusNode(id); return }
    }
    const ghostId = bundleData.ghostEntityIds.get(entityId)
    if (ghostId && bundleData.byId.has(ghostId)) focusNode(ghostId)
  }, [bundleData, focusNode])

  const showInBundle = useCallback((stixId: string) => {
    setMode('bundle')
    setSelectedEdge(stixId)
  }, [setMode])

  // ── Bundle rebuild after edits ─────────────────────────────────────────────
  // Every relationship change schedules a quick finalize, like the Review page:
  // the bundle view and Download must not serve a bundle that ignores them.

  const finalize = useDebouncedFinalize(jobId)
  // A rebuild is an analyst's write: a reader's click on it sends nothing.
  const rebuild = () => { if (!readOnly) void finalize.rebuild() }

  // #704 — after a merge/split landed: the graph redraws from the new rows, the
  // revision moves (the next operation's CAS token), and the bundle is rebuilt.
  const onGraphOpDone = useCallback(() => {
    qc.invalidateQueries({ queryKey: ['entities', jobId] })
    qc.invalidateQueries({ queryKey: ['relationships', jobId] })
    qc.invalidateQueries({ queryKey: ['bundle-status', jobId] })
    qc.invalidateQueries({ queryKey: ['job', jobId] })
    finalize.markDirty()
    setSelectedId(null)
    setSelectedEdge(null)
    setMergeSel(null)
    setSplitId(null)
  }, [qc, jobId, finalize])

  // ── Relationship mutations ─────────────────────────────────────────────────

  const onRowsChanged = () => {
    qc.invalidateQueries({ queryKey: ['relationships', jobId] })
    // #704: keep the merge/split CAS token (review_revision) in step with the rows.
    qc.invalidateQueries({ queryKey: ['bundle-status', jobId] })
    finalize.markDirty()
  }

  // A refused accept, reject or new link is shown in the editor, where it was made (#811).
  const updateRelMut = useMutation({
    mutationFn: ({ id, patch }: { id: string; patch: object }) =>
      updateRelationship(jobId!, id, patch),
    onMutate: () => setRelError(null),
    onSuccess: onRowsChanged,
    onError: err => setRelError(errorDetail(err)),
  })
  const deleteRelMut = useMutation({
    mutationFn: (id: string) => deleteRelationship(jobId!, id),
    onSuccess: onRowsChanged,
    // The server's reason, e.g. a row from the analyst's bundle (409).
    onError: err => setDeleteError(errorDetail(err)),
  })
  const createRelMut = useMutation({
    mutationFn: (body: Parameters<typeof createRelationship>[1]) =>
      createRelationship(jobId!, body),
    onMutate: () => setRelError(null),
    onSuccess: onRowsChanged,
    onError: err => setRelError(errorDetail(err)),
  })

  // ── Download STIX bundle ───────────────────────────────────────────────────

  const handleDownload = async () => {
    try {
      await finalize.flush()   // an edit still waiting for its rebuild goes in first
      // #1360: flush() only covers this session's edits — ask the server whether the
      // stored bundle is current before handing it out (same rule as the Review page).
      const st = await fetchBundleStatus(jobId!).catch(() => null)
      if (!st || st.bundle_stale) {
        alert('The stored bundle may be outdated — rebuild it (Finalize) before downloading.')
        return
      }
      await downloadBundle(jobId!, job?.original_filename)
    } catch (e) {
      alert(e instanceof BundleRefusedError ? e.summary() : 'Bundle not yet available')
    }
  }

  // ── Clear stale selections when their node or edge leaves the graph ───────
  // If the user accepts/rejects entities in the Review page and then opens the
  // Graph, previously-selected nodes may no longer exist in `byId`.  Without
  // this guard the right panel renders empty (selectedNode = null) with no
  // way to dismiss it because the close button lives inside DetailPanel.

  useEffect(() => {
    if (selectedId && !byId.has(selectedId)) setSelectedId(null)
  }, [byId, selectedId])
  useEffect(() => {
    if (selectedEdge && !edges.some(e => e.id === selectedEdge)) setSelectedEdge(null)
  }, [edges, selectedEdge])
  // #704: a merge/split whose node left the graph closes its panel too.
  useEffect(() => {
    if (mergeSel && !review.byId.has(mergeSel.absorbId)) setMergeSel(null)
  }, [review, mergeSel])
  useEffect(() => {
    if (splitId && !review.byId.has(splitId)) setSplitId(null)
  }, [review, splitId])
  // A refused delete or link change is reported where it happened: a new selection
  // or a closed editor drops it.
  useEffect(() => { setDeleteError(null); setRelError(null) }, [editMode, selectedId, selectedEdge])

  // ── Loading state ──────────────────────────────────────────────────────────

  const isLoading = entLoading || relLoading || (mode === 'bundle' && bundleLoading)
  const staleCount   = bundleData ? bundleData.diff.filter(d => d.kind === 'stale').length : 0
  const diffCount    = bundleData ? bundleData.diff.filter(d => d.kind !== 'stale').length : 0
  const ghostCount   = nodes.filter(n => n.ghost).length
  const droppedCount = edges.filter(e => e.kind === 'dropped').length
  const changedCount = edges.filter(e => e.changed && e.kind !== 'dropped').length
  const fromBundleCount = nodes.filter(n => n.baseline && !n.ghost).length
  const addedCount      = nodes.filter(n => !n.ghost && !n.baseline).length
  const skippedObjects  = bundleData?.skippedObjects ?? 0
  const bundleRefused = mode === 'bundle' ? refused : null
  const noBundle     = mode === 'bundle' && !bundleLoading && !bundle && !refused

  // ─────────────────────────────────────────────────────────────────────────
  // Render
  // ─────────────────────────────────────────────────────────────────────────

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: '100%', background: 'var(--bg)' }}>

      {/* ── Top chrome ────────────────────────────────────────────────── */}
      <div className="top-chrome graph-chrome">
        <button onClick={() => navigate('/dashboard')} className="back" title="Back">
          <ArrowLeft size={15} />
        </button>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--ink)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {job?.original_filename ?? `Job ${jobId}`}
          </div>
          <div style={{ fontSize: 11, color: 'var(--ink-4)' }}>
            {mode === 'bundle' ? 'The STIX 2.1 bundle as it ships' : 'Review rows — what the analyst edits'}
            {' · '}
            <BundleState running={finalize.running} pending={finalize.pending} failed={finalize.failed} stale={staleCount} />
          </div>
        </div>
        {/* View switch */}
        <div role="group" aria-label="Graph view" style={{ display: 'flex', borderRadius: 7, overflow: 'hidden', border: '1px solid var(--rule)', flexShrink: 0 }}>
          {([
            { id: 'bundle', label: 'STIX bundle', title: 'The bundle that ships, with what Stage 4 added, rewrote and dropped' },
            { id: 'review', label: 'Review rows', title: 'The stored entities and relationships the analyst edits' },
          ] as const).map(opt => (
            <button key={opt.id} onClick={() => setMode(opt.id)} title={opt.title} aria-pressed={mode === opt.id}
              style={{
                padding: '5px 10px', fontSize: 11.5, border: 'none', cursor: 'pointer',
                background: mode === opt.id ? 'var(--accent)' : 'transparent',
                color: mode === opt.id ? 'var(--on-fill)' : 'var(--ink-3)',
              }}>
              {opt.label}
            </button>
          ))}
        </div>
        {mode === 'bundle' && bundleData?.hasLedger && (
          <button onClick={() => { setDiffOpen(v => !v); setBaselineOpen(false); setLintOpen(false); setEditMode(false) }}
            className={diffOpen ? 'btn-primary' : 'btn-ghost'}
            title="Everything Stage 4 dropped, rewrote or merged on the way from the review rows to the bundle">
            <GitCompare size={13} /> <span className="gc-label">Differences</span>
            {diffCount + staleCount > 0 ? ` ${diffCount + staleCount}` : ''}
          </button>
        )}
        {mode === 'bundle' && bundleData?.hasLedger && job?.pipeline_mode === 'enrich' && (
          <button onClick={() => { setBaselineOpen(v => !v); setDiffOpen(false); setLintOpen(false); setEditMode(false) }}
            className={baselineOpen ? 'btn-primary' : 'btn-ghost'}
            title="What CTIParsor added to your STIX bundle, what matched an object in it, and what was left out">
            <GitMerge size={13} /> <span className="gc-label">Against your bundle</span>
          </button>
        )}
        {mode === 'bundle' && (
          <button onClick={() => { setLintOpen(v => !v); setDiffOpen(false); setBaselineOpen(false); setEditMode(false) }}
            className={lintOpen ? 'btn-primary' : 'btn-ghost'}
            aria-pressed={lintOpen} title="Consistency">
            <ClipboardCheck size={13} /> <span className="gc-label">Consistency</span>
          </button>
        )}
        <button onClick={() => navigate(`/review/${jobId}`)} className="btn-ghost" title="Review">
          <Eye size={13} /> <span className="gc-label">Review</span>
        </button>
        {!readOnly && (
          <button
            onClick={() => { setEditMode(v => !v); setDiffOpen(false); setBaselineOpen(false); setLintOpen(false); if (selectedId) setSelectedId(null); setSelectedEdge(null) }}
            className={editing ? 'btn-primary' : 'btn-ghost'}
            title="Edit links"
          >
            <Link2 size={13} /> <span className="gc-label">Edit links</span>
          </button>
        )}
        <button onClick={handleDownload} className="btn-ghost" title="Download STIX">
          <Download size={13} /> <span className="gc-label">Download STIX</span>
        </button>
      </div>

      {/* ── Main area ─────────────────────────────────────────────────── */}
      {/* position: relative is required so the absolutely-positioned
          "collapsed detail tab" button is contained within this area
          rather than being positioned relative to the viewport. */}
      <div style={{ display: 'flex', flex: 1, overflow: 'hidden', position: 'relative' }}>

        {/* ── Left legend rail ─────────────────────────────────────────── */}
        <div className="graph-legend" style={{
          borderRight: '1px solid var(--rule)',
          background: 'var(--bg)',
          display: 'flex', flexDirection: 'column',
          padding: '14px 12px',
          gap: 14, overflowY: 'auto',
        }}>
          <GraphSearch nodes={nodes} onPick={focusNode} />

          {/* Stats */}
          <div style={{ display: 'flex', gap: 6 }}>
            {[
              { n: nodes.length - ghostCount, label: mode === 'bundle' ? 'objects' : 'nodes' },
              { n: edges.length - droppedCount, label: mode === 'bundle' ? 'links' : 'edges' },
            ].map(({ n, label }) => (
              <div key={label} style={{
                flex: 1, background: 'var(--bg-soft)', borderRadius: 7,
                padding: '6px 8px', textAlign: 'center',
              }}>
                <div style={{ fontSize: 18, fontWeight: 600, color: 'var(--ink)', ...SERIF }}>{n}</div>
                <div style={{ fontSize: 10, color: 'var(--ink-3)' }}>{label}</div>
              </div>
            ))}
          </div>

          {mode === 'bundle' && skippedObjects > 0 && (
            <RailNote tone="warn" role="status">
              {skippedObjects} object{skippedObjects === 1 ? '' : 's'} skipped (malformed or missing id/type).
            </RailNote>
          )}
          {mode === 'bundle' && bundle && !bundleData?.hasLedger && (
            <RailNote tone="warn">
              This bundle was built before provenance tracking: links are classified from their own
              properties only, and nothing the build dropped can be shown.
              {!readOnly && (
                <button onClick={rebuild} disabled={finalize.running} className="btn-ghost" style={{ marginTop: 6, fontSize: 11 }}>
                  <RefreshCw size={11} /> Rebuild the bundle
                </button>
              )}
            </RailNote>
          )}
          {mode === 'bundle' && staleCount > 0 && !finalize.running && (
            <RailNote tone="warn">
              The stored bundle predates {staleCount} review change{staleCount > 1 ? 's' : ''}.
              {!readOnly && (
                <button onClick={rebuild} className="btn-ghost" style={{ marginTop: 6, fontSize: 11 }}>
                  <RefreshCw size={11} /> Rebuild now
                </button>
              )}
            </RailNote>
          )}
          {mode === 'bundle' && ghostCount + droppedCount > 0 && (
            <RailNote tone="no">
              Drawn hollow and dashed:{' '}
              {[ghostCount > 0 && `${ghostCount} entit${ghostCount > 1 ? 'ies' : 'y'}`,
                droppedCount > 0 && `${droppedCount} link${droppedCount > 1 ? 's' : ''}`]
                .filter(Boolean).join(' and ')}
              {' '}from the review that the bundle does not contain.
            </RailNote>
          )}
          {mode === 'review' && review.fate && (
            <RailNote tone="info">
              Red dashed links are not in the bundle; amber ones ship rewritten. Select one to see why.
            </RailNote>
          )}

          {unmatchedCount > 0 && (
            <div style={{ fontSize: 10, color: 'var(--warn)', background: 'color-mix(in oklab, var(--warn) 8%, transparent)', borderRadius: 5, padding: '4px 7px' }}>
              {unmatchedCount} link{unmatchedCount > 1 ? 's' : ''} reference {mode === 'bundle' ? 'objects not drawn' : 'unknown entities'}
            </div>
          )}

          {/* #1251: homonyms — several entities share a value, links by value land on one of them */}
          {mode === 'review' && (review.sharedValues?.size ?? 0) > 0 && (
            <RailNote tone="warn" role="status">
              {(review.sharedValues?.size ?? 0)} value{(review.sharedValues?.size ?? 0) > 1 ? 's are' : ' is'} shared by several
              entities (e.g. same name, different types): links resolve by value to one of them — the homonyms are
              flagged in search and in the node detail.
            </RailNote>
          )}

          {bundleData && (
            <ProvenanceLegend
              kindCounts={bundleData.kindCounts}
              hiddenKinds={hiddenKinds}
              onToggle={toggleKind}
              changedCount={changedCount}
            />
          )}

          {bundleData && fromBundleCount > 0 && (
            <BaselineLegend fromBundle={fromBundleCount} added={addedCount} />
          )}

          <TypeLegend
            typeCounts={typeCounts}
            hiddenTypes={hiddenTypes}
            onToggle={toggleType}
            onSolo={soloType}
            onReset={resetTypes}
          />

          {bundleData && <BundleMeta meta={bundleData.meta} />}
        </div>

        {/* ── Canvas area (flex-1) ──────────────────────────────────────── */}
        <div style={{ flex: 1, position: 'relative', overflow: 'hidden' }}>
          {isLoading ? (
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '100%', color: 'var(--ink-4)', gap: 8 }}>
              <svg width={18} height={18} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2}
                style={{ animation: 'spin 1s linear infinite' }}>
                <path d="M21 12a9 9 0 11-6.2-8.6" />
              </svg>
              Loading graph…
            </div>
          ) : loadError ? (
            <div role="alert" style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', height: '100%', color: 'var(--ink-4)', gap: 8, padding: 24 }}>
              <Network size={40} style={{ opacity: 0.3 }} />
              <p style={{ margin: 0, fontSize: 13, color: 'var(--no)' }}>The graph could not be loaded</p>
              <p style={{ margin: 0, fontSize: 11, maxWidth: 560, wordBreak: 'break-word', textAlign: 'center' }}>{errorDetail(loadError)}</p>
              <button onClick={retryLoad} className="btn-primary" style={{ fontSize: 12 }}>
                <RefreshCw size={12} /> Retry
              </button>
            </div>
          ) : bundleRefused ? (
            <div role="alert" style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', height: '100%', color: 'var(--ink-4)', gap: 8, padding: 24 }}>
              <Network size={40} style={{ opacity: 0.3 }} />
              <p style={{ margin: 0, fontSize: 13, color: 'var(--no)' }}>
                The last build was refused by the STIX 2.1 schemas and is not served
              </p>
              <ul style={{ margin: 0, padding: 0, listStyle: 'none', maxWidth: 560, fontSize: 11, color: 'var(--ink-3)', wordBreak: 'break-word', textAlign: 'center' }}>
                {bundleRefused.errors.slice(0, 3).map((e, i) => <li key={i}>{e}</li>)}
                {bundleRefused.errors.length > 3 && <li>… and {bundleRefused.errors.length - 3} more</li>}
              </ul>
              <p style={{ margin: 0, fontSize: 11 }}>A rebuild that passes replaces it.</p>
              {!readOnly && (
                <button onClick={rebuild} disabled={finalize.running} className="btn-primary" style={{ fontSize: 12 }}>
                  <RefreshCw size={12} /> {finalize.running ? 'Building…' : 'Rebuild the bundle'}
                </button>
              )}
            </div>
          ) : noBundle ? (
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', height: '100%', color: 'var(--ink-4)', gap: 8 }}>
              <Network size={40} style={{ opacity: 0.3 }} />
              <p style={{ margin: 0, fontSize: 13 }}>No STIX bundle has been built for this report yet</p>
              {!readOnly && (
                <button onClick={rebuild} disabled={finalize.running} className="btn-primary" style={{ fontSize: 12 }}>
                  <RefreshCw size={12} /> {finalize.running ? 'Building…' : 'Build it now'}
                </button>
              )}
            </div>
          ) : nodes.length === 0 ? (
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', height: '100%', color: 'var(--ink-4)', gap: 8 }}>
              <Network size={40} style={{ opacity: 0.3 }} />
              <p style={{ margin: 0, fontSize: 13 }}>No entities to display</p>
              <p style={{ margin: 0, fontSize: 11 }}>Accept some entities in the Review page first.</p>
            </div>
          ) : (
            <GraphCanvas
              ref={canvasRef}
              nodes={nodes}
              edges={edges}
              byId={byId}
              deg={deg}
              adj={adj}
              layout={layout}
              hiddenTypes={hiddenTypes}
              hiddenKinds={hiddenKinds}
              selectedId={selectedId}
              selectedEdgeId={selectedEdge}
              hoverId={hoverId}
              showLabels={showLabels}
              onSelect={id => {
                setSelectedId(id)
                setSelectedEdge(null)
                if (id) { setEditMode(false); setDiffOpen(false); setBaselineOpen(false); setLintOpen(false) }
              }}
              onSelectEdge={pickEdge}
              onHover={setHoverId}
              focusSignal={focusSignal}
              // #704: dropping a node on another asks for a merge (review view
              // only — bundle-view ids are STIX ids, and a reader never writes).
              onNodeDrop={!bundleData && !readOnly
                ? (dragged, target) => { setSplitId(null); setMergeSel({ absorbId: dragged, keepId: target }) }
                : undefined}
            />
          )}

          {/* ── Floating layout toolbar ─────────────────────────────────── */}
          {!isLoading && nodes.length > 0 && (
            <div style={{
              position: 'absolute', bottom: 20, left: '50%', transform: 'translateX(-50%)',
              display: 'flex', alignItems: 'center', gap: 6,
              background: 'var(--bg-elev)', border: '1px solid var(--rule)',
              borderRadius: 10, padding: '5px 8px',
              boxShadow: 'var(--shadow-card)',
            }}>
              {/* Layout mode segmented */}
              <div style={{ display: 'flex', borderRadius: 7, overflow: 'hidden', border: '1px solid var(--rule)' }}>
                {([
                  { id: 'force',        icon: <Network size={12} />,      label: 'Force'     },
                  { id: 'hierarchical', icon: <AlignCenter size={12} />,  label: 'Hierarchy' },
                  { id: 'radial',       icon: <CircleDot size={12} />,    label: 'Radial'    },
                ] as const).map(opt => (
                  <button key={opt.id} onClick={() => setLayout(opt.id)}
                    title={opt.label}
                    style={{
                      display: 'flex', alignItems: 'center', gap: 4,
                      padding: '4px 9px', fontSize: 11, border: 'none',
                      cursor: 'pointer', transition: 'background .12s',
                      background: layout === opt.id ? 'var(--accent)' : 'transparent',
                      color:      layout === opt.id ? 'var(--on-fill)' : 'var(--ink-3)',
                    }}>
                    {opt.icon}
                    <span style={{ display: 'none' }}>{opt.label}</span>
                  </button>
                ))}
              </div>

              {/* Fit to screen */}
              <button onClick={() => canvasRef.current?.fit()}
                title="Fit to screen"
                style={{ display: 'flex', alignItems: 'center', padding: '4px 7px', borderRadius: 6, border: '1px solid var(--rule)', background: 'var(--bg-soft)', cursor: 'pointer', color: 'var(--ink-3)' }}>
                <Maximize2 size={12} />
              </button>

              {/* Labels toggle */}
              <button onClick={() => setShowLabels(v => !v)}
                title={showLabels ? 'Hide all labels' : 'Show all labels'}
                style={{
                  display: 'flex', alignItems: 'center', gap: 4, padding: '4px 9px',
                  borderRadius: 6, border: '1px solid var(--rule)',
                  background: showLabels ? 'var(--accent-soft)' : 'var(--bg-soft)',
                  color:      showLabels ? 'var(--accent)'      : 'var(--ink-3)',
                  cursor: 'pointer', fontSize: 11,
                }}>
                <Tag size={12} /> Labels
              </button>
            </div>
          )}
        </div>

        {/* ── Right panel ──────────────────────────────────────────────── */}
        {rightPanel && (
          <div className="graph-panel" style={{
            borderLeft: '1px solid var(--rule)',
            background: 'var(--bg-elev)',
            display: 'flex', flexDirection: 'column',
            overflow: 'hidden',
          }}>
            {rightPanel === 'detail' && selectedNode && (bundleData ? (
              <BundleNodeDetail
                node={selectedNode}
                info={bundleData.nodeInfo.get(selectedNode.id)}
                edges={edges}
                byId={byId}
                onClose={() => setSelectedId(null)}
                onPickEdge={pickEdge}
              />
            ) : (
              <DetailPanel
                node={selectedNode}
                edges={edges}
                byId={byId}
                onClose={() => setSelectedId(null)}
                onPick={focusNode}
                onPickEdge={pickEdge}
                fate={review.fate}
                labelOf={labelOf}
                canEdit={!readOnly}
                sharedValues={review.sharedValues}
                onMerge={id => { setSplitId(null); setMergeSel({ absorbId: id, keepId: null }) }}
                onSplit={id => { setMergeSel(null); setSplitId(id) }}
              />
            ))}
            {rightPanel === 'merge' && mergeSel && review.byId.get(mergeSel.absorbId) && (
              <MergePanel
                jobId={jobId!}
                absorb={review.byId.get(mergeSel.absorbId)!}
                initialKeepId={mergeSel.keepId}
                nodes={review.nodes}
                edges={review.edges}
                byId={review.byId}
                importedRelIds={importedRows}
                importedEntIds={importedEntIds}
                revision={bundleStatus?.review_revision}
                revisionError={bundleStatusQ.isError ? errorDetail(bundleStatusQ.error) : null}
                onRetryRevision={() => void bundleStatusQ.refetch()}
                onClose={() => setMergeSel(null)}
                onDone={onGraphOpDone}
              />
            )}
            {rightPanel === 'split' && splitId && review.byId.get(splitId) && (
              <SplitPanel
                jobId={jobId!}
                entity={review.byId.get(splitId)!}
                edges={review.edges}
                byId={review.byId}
                entities={entities}
                revision={bundleStatus?.review_revision}
                revisionError={bundleStatusQ.isError ? errorDetail(bundleStatusQ.error) : null}
                onRetryRevision={() => void bundleStatusQ.refetch()}
                onClose={() => setSplitId(null)}
                onDone={onGraphOpDone}
              />
            )}
            {rightPanel === 'edge' && selectedEdgeObj && (bundleData ? (
              <EdgeDetail
                edge={selectedEdgeObj}
                info={bundleData.edgeInfo.get(selectedEdgeObj.id)}
                byId={byId}
                onClose={() => setSelectedEdge(null)}
                onPick={focusNode}
                onPickEdge={pickEdge}
                labelOf={labelOf}
              />
            ) : (
              <ReviewEdgeDetail
                edge={selectedEdgeObj}
                fate={review.fate?.get(selectedEdgeObj.id)}
                hasLedger={!!ledger}
                byId={byId}
                onClose={() => setSelectedEdge(null)}
                onPick={focusNode}
                onShowInBundle={showInBundle}
                labelOf={labelOf}
              />
            ))}
            {rightPanel === 'diff' && bundleData && (
              <DiffPanel
                diff={bundleData.diff}
                onClose={() => setDiffOpen(false)}
                onPickNode={id => { focusNode(id) }}
                onPickEdge={pickEdge}
                labelOf={labelOf}
              />
            )}
            {rightPanel === 'baseline' && bundleData && job && ledger && (
              <BaselinePanel
                job={job}
                ledger={ledger}
                data={bundleData}
                labelOf={labelOf}
                entities={entities}
                relationships={relations}
                onClose={() => setBaselineOpen(false)}
                onPickNode={focusNode}
                onPickEdge={pickEdge}
              />
            )}
            {rightPanel === 'lint' && (
              <BundleLintPanel
                loading={lint.isFetching}
                result={lint.data}
                error={lint.error}
                labelOf={labelOf}
                canPick={id => byId.has(id) || edges.some(e => e.id === id)}
                onPick={id => { if (byId.has(id)) focusNode(id); else pickEdge(id) }}
                onClose={() => setLintOpen(false)}
              />
            )}
            {rightPanel === 'editor' && !readOnly && (
              <RelEditor
                jobId={jobId!}
                nodes={review.nodes}
                edges={review.edges}
                byId={review.byId}
                fate={review.fate}
                imported={importedRows}
                deleteError={deleteError}
                relError={relError}
                labelOf={labelOf}
                onClose={() => setEditMode(false)}
                onPick={pickEntity}
                onAccept={id => { if (readOnly) return; updateRelMut.mutate({ id, patch: { accepted: true } }) }}
                onReject={id => { if (readOnly) return; updateRelMut.mutate({ id, patch: { accepted: false } }) }}
                onReset={id  => { if (readOnly) return; updateRelMut.mutate({ id, patch: { accepted: null } }) }}
                onDelete={id => { if (readOnly || deleteRelMut.isPending) return; setDeleteError(null); deleteRelMut.mutate(id) }}
                deleting={deleteRelMut.isPending}
                onCreate={(srcValue, tgtValue, rel, evidence) => {
                  if (readOnly) return Promise.resolve(false)
                  // A refusal lands in relError (onError); the form stays open for a fix.
                  return createRelMut.mutateAsync({
                    source_value: srcValue,
                    relationship_type: rel,
                    target_value: tgtValue,
                    confidence: 1.0,
                    evidence_text: evidence || null,
                  }).then(() => true, () => false)
                }}
                creating={createRelMut.isPending}
                onAddEntity={async (value, entity_type) => {
                  if (readOnly) return
                  // Pass source: 'manual' so MarginaliaCard and the Review page
                  // display the correct source badge instead of a blank/undefined.
                  await createEntity(jobId!, { value, entity_type, confidence: 1.0, source: 'manual', context: '' })
                  // Invalidate both entity + relationship queries so the graph
                  // redraws with the new node, and rebuild the bundle.
                  qc.invalidateQueries({ queryKey: ['entities',      jobId] })
                  qc.invalidateQueries({ queryKey: ['relationships', jobId] })
                  finalize.markDirty()
                }}
              />
            )}
          </div>
        )}

        {/* Collapsed detail tab (shows when node selected but right panel is editor) */}
        {editing && selectedId && (
          <button
            onClick={() => { setEditMode(false) }}
            title="Show node detail"
            style={{
              position: 'absolute', right: 301, top: '50%', transform: 'translateY(-50%)',
              background: 'var(--bg-elev)', border: '1px solid var(--rule)',
              borderRight: 'none', borderRadius: '6px 0 0 6px',
              padding: '8px 5px', cursor: 'pointer', color: 'var(--ink-3)',
              display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 3,
            }}>
            <ChevronLeft size={12} />
          </button>
        )}
      </div>
    </div>
  )
}

function RailNote({ tone, role, children }: { tone: 'warn' | 'no' | 'info'; role?: 'status'; children: React.ReactNode }) {
  const c = tone === 'info' ? 'var(--frost)' : `var(--${tone})`
  return (
    <div role={role} style={{
      fontSize: 10.5, color: 'var(--ink-2)', lineHeight: 1.45,
      background: `color-mix(in oklab, ${c} 8%, transparent)`,
      borderLeft: `2px solid ${c}`, borderRadius: 4, padding: '6px 8px',
      display: 'flex', flexDirection: 'column', alignItems: 'flex-start',
    }}>{children}</div>
  )
}

/** One line on whether the stored bundle matches the review rows. */
function BundleState({ running, pending, failed, stale }: {
  running: boolean; pending: boolean; failed: boolean; stale: number
}) {
  if (running) return <span style={{ color: 'var(--ink-3)' }}>rebuilding the bundle…</span>
  if (failed)  return <span style={{ color: 'var(--no)' }}>bundle rebuild failed — it is out of date</span>
  if (pending) return <span style={{ color: 'var(--warn)' }}>bundle rebuild scheduled</span>
  if (stale)   return <span style={{ color: 'var(--warn)' }}>bundle out of date</span>
  return <span style={{ color: 'var(--ok)' }}>bundle current</span>
}
