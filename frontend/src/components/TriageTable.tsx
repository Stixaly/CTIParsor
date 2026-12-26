// The triage table of a report's rows (#718): the same rows and the same
// mutations as the review page (Review.tsx), laid out as a filterable, sortable
// table with an explicit selection and bulk decisions over the filtered
// selection.  IoC values are defanged for DISPLAY and COPY only: the canonical
// value is what the mutations and the export carry, and nothing here rewrites it.
//
// Accessibility: a real <table> (caption, scope="col", aria-sort on the sorted
// column), native checkboxes/inputs/buttons so Tab reaches every control, a
// visible focus ring, state as text (never colour alone) and a polite live
// region for the selection count and the copy feedback.  The page's existing
// shortcuts (j/k/a/r/u, Review.tsx) act on the focused entity row — focusing it
// calls onFocusEntity; a relationship row answers a/r/u itself (#1549) — and no shortcut fires while a field of the table has
// the focus (the page's handler ignores INPUT/SELECT/TEXTAREA): the field wins.

import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import type { Entity, Relationship } from '../types'
import {
  confPct, EVIDENCE_LABEL_HINT, heldTitle, SOURCE_LABEL, typeInk, typeLabel, typeSoft,
} from './review/tokens'
import { useReadOnly } from './review/readOnly'

export type TriageResource = 'entities' | 'relationships'
export type TriageAction = 'accept' | 'reject' | 'reset'
export type TriageState = 'pending' | 'accepted' | 'rejected'

/** IoC types whose value is defanged for display and copy — the same set the
 *  document matcher defangs (review/tokens.ts). */
const DEFANGABLE_TYPES = new Set(['domain', 'url', 'email', 'ipv4', 'ipv6'])

/** The display/copy form of an IoC value: `evil.com` → `evil[.]com`,
 *  `http://x/` → `hxxp://x/`, `https://x/` → `hxxps://x/` (#1200: the scheme's
 *  `s` is kept, as the Python twins and generateDefangedVariants do),
 *  `a@b.c` → `a[@]b[.]c`.  Purely presentational: the returned string is never
 *  stored and never sent to the API. */
export function defangDisplay(value: string, entityType?: string): string {
  if (!entityType || !DEFANGABLE_TYPES.has(entityType)) return value
  let v = value
  if (/^https?:\/\//i.test(v)) v = v.replace(/^http(s?):/i, 'hxxp$1:')
  if (v.includes('.')) v = v.split('.').join('[.]')
  if (v.includes('@')) v = v.replace('@', '[@]')
  return v
}

export interface TriageRow {
  id: string
  /** Entity value, or `source → target` for a relationship. */
  main: string
  /** Raw endpoints of a relationship, so each side defangs with its own type. */
  rawParts?: [string, string]
  /** Entity type when `main` is a single value (defang decision). */
  mainType?: string
  type: string
  state: TriageState
  confidence: number
  /** Source key (entities) or evidence label (relationships). */
  provenance: string
  /** Citation: a mention sentence, the context, or the relationship's evidence. */
  evidence: string
  heldReason: string | null
  auto: boolean
}

export function entityRow(e: Entity): TriageRow {
  const mention = e.mentions?.find(m => m.mapped !== false && m.sentence) ?? e.mentions?.[0]
  return {
    id: e.id,
    main: e.value,
    mainType: e.entity_type,
    type: e.entity_type,
    state: e.accepted === true ? 'accepted' : e.accepted === false ? 'rejected' : 'pending',
    confidence: e.confidence,
    provenance: e.source,
    evidence: mention?.sentence ?? e.context ?? '',
    heldReason: e.held_reason ?? null,
    auto: e.decision_origin === 'auto_policy' && e.accepted === true,
  }
}

export function relRow(r: Relationship): TriageRow {
  return {
    id: r.id,
    main: `${r.source_value} → ${r.target_value}`,
    rawParts: [r.source_value, r.target_value],
    type: r.relationship_type,
    state: r.accepted === true ? 'accepted' : r.accepted === false ? 'rejected' : 'pending',
    confidence: r.confidence,
    provenance: r.evidence_label ?? '',
    evidence: r.evidence_text ?? '',
    heldReason: r.held_reason ?? null,
    auto: false,
  }
}

export interface TriageFilter {
  text: string
  state: TriageState | 'all'
  type: string | 'all'
}
export type TriageSortKey = 'main' | 'type' | 'state' | 'confidence' | 'provenance'

const STATE_RANK: Record<TriageState, number> = { pending: 0, accepted: 1, rejected: 2 }

/** Rows matching the filters, then sorted (id as the stable tie-break).  Pure,
 *  so the perf test can drive it without rendering anything. */
export function filterSortRows(
  rows: readonly TriageRow[],
  filter: TriageFilter,
  sortKey: TriageSortKey,
  sortDir: 'asc' | 'desc',
): TriageRow[] {
  const text = filter.text.trim().toLowerCase()
  const out = rows.filter(r => {
    if (filter.state !== 'all' && r.state !== filter.state) return false
    if (filter.type !== 'all' && r.type !== filter.type) return false
    if (text && !`${r.main} ${r.type}`.toLowerCase().includes(text)) return false
    return true
  })
  const sign = sortDir === 'asc' ? 1 : -1
  return [...out].sort((a, b) => {
    let cmp: number
    if (sortKey === 'confidence') cmp = a.confidence - b.confidence
    else if (sortKey === 'state') cmp = STATE_RANK[a.state] - STATE_RANK[b.state]
    else cmp = a[sortKey].localeCompare(b[sortKey])
    if (cmp === 0) cmp = a.id < b.id ? -1 : a.id > b.id ? 1 : 0
    return cmp * sign
  })
}

interface Props {
  entities: Entity[]
  rels: Relationship[]
  focusedId?: string | null
  onFocusEntity?: (id: string | null) => void
  onAccept: (id: string) => void
  onReject: (id: string) => void
  onReset: (id: string) => void
  onBulkEntities: (ids: string[], action: TriageAction) => void
  onBulkRels: (ids: string[], action: TriageAction) => void
  /** Entity type of a value, so a relationship's endpoints defang when they are IoCs. */
  entityTypeOf?: (value: string) => string | undefined
}

const TT_CSS = `
.tt-wrap { flex: 1; min-height: 0; overflow: auto; padding: 10px 16px 24px; background: var(--bg); }
.tt-wrap :focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; border-radius: 4px; }
.tt-toolbar { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; padding-bottom: 10px; margin-bottom: 8px; border-bottom: 1px solid var(--rule-soft); }
.tt-seg { display: inline-flex; border: 1px solid var(--rule); border-radius: 7px; overflow: hidden; background: var(--bg-soft); }
.tt-seg button { display: flex; align-items: center; gap: 5px; padding: 4px 10px; font-size: 11px; font-weight: 500; border: none; cursor: pointer; background: transparent; color: var(--ink-3); }
.tt-seg button[aria-pressed="true"] { background: var(--accent-soft); color: var(--accent); }
.tt-field { display: flex; flex-direction: column; gap: 3px; font-size: 11px; color: var(--ink-3); }
.tt-field input, .tt-field select { font-size: 12px; padding: 4px 8px; border: 1px solid var(--rule); border-radius: 6px; background: var(--bg-elev); color: var(--ink); }
.tt-bulkbar { display: flex; align-items: center; gap: 8px; font-size: 12px; color: var(--ink-2); margin-left: auto; }
.tt-copy-note { font-size: 12px; color: var(--ink-2); background: var(--bg-soft); border: 1px solid var(--rule); border-radius: 6px; padding: 4px 10px; margin-bottom: 6px; word-break: break-all; }
.tt-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.tt-table caption { text-align: left; font-size: 12px; color: var(--ink-3); padding: 2px 0 8px; caption-side: top; }
.tt-table th { text-align: left; padding: 4px 8px; border-bottom: 2px solid var(--rule); font-size: 11px; color: var(--ink-3); background: var(--bg-soft); position: sticky; top: 0; }
.tt-th-btn { border: none; background: none; font: inherit; font-weight: 600; color: inherit; cursor: pointer; display: inline-flex; gap: 4px; align-items: center; padding: 2px 4px; border-radius: 4px; }
.tt-table td { padding: 5px 8px; border-bottom: 1px solid var(--rule-soft); vertical-align: top; }
.tt-table tbody tr:hover { background: var(--bg-soft); }
.tt-table tbody tr.tt-focused { background: var(--accent-soft); outline: 2px solid var(--accent); outline-offset: -2px; }
.tt-main { min-width: 180px; max-width: 340px; }
.tt-value { font-family: ui-monospace, monospace; font-size: 12px; word-break: break-all; }
.tt-copy { margin-left: 4px; padding: 0 5px; }
.tt-type { padding: 1px 7px; border-radius: 8px; font-size: 11px; white-space: nowrap; }
.tt-state { padding: 1px 7px; border-radius: 8px; font-size: 11px; font-weight: 600; }
.tt-state.tt-pending { background: color-mix(in oklab, var(--warn) 18%, transparent); color: var(--warn); }
.tt-state.tt-accepted { background: color-mix(in oklab, var(--ok) 16%, transparent); color: var(--ok); }
.tt-state.tt-rejected { background: color-mix(in oklab, var(--no) 14%, transparent); color: var(--no); }
.tt-badge { margin-left: 5px; padding: 1px 6px; border-radius: 8px; font-size: 10.5px; background: var(--bg-soft); color: var(--ink-3); border: 1px solid var(--rule); }
.tt-conf { font-variant-numeric: tabular-nums; color: var(--ink-2); }
.tt-prov { color: var(--ink-2); white-space: nowrap; }
.tt-evidence { max-width: 300px; color: var(--ink-2); font-size: 11.5px; overflow: hidden; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; }
.tt-sel { width: 30px; text-align: center; }
.tt-actions { white-space: nowrap; }
`

export default function TriageTable({
  entities, rels, focusedId, onFocusEntity,
  onAccept, onReject, onReset, onBulkEntities, onBulkRels, entityTypeOf,
}: Props) {
  const readOnly = useReadOnly()
  const [resource, setResource] = useState<TriageResource>('entities')
  const [filter, setFilter] = useState<TriageFilter>({ text: '', state: 'all', type: 'all' })
  const [sortKey, setSortKey] = useState<TriageSortKey>('main')
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('asc')
  // Explicit selection only: nothing is selected until the analyst ticks a row.
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [copyNote, setCopyNote] = useState<string | null>(null)
  const [focusedRel, setFocusedRel] = useState<string | null>(null)
  const copyTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
  const selectAllRef = useRef<HTMLInputElement>(null)

  // The copy note's timer must not outlive the table (#1636).
  useEffect(() => () => { if (copyTimer.current) clearTimeout(copyTimer.current) }, [])

  const allRows = useMemo<TriageRow[]>(
    () => (resource === 'entities' ? entities.map(entityRow) : rels.map(relRow)),
    [resource, entities, rels],
  )
  const types = useMemo(() => [...new Set(allRows.map(r => r.type))].sort(), [allRows])
  const rows = useMemo(
    () => filterSortRows(allRows, filter, sortKey, sortDir),
    [allRows, filter, sortKey, sortDir],
  )
  const rowIds = useMemo(() => new Set(rows.map(r => r.id)), [rows])

  // The selection only ever holds shown (filtered) rows: a filter or data
  // change prunes it, so a bulk acts on the filtered selection — the same
  // rule as the margin's selection (Marginalia.tsx).
  useEffect(() => {
    setSelected(prev => {
      const kept = new Set([...prev].filter(id => rowIds.has(id)))
      return kept.size === prev.size ? prev : kept
    })
  }, [rowIds])

  // The header checkbox's indeterminate state: some, but not all, shown rows.
  useEffect(() => {
    if (selectAllRef.current) {
      selectAllRef.current.indeterminate = selected.size > 0 && selected.size < rows.length
    }
  }, [selected, rows.length])

  const switchResource = (res: TriageResource) => {
    // The focused row belongs to the tab being left: a key must not write it unseen.
    setFocusedRel(null)
    onFocusEntity?.(null)
    setResource(res)
    setSelected(new Set())
    setFilter({ text: '', state: 'all', type: 'all' })
    setSortKey('main')
    setSortDir('asc')
  }

  const toggleSort = (key: TriageSortKey) => {
    if (sortKey === key) setSortDir(d => (d === 'asc' ? 'desc' : 'asc'))
    else { setSortKey(key); setSortDir('asc') }
  }

  const toggleSelect = (id: string) => setSelected(prev => {
    const next = new Set(prev)
    if (next.has(id)) next.delete(id)
    else next.add(id)
    return next
  })

  const allShownSelected = rows.length > 0 && rows.every(r => selected.has(r.id))
  const toggleSelectAll = () =>
    setSelected(allShownSelected ? new Set() : new Set(rows.map(r => r.id)))

  const bulk = (action: TriageAction) => {
    const ids = [...selected]
    if (ids.length === 0) return
    if (resource === 'entities') onBulkEntities(ids, action)
    else onBulkRels(ids, action)
    setSelected(new Set())
  }

  /** A held claim is accepted on its own card only (ADR-0082): the table says so
   *  instead of offering a button that does nothing. */
  const heldRel = (row: TriageRow) =>
    resource === 'relationships' && row.state === 'pending' && !!row.heldReason

  /** The page's a/r/u keys write the focused ENTITY, so a relationship row never
   *  hands its id to them: it keeps the focus here and answers the keys itself (#1549). */
  const onRowFocus = (row: TriageRow) => {
    setFocusedRel(resource === 'relationships' ? row.id : null)
    onFocusEntity?.(resource === 'relationships' ? null : row.id)
  }
  const onRowKey = (event: KeyboardEvent<HTMLTableRowElement>, row: TriageRow) => {
    if (resource !== 'relationships') return
    if (event.ctrlKey || event.metaKey || event.altKey) return
    if ((event.target as HTMLElement).tagName === 'INPUT') return
    const key = event.key.toLowerCase()
    if (!['a', 'r', 'u', 'j', 'k', 'arrowdown', 'arrowup'].includes(key)) return
    // Kept from the page's own listener: j/k would focus an entity this tab does
    // not show, and a/r/u would then write that entity as well as this row.
    event.stopPropagation()
    const action = ({ a: 'accept', r: 'reject', u: 'reset' } as Record<string, TriageAction>)[key]
    if (!action || readOnly || event.repeat) return
    event.preventDefault()
    if (action === 'accept' && heldRel(row)) {
      if (copyTimer.current) clearTimeout(copyTimer.current)
      setCopyNote('Held for review: accept it on its own card')
      copyTimer.current = setTimeout(() => setCopyNote(null), 4000)
      return
    }
    decideRow(row, action)
  }

  /** One row's decision.  onAccept/onReject/onReset are the ENTITY mutations:
   *  a relationship row goes through the relationship route instead (#1549). */
  const decideRow = (row: TriageRow, action: TriageAction) => {
    if (action === 'accept' && heldRel(row)) return
    if (resource === 'relationships') onBulkRels([row.id], action)
    else if (action === 'accept') onAccept(row.id)
    else if (action === 'reject') onReject(row.id)
    else onReset(row.id)
  }

  /** The defanged display form of a row's main value — also exactly what the
   *  copy button writes to the clipboard (plain text, never HTML, never the
   *  canonical value). */
  const rowDisplay = (row: TriageRow): string => {
    if (row.rawParts) {
      const [s, t] = row.rawParts
      return `${defangDisplay(s, entityTypeOf?.(s))} → ${defangDisplay(t, entityTypeOf?.(t))}`
    }
    return defangDisplay(row.main, row.mainType)
  }

  const copyRow = async (row: TriageRow) => {
    const text = rowDisplay(row)
    if (copyTimer.current) clearTimeout(copyTimer.current)
    try {
      if (!navigator.clipboard?.writeText) throw new Error('clipboard unavailable')
      await navigator.clipboard.writeText(text)
      setCopyNote(`Copied the defanged value: ${text}`)
    } catch {
      // No silent failure: the defanged value is shown so it can be copied by hand.
      setCopyNote(`Clipboard unavailable — copy by hand: ${text}`)
    }
    copyTimer.current = setTimeout(() => setCopyNote(null), 4000)
  }

  const columns: { key: TriageSortKey; label: string }[] = [
    { key: 'main', label: resource === 'entities' ? 'Value' : 'Relationship' },
    { key: 'type', label: 'Type' },
    { key: 'state', label: 'State' },
    { key: 'confidence', label: 'Conf.' },
    { key: 'provenance', label: resource === 'entities' ? 'Source' : 'Evidence label' },
  ]

  const provenanceLabel = (row: TriageRow): { label: string; hint: string } => {
    if (resource === 'entities') return SOURCE_LABEL[row.provenance] ?? { label: row.provenance, hint: '' }
    return { label: row.provenance || '—', hint: EVIDENCE_LABEL_HINT }
  }

  const filtersActive = filter.text !== '' || filter.state !== 'all' || filter.type !== 'all'
  // selection + sortable columns + citation + (actions when writable)
  const colCount = columns.length + 1 + (readOnly ? 0 : 2)

  return (
    <div className="tt-wrap">
      <style>{TT_CSS}</style>

      <div className="tt-toolbar">
        <div className="tt-seg" role="group" aria-label="Rows to triage">
          {(['entities', 'relationships'] as const).map(res => (
            <button
              key={res}
              aria-pressed={resource === res}
              onClick={() => switchResource(res)}
            >
              {res === 'entities' ? `Entities (${entities.length})` : `Relationships (${rels.length})`}
            </button>
          ))}
        </div>

        <label className="tt-field">
          Filter rows
          <input
            type="search"
            value={filter.text}
            placeholder="value, type…"
            aria-label="Filter rows by text"
            onChange={e => setFilter(f => ({ ...f, text: e.target.value }))}
          />
        </label>
        <label className="tt-field">
          State
          <select
            value={filter.state}
            aria-label="Filter by state"
            onChange={e => setFilter(f => ({ ...f, state: e.target.value as TriageFilter['state'] }))}
          >
            <option value="all">All states</option>
            <option value="pending">Pending</option>
            <option value="accepted">Accepted</option>
            <option value="rejected">Rejected</option>
          </select>
        </label>
        <label className="tt-field">
          Type
          <select
            value={filter.type}
            aria-label="Filter by type"
            onChange={e => setFilter(f => ({ ...f, type: e.target.value }))}
          >
            <option value="all">All types</option>
            {types.map(t => <option key={t} value={t}>{typeLabel(t)}</option>)}
          </select>
        </label>
        {filtersActive && (
          <button className="btn-ghost" onClick={() => setFilter({ text: '', state: 'all', type: 'all' })}>
            Clear filters
          </button>
        )}

        {!readOnly && (
          <div className="tt-bulkbar">
            <span role="status" aria-live="polite">
              {selected.size} of {rows.length} shown rows selected
            </span>
            <button className="btn-ghost" disabled={selected.size === 0} onClick={() => bulk('accept')}>
              Accept selected
            </button>
            <button className="btn-ghost" disabled={selected.size === 0} onClick={() => bulk('reject')}>
              Reject selected
            </button>
            <button className="btn-ghost" disabled={selected.size === 0} onClick={() => bulk('reset')}>
              Reset selected
            </button>
          </div>
        )}
      </div>

      {copyNote && <div role="status" className="tt-copy-note">{copyNote}</div>}

      <table className="tt-table">
        <caption>
          {resource === 'entities' ? 'Entities' : 'Relationships'} of this report: {rows.length} shown of {allRows.length}
          {rows.length === 0 && allRows.length > 0 ? ' — no row matches the filters' : ''}
        </caption>
        <thead>
          <tr>
            {!readOnly && (
              <th scope="col" className="tt-sel">
                <input
                  ref={selectAllRef}
                  type="checkbox"
                  aria-label="Select all shown rows"
                  checked={allShownSelected}
                  onChange={toggleSelectAll}
                />
              </th>
            )}
            {columns.map(col => (
              <th
                key={col.key}
                scope="col"
                aria-sort={sortKey === col.key ? (sortDir === 'asc' ? 'ascending' : 'descending') : undefined}
              >
                <button
                  className="tt-th-btn"
                  onClick={() => toggleSort(col.key)}
                  aria-label={`Sort by ${col.label}${sortKey === col.key ? `, currently ${sortDir === 'asc' ? 'ascending' : 'descending'}` : ''}`}
                >
                  {col.label}
                  <span aria-hidden="true">{sortKey === col.key ? (sortDir === 'asc' ? '▲' : '▼') : '↕'}</span>
                </button>
              </th>
            ))}
            <th scope="col">Citation</th>
            {!readOnly && <th scope="col">Actions</th>}
          </tr>
        </thead>
        <tbody>
          {rows.map(row => {
            const prov = provenanceLabel(row)
            // Displayed and labelled with the defanged form only — the canonical
            // value never reaches the screen or an aria-label, only the mutations (by id).
            const disp = rowDisplay(row)
            return (
              <tr
                key={row.id}
                data-row-id={row.id}
                className={(resource === 'relationships' ? focusedRel : focusedId) === row.id ? 'tt-focused' : undefined}
                onFocusCapture={() => onRowFocus(row)}
                onKeyDown={event => onRowKey(event, row)}
              >
                {!readOnly && (
                  <td className="tt-sel">
                    <input
                      type="checkbox"
                      aria-label={`Select row ${disp}`}
                      checked={selected.has(row.id)}
                      onChange={() => toggleSelect(row.id)}
                    />
                  </td>
                )}
                <td className="tt-main">
                  <span className="tt-value" title={disp}>{disp}</span>
                  <button
                    className="mbtn tt-copy"
                    onClick={() => void copyRow(row)}
                    title="Copy the defanged value (plain text)"
                    aria-label={`Copy defanged value of ${disp}`}
                  >⧉</button>
                </td>
                <td>
                  <span className="tt-type" style={{ color: typeInk(row.type), background: typeSoft(row.type) }}>
                    {typeLabel(row.type)}
                  </span>
                </td>
                <td>
                  <span className={`tt-state tt-${row.state}`}>{row.state}</span>
                  {row.state === 'pending' && row.heldReason && (
                    <span className="tt-badge" title={heldTitle(row.heldReason)}>held</span>
                  )}
                  {row.auto && (
                    <span className="tt-badge" title="Accepted automatically (high confidence), not by an analyst">auto</span>
                  )}
                </td>
                <td className="tt-conf">{confPct(row.confidence)}</td>
                <td className="tt-prov" title={prov.hint}>{prov.label}</td>
                <td className="tt-evidence">{row.evidence || '—'}</td>
                {!readOnly && (
                  <td className="tt-actions">
                    <button
                      className={`mbtn ok ${row.state === 'accepted' ? 'on' : ''}`}
                      onClick={() => decideRow(row, row.state === 'accepted' ? 'reset' : 'accept')}
                      disabled={heldRel(row)}
                      title={heldRel(row) ? 'Held for review: accept it on its own card' : 'Accept (A)'}
                      aria-label={`Accept ${disp}`}
                    >✓</button>
                    <button
                      className={`mbtn no ${row.state === 'rejected' ? 'on' : ''}`}
                      onClick={() => decideRow(row, row.state === 'rejected' ? 'reset' : 'reject')}
                      title="Reject (R)"
                      aria-label={`Reject ${disp}`}
                    >✗</button>
                    <button
                      className="mbtn"
                      onClick={() => decideRow(row, 'reset')}
                      title="Reset to pending (U)"
                      aria-label={`Reset ${disp} to pending`}
                    >↺</button>
                  </td>
                )}
              </tr>
            )
          })}
          {rows.length === 0 && (
            <tr>
              <td colSpan={colCount}>
                {allRows.length === 0 ? 'No rows in this report yet.' : 'No row matches the current filters.'}
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  )
}
