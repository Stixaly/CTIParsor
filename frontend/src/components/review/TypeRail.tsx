import { useMemo } from 'react'
import type { Entity, UnlinkedReason } from '../../types'
import { heldPending, typeDot, typeLabel } from './tokens'
import { useReadOnly } from './readOnly'

/** Why the malware filter cannot be used: the server's reason, or one the page sees itself (#1394). */
export type UnlinkedBlock = UnlinkedReason | 'list_truncated' | 'request_failed'

interface Props {
  entities: Entity[]
  activeTypes: string[]
  toggleType: (t: string) => void
  onAcceptAllOfType: (t: string) => void
  onRejectAllOfType: (t: string) => void   // bulk-reject all pending of this type
  /** #1402 — the server's entity list was cut (LIST_CAP): only `entities.length`
   *  rows were received out of `serverTotal`. The by-type action is ambiguous then,
   *  so its buttons are disabled and the rail announces "received / total". */
  truncated?: boolean
  serverTotal?: number | null
  /** Closes the rail when a narrow window shows it as a drawer; the button
   *  is only displayed there (index.css, RESPONSIVE). */
  onClose?: () => void
  /** #1394 — the malware rows no relationship of the bundle cites: their count (null while unknown),
   *  whether the filter is on, why it is suspended (null when it can be used), and its toggle.
   *  Without `onToggleUnlinked` the rail shows no such checkbox. */
  unlinkedCount?: number | null
  unlinkedActive?: boolean
  unlinkedSuspended?: UnlinkedBlock | null
  onToggleUnlinked?: () => void
  /** #1394 — the by-type actions are off while the unlinked filter is on: they cover every row of a type. */
  bulkDisabled?: boolean
}

/** 5000 → "5 000" (the rail's "5 000 / N" of #1402). */
const fmt = (n: number) => n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ' ')

/** Why the malware filter cannot be used, in words for the analyst (#1394). */
const UNLINKED_REASON: Record<UnlinkedBlock, string> = {
  bundle_missing: 'No bundle is stored yet: finalize the report first.',
  bundle_invalid: 'The stored bundle is refused or cannot be read.',
  bundle_stale: 'Rows changed since the bundle was built: rebuild it to use the filter.',
  ledger_unavailable: 'The bundle has no usable mapping ledger: rebuild it.',
  relations_disabled: 'Stage 3 did not run on this report, so its relations are not known.',
  relations_degraded: 'The run read only part of the report, or Stage 3 failed: some relations may be missing.',
  relations_unknown: 'The run has no readable stage report: it is not known what Stage 3 read.',
  list_truncated: 'Only part of the entities is loaded, so the filter would hide some of them.',
  request_failed: 'The answer could not be read: reload the page in a minute.',
}

const BULK_OFF = 'Off while the malware filter is on: the by-type action covers every row of the type'

export default function TypeRail({
  entities, activeTypes, toggleType,
  onAcceptAllOfType, onRejectAllOfType, truncated = false, serverTotal = null, onClose,
  unlinkedCount = null, unlinkedActive = false, unlinkedSuspended = null, onToggleUnlinked,
  bulkDisabled = false,
}: Props) {
  const readOnly = useReadOnly()
  const counts = useMemo(() => {
    // `held`: pending rows the pipeline held back (ADR-0082) — a type's
    // accept skips them, so its button counts only the others.
    const m: Record<string, { total: number; pending: number; held: number }> = {}
    entities.forEach(e => {
      if (!m[e.entity_type]) m[e.entity_type] = { total: 0, pending: 0, held: 0 }
      m[e.entity_type].total++
      if (e.accepted === null) m[e.entity_type].pending++
      if (heldPending(e)) m[e.entity_type].held++
    })
    return m
  }, [entities])

  const types = Object.keys(counts).sort((a, b) => counts[b].total - counts[a].total)

  return (
    <nav className="type-rail">
      <div className="rail-title">
        Filter
        {truncated && serverTotal != null && (
          <span
            className="rail-truncated"
            style={{ fontSize: 11, opacity: 0.75 }}
            title={`Only ${fmt(entities.length)} of ${fmt(serverTotal)} entities are loaded: the server list is capped (#1402)`}
          >
            {fmt(entities.length)} / {fmt(serverTotal)}
          </span>
        )}
        {onClose && (
          <button className="drawer-close" onClick={onClose} aria-label="Close filters">×</button>
        )}
      </div>
      {onToggleUnlinked && (
        <div className="rail-unlinked">
          <label title={unlinkedSuspended ? UNLINKED_REASON[unlinkedSuspended] : undefined}>
            <input
              type="checkbox"
              checked={unlinkedActive}
              disabled={unlinkedSuspended != null || unlinkedCount == null}
              onChange={onToggleUnlinked}
            />
            {' '}Malware without a relationship ({unlinkedCount ?? '…'})
          </label>
          {unlinkedSuspended && (
            <p className="rail-unlinked-reason" style={{ fontSize: 11, opacity: 0.75, margin: '4px 0' }}>
              {UNLINKED_REASON[unlinkedSuspended]}
            </p>
          )}
        </div>
      )}
      {types.map(t => {
        const c = counts[t]
        const active = activeTypes.includes(t)
        return (
          <div key={t} className={`rail-row ${active ? 'rail-on' : ''}`}>
            {/* Type chip — click to filter the document view */}
            <button
              className="rail-chip"
              onClick={() => toggleType(t)}
              title={truncated
                ? `${typeLabel(t)} — only ${fmt(entities.length)} of ${fmt(serverTotal ?? entities.length)} entities loaded, this count is a lower bound (#1402)`
                : typeLabel(t)}
            >
              <span className="rail-dot" style={{ background: typeDot(t) }} />
              <span className="rail-label">{typeLabel(t)}</span>
              <span className="rail-count">{c.total}{truncated ? '…' : ''}</span>
            </button>

            {/* Bulk action buttons — only visible when there are pending entities.
             *  #1402: disabled while the list is truncated (the server answers 409):
             *  the perimeter announced here is not the perimeter the action would cover. */}
            {c.pending > 0 && !readOnly && (
              <div className="rail-bulk">
                {c.pending > c.held && (
                  <button
                    className="rail-accept"
                    disabled={truncated || bulkDisabled}
                    title={bulkDisabled ? BULK_OFF : truncated
                      ? `List incomplete: only ${fmt(entities.length)} of ${fmt(serverTotal ?? entities.length)} entities are loaded — the by-type action is disabled until the whole list is available (#1402)`
                      : `Accept all ${c.pending - c.held} pending ${typeLabel(t)}`
                        + (c.held ? ` (${c.held} held for review: accept those on their own cards)` : '')}
                    onClick={() => onAcceptAllOfType(t)}
                  >
                    ✓ {c.pending - c.held}
                  </button>
                )}
                <button
                  className="rail-reject"
                  disabled={truncated || bulkDisabled}
                  title={bulkDisabled ? BULK_OFF : truncated
                    ? `List incomplete: only ${fmt(entities.length)} of ${fmt(serverTotal ?? entities.length)} entities are loaded — the by-type action is disabled until the whole list is available (#1402)`
                    : `Reject all ${c.pending} pending ${typeLabel(t)}`}
                  onClick={() => onRejectAllOfType(t)}
                >
                  ✗
                </button>
              </div>
            )}
          </div>
        )
      })}
    </nav>
  )
}
