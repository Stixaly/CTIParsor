import { useMemo } from 'react'
import type { Entity } from '../../types'
import { heldPending, typeDot, typeLabel } from './tokens'
import { useReadOnly } from './readOnly'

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
}

/** 5000 → "5 000" (the rail's "5 000 / N" of #1402). */
const fmt = (n: number) => n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ' ')

export default function TypeRail({
  entities, activeTypes, toggleType,
  onAcceptAllOfType, onRejectAllOfType, truncated = false, serverTotal = null, onClose,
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
                    disabled={truncated}
                    title={truncated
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
                  disabled={truncated}
                  title={truncated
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
