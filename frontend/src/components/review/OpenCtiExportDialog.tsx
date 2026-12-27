// OpenCTI export dialog: an analyst chooses an administered destination,
// previews the stored validated bundle, then exports it.  Calibré sur
// DuplicateImportDialog: <dialog> natif, aria-modal/labelledby/describedby,
// focus initial et retour, Échap.  Tout texte venant du serveur (même une
// erreur d'OpenCTI) est rendu en texte React, jamais HTML.
import { useEffect, useId, useRef } from 'react'
import type { DestinationChoice, ExportPreview, ExportResult } from '../../types'

interface Props {
  jobId: string
  /** Administered destinations, name + max_tlp + max_pap, sorted by name. */
  destinations: DestinationChoice[]
  /** The destination the preview is for (null when none). */
  selected: DestinationChoice | null
  /** The preview for `selected` (null when none). */
  preview: ExportPreview | null
  /** True while the push is in flight. */
  exporting: boolean
  /** A server error to show, or null. */
  error: string | null
  /** The export result after a successful push (dialog stays open to show it). */
  result: ExportResult | null
  /** A list error: the destination list could not be fetched. */
  listError: string | null
  /** True while the destination list is being fetched: the dialog shows its
   *  loading status instead of the "none configured" message or a selector
   *  (#1142 bug hunt 2, B1). */
  listLoading: boolean
  /** The element to return focus to when the dialog closes. */
  restoreFocus: HTMLElement | null
  onClose: () => void
  /** Choose a destination: clears any preview. */
  onSelect: (dest: DestinationChoice | null) => void
  /** Preview the stored bundle for the chosen destination. */
  onPreview: (dest: DestinationChoice) => void
  /** Export the previewed bundle. */
  onExport: () => void
}

function stateLabel(state: ExportPreview['objects'][number]['state']) {
  return {
    new: 'New',
    joins: 'Joins',
    ambiguous: 'Ambiguous',
    unverified: 'Unverified',
  }[state]
}

export default function OpenCtiExportDialog({
  destinations, selected, preview, exporting, error, result, listError, listLoading,
  restoreFocus, onClose, onSelect, onPreview, onExport,
}: Props) {
  const dialog = useRef<HTMLDialogElement>(null)
  const cancel = useRef<HTMLButtonElement>(null)
  const title = useRef<HTMLHeadingElement>(null)
  const descriptionId = useId()
  const titleId = useId()

  useEffect(() => {
    const element = dialog.current
    if (!element) return
    element.showModal()
    cancel.current?.focus()
    return () => {
      element.close()
      // Do not steal focus from the page after the dialog closes.
      if (document.activeElement === document.body) restoreFocus?.focus()
    }
  }, [restoreFocus])

  useEffect(() => {
    if (exporting) cancel.current?.focus()
  }, [exporting])

  return (
    <dialog
      ref={dialog}
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={descriptionId}
      onCancel={event => {
        // Closing goes through the parent's state, never natively (focus return).
        // During an export Échap does nothing, like the disabled Close button (#1142).
        event.preventDefault()
        if (!exporting) onClose()
      }}
      style={{
        width: 'min(640px, calc(100% - 32px))', maxHeight: 'calc(100% - 32px)', padding: 20,
        border: '1px solid var(--rule)', borderRadius: 16, background: 'var(--bg-elev)',
        color: 'var(--ink)', boxShadow: 'var(--shadow-pop)', overflowWrap: 'anywhere',
      }}
    >
      <h2 id={titleId} ref={title} tabIndex={-1}>Export to OpenCTI</h2>
      {listLoading && listError == null ? (
        // Loading is its own visible state — not "0 results", not an error (#1142).
        <p id={descriptionId} role="status">Loading destinations…</p>
      ) : (
        <p id={descriptionId}>
          {listError != null
            ? String(listError)
            : destinations.length === 0
              ? 'No OpenCTI destination is configured; ask an administrator.'
              : 'Choose a destination, preview the bundle, then export.'}
        </p>
      )}
      {listError != null && (
        <p role="alert">{String(listError)}</p>
      )}
      {result != null && (
        <section style={{ marginTop: 16 }}>
          <p role="status">
            {`Export to ${result.destination} — ${result.status} (` +
            `${result.attempts} attempt${result.attempts > 1 ? 's' : ''}).`}
          </p>
          {result.result != null && (
            <p>
              {(() => {
                const r = result.result as { imported?: unknown[]; refused?: unknown[] }
                return `Imported: ${Array.isArray(r.imported) ? r.imported.length : 0} · Refused: ${Array.isArray(r.refused) ? r.refused.length : 0}`
              })()}
            </p>
          )}
        </section>
      )}
      {result == null && listError == null && destinations.length > 0 && !listLoading && (
        <>
          <select
            value={selected ? selected.name : ''}
            onChange={event => onSelect(destinations.find(d => d.name === event.target.value) ?? null)}
          >
            <option value="">— Choose a destination —</option>
            {destinations.map(dest => (
              <option key={dest.name} value={dest.name}>
                {dest.name} · TLP:{dest.max_tlp} · PAP:{dest.max_pap}
              </option>
            ))}
          </select>
          {selected && !preview && !exporting && (
            <button disabled={exporting} onClick={() => onPreview(selected)}>
              Preview
            </button>
          )}
          {preview && preview.destination === selected?.name && selected && (
            <>
              <p>
                {`New ${preview.counts.new} · joins ${preview.counts.joins} · ambiguous ${preview.counts.ambiguous} · unverified ${preview.counts.unverified}`}
              </p>
              {preview.objects.length > 0 && (
                <ul style={{ paddingInlineStart: 20 }}>
                  {preview.objects.map((obj, i) => (
                    <li key={i}>
                      {obj.name ?? obj.type}{obj.state !== 'new' && ` (${stateLabel(obj.state)})`}
                      {obj.state === 'joins' && obj.opencti_name != null && ` — joins ${obj.opencti_name}`}
                      {(obj.state === 'unverified' || obj.state === 'new') && obj.reason != null && ` — ${obj.reason}`}
                    </li>
                  ))}
                </ul>
              )}
              <button disabled={exporting} onClick={onExport}>
                {exporting ? 'Exporting…' : 'Export'}
              </button>
            </>
          )}
        </>
      )}
      {error != null && <p role="alert">{error}</p>}
      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
        <button type="button" className="btn-ghost" ref={cancel} disabled={exporting} onClick={onClose}>
          Close
        </button>
      </div>
    </dialog>
  )
}
