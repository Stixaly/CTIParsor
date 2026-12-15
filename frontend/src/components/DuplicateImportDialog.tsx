import { useEffect, useId, useRef } from 'react'
import type { DuplicateImportDetail, ImportSettings } from '../api/client'

interface Props {
  detail: DuplicateImportDetail
  recapturesUrl: boolean
  pending: boolean
  error: string | null
  onCreate: () => void
  onCancel: () => void
  restoreFocus: HTMLElement | null
}

function scopeLabel(scope: ImportSettings['extraction_scope']) {
  return scope ? `${scope.preset} (${scope.types.join(', ')})` : 'Everything'
}

function comparison(report: ImportSettings, requested: ImportSettings) {
  const scopeTypes = (scope: ImportSettings['extraction_scope']) =>
    JSON.stringify(scope ? [...scope.types].sort() : null)
  return [
    { label: 'TLP', before: report.tlp_level ?? 'Default', after: requested.tlp_level ?? 'Default',
      differs: report.tlp_level !== requested.tlp_level },
    { label: 'PAP', before: report.pap_level ?? 'None', after: requested.pap_level ?? 'None',
      differs: report.pap_level !== requested.pap_level },
    { label: 'Extraction scope', before: scopeLabel(report.extraction_scope), after: scopeLabel(requested.extraction_scope),
      differs: scopeTypes(report.extraction_scope) !== scopeTypes(requested.extraction_scope) },
    { label: 'Pipeline mode', before: report.pipeline_mode, after: requested.pipeline_mode,
      differs: report.pipeline_mode !== requested.pipeline_mode },
  ]
}

export default function DuplicateImportDialog({ detail, recapturesUrl, pending, error, onCreate, onCancel, restoreFocus }: Props) {
  const dialog = useRef<HTMLDialogElement>(null)
  const cancel = useRef<HTMLButtonElement>(null)
  const title = useRef<HTMLHeadingElement>(null)
  const titleId = useId()
  const descriptionId = useId()

  useEffect(() => {
    const element = dialog.current
    if (!element) return
    element.showModal()
    cancel.current?.focus()
    return () => {
      element.close()
      // Do not steal focus from the progress dialog after successful creation.
      if (document.activeElement === document.body) restoreFocus?.focus()
    }
  }, [restoreFocus])

  useEffect(() => {
    if (pending) title.current?.focus()
    else if (error) cancel.current?.focus()
  }, [pending, error])

  return (
    <dialog
      ref={dialog}
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={descriptionId}
      onCancel={event => {
        event.preventDefault()
        if (!pending) onCancel()
      }}
      style={{
        width: 'min(640px, calc(100% - 32px))', maxHeight: 'calc(100% - 32px)', padding: 20,
        border: '1px solid var(--rule)', borderRadius: 16, background: 'var(--bg-elev)',
        color: 'var(--ink)', boxShadow: 'var(--shadow-pop)', overflowWrap: 'anywhere',
      }}
    >
      <h2 id={titleId} ref={title} tabIndex={-1}>Identical report found</h2>
      <p id={descriptionId}>
        {detail.total === 1 ? 'One report has' : `${detail.total} reports have`} identical content.
        {detail.total > detail.reports.length && ` Showing the ${detail.reports.length} most recent.`}
        {' '}Analyze anyway to start a new report with your settings.
        {recapturesUrl && ' The page will be captured again and may have changed.'}
      </p>
      <ul style={{ paddingInlineStart: 20 }}>
        {detail.reports.map(report => (
          <li key={report.id} style={{ marginBlock: 12 }}>
            <strong>{report.filename}</strong>
            <div>{report.status} · <time dateTime={report.created_at}>{report.created_at.slice(0, 10)}</time></div>
            <ul style={{ paddingInlineStart: 20 }}>
              {comparison(report, detail.requested).map(({ label, before, after, differs }) => (
                <li key={label}>
                  {label}: {differs ? <strong>{before} → {after} (requested)</strong> : before}
                </li>
              ))}
            </ul>
            {pending ? <span>Open existing report</span> : (
              <a href={`/review/${encodeURIComponent(report.id)}`}>
                Open existing report<span className="sr-only">: {report.filename}</span>
              </a>
            )}
          </li>
        ))}
      </ul>
      {error && <p role="alert">{error}</p>}
      {pending && <p role="status">Creating a new report…</p>}
      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
        <button type="button" className="btn-ghost" ref={cancel} disabled={pending} onClick={onCancel}>Cancel</button>
        <button type="button" className="btn-primary" disabled={pending} onClick={onCreate}>Analyze anyway</button>
      </div>
    </dialog>
  )
}
