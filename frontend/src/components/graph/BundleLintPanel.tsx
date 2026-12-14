import { errorDetail } from '../../api/client'
import type { BundleLint } from '../../types'
import { Note, PanelHeader } from './BundlePanels'

interface Props {
  loading: boolean
  result?: BundleLint
  error: Error | null
  labelOf: (id: string) => string
  canPick: (id: string) => boolean
  onPick: (id: string) => void
  onClose: () => void
}

export function BundleLintPanel({ loading, result, error, labelOf, canPick, onPick, onClose }: Props) {
  const total = Object.values(result?.counts ?? {}).reduce((sum, count) => sum + count, 0)
  return (
    <>
      <PanelHeader kicker="STIX 2.1" title="Consistency" onClose={onClose} />
      <div style={{ overflowY: 'auto', padding: '12px 16px', fontSize: 11, overflowWrap: 'anywhere' }}>
        {loading ? (
          <Note tone="info">Checking…</Note>
        ) : error ? (
          <Note tone="no">Check failed: {errorDetail(error)}</Note>
        ) : result?.bundle_error ? (
          <Note tone="no">Check failed: {result.bundle_error}</Note>
        ) : result && (
          <>
            <Note tone="info">{total} finding{total === 1 ? '' : 's'}</Note>
            <ul aria-label="Counts per rule" style={{ paddingLeft: 16 }}>
              {Object.entries(result.counts).map(([rule, count]) => (
                <li key={rule}>
                  <strong>{rule}</strong>{': '}
                  {result.not_evaluated[rule]
                    ? <>Not evaluated — {result.not_evaluated[rule]}</>
                    : <>{count}{result.truncated[rule] && ' (list truncated)'}</>}
                </li>
              ))}
            </ul>
            {result.skipped_objects > 0 && <p>Objects skipped: {result.skipped_objects}</p>}
            {result.unparsable_dates > 0 && <p>Unparsable dates: {result.unparsable_dates}</p>}
            {result.findings.map(({ rule, severity, message, object_ids }, index) => (
              <Note key={index} tone={severity === 'warning' ? 'warn' : 'info'}>
                <div><strong>{rule}</strong> · {severity === 'warning' ? 'Warning' : 'Info'}</div>
                <div>{message}</div>
                {object_ids.map((id, i) => (
                  <div key={i}>
                    {canPick(id)
                      ? <button className="btn-ghost" title={id} onClick={() => onPick(id)}>{labelOf(id)}</button>
                      : <span title={id}>{labelOf(id)} — not in the graph</span>}
                  </div>
                ))}
              </Note>
            ))}
          </>
        )}
      </div>
    </>
  )
}
