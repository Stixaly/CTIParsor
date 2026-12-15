import { errorDetail } from '../../api/client'
import type { BundleLint } from '../../types'
import { asArray, isRecord, ownGet, safeText } from './buildGraphData'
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
  const countsObj = isRecord(result?.counts) ? result.counts : null
  const notEvalObj = isRecord(result?.not_evaluated) ? result.not_evaluated : null
  const truncatedObj = isRecord(result?.truncated) ? result.truncated : null
  const total = countsObj
    ? Object.values(countsObj).reduce<number>((sum, count) => sum + (typeof count === 'number' && Number.isFinite(count) ? count : 0), 0)
    : 0
  const findings = asArray(result?.findings).filter(isRecord)
  return (
    <>
      <PanelHeader kicker="STIX 2.1" title="Consistency" onClose={onClose} />
      <div style={{ overflowY: 'auto', padding: '12px 16px', fontSize: 11, overflowWrap: 'anywhere' }}>
        {loading ? (
          <Note tone="info">Checking…</Note>
        ) : error ? (
          <Note tone="no">Check failed: {errorDetail(error)}</Note>
        ) : typeof result?.bundle_error === 'string' && result.bundle_error ? (
          <Note tone="no">Check failed: {result.bundle_error}</Note>
        ) : result && (
          <>
            <Note tone="info">{total} finding{total === 1 ? '' : 's'}</Note>
            <ul aria-label="Counts per rule" style={{ paddingLeft: 16 }}>
              {Object.entries(countsObj ?? {}).map(([rule, count]) => {
                const notEval = notEvalObj ? ownGet(notEvalObj, rule) : undefined
                const notEvalText = typeof notEval === 'string' && notEval ? notEval : null
                const isTruncated = Boolean(truncatedObj && ownGet(truncatedObj, rule))
                return (
                  <li key={rule}>
                    <strong>{rule}</strong>{': '}
                    {notEvalText
                      ? <>Not evaluated — {notEvalText}</>
                      : <>{safeText(count)}{isTruncated && ' (list truncated)'}</>}
                  </li>
                )
              })}
            </ul>
            {typeof result.skipped_objects === 'number' && result.skipped_objects > 0 && <p>Objects skipped: {result.skipped_objects}</p>}
            {typeof result.unparsable_dates === 'number' && result.unparsable_dates > 0 && <p>Unparsable dates: {result.unparsable_dates}</p>}
            {findings.map((f, index) => {
              const rule = safeText(f.rule)
              const severity = f.severity === 'warning' ? 'warning' : 'info'
              const message = safeText(f.message)
              const objectIds = asArray(f.object_ids).filter((id): id is string => typeof id === 'string')
              return (
                <Note key={index} tone={severity === 'warning' ? 'warn' : 'info'}>
                  <div><strong>{rule}</strong> · {severity === 'warning' ? 'Warning' : 'Info'}</div>
                  <div>{message}</div>
                  {objectIds.map((id, i) => (
                    <div key={i}>
                      {canPick(id)
                        ? <button className="btn-ghost" title={id} onClick={() => onPick(id)}>{labelOf(id)}</button>
                        : <span title={id}>{labelOf(id)} — not in the graph</span>}
                    </div>
                  ))}
                </Note>
              )
            })}
          </>
        )}
      </div>
    </>
  )
}
