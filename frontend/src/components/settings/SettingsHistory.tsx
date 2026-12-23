// The history of the LLM settings on the Administration page (ADR-0150, #1449): the
// revisions, a comparison of two of them, and the restore of an earlier one. A restore
// opens its preview first; the administrator leaves out the refused fields, then restores.
// Every call goes through src/api/llmSettings.ts.

import { useEffect, useRef, useState } from 'react'
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { errorDetail } from '../../api/client'
import {
  fetchComparison, fetchRevisions, KEY_LABELS, ocrChangeRows, previewRestore, restoreRevision, RestoreRefusedError,
  type RestorePreview, type RevisionChange, type SettingValue, visionChangeRows,
} from '../../api/llmSettings'
import { buttonStyle, cell, inputStyle, when } from '../TokenPanel'

const REASON_MAX = 450

const SOURCE_LABELS: Record<string, string> = {
  revision: 'revision',
  deployment: 'deployment',
  default: 'default',
}

/** A value with its unit; null is the deployment's value, and false or 0 are shown as they are. */
function valueText(value: SettingValue, unit: string): string {
  if (value === null) return "deployment's value"
  return typeof value === 'number' && unit ? `${value} ${unit}` : String(value)
}

/** A value an analysis would use: null is a setting that is not sent to the model server. */
function effectiveText(value: SettingValue, unit: string): string {
  return value === null ? 'not set' : valueText(value, unit)
}

/** The name of a setting, with a note when the registry no longer holds it. The figures and the OCR language are
 *  named in words, as the registry does not hold them (#1452). */
function keyText(change: RevisionChange): string {
  const name = KEY_LABELS[change.key] ?? change.key
  return change.administrable ? name : `${name} (no longer in the registry)`
}

function refusalText(errors: Record<string, string>): string {
  const parts = Object.entries(errors).map(([name, message]) => `${name}: ${message}`)
  return parts.length > 0 ? `The restore was not done. ${parts.join(' ')}` : 'The restore was not done.'
}

interface RestoreVars {
  revision: number
  expected: number | null
  reason: string
  leaveOut: string[]
}

/** The changes of one revision, one line each. */
function ChangeList({ changes }: { changes: RevisionChange[] }) {
  if (changes.length === 0) return <span style={{ color: 'var(--ink-3)' }}>none</span>
  return (
    <ul style={{ margin: 0, paddingLeft: 16 }}>
      {changes.map(c => (
        <li key={c.key}>
          <code style={{ fontSize: 12 }}>{keyText(c)}</code>: {valueText(c.old_value, c.unit)} → {valueText(c.new_value, c.unit)}
        </li>
      ))}
    </ul>
  )
}

/** The history of the LLM settings, for an administrator. */
export default function SettingsHistory() {
  const qc = useQueryClient()
  const list = useInfiniteQuery({
    queryKey: ['settings', 'llm', 'revisions'],
    queryFn: ({ pageParam }) => fetchRevisions(pageParam),
    initialPageParam: undefined as number | undefined,
    getNextPageParam: last => last.next_before ?? undefined,
  })
  const revisions = list.data?.pages.flatMap(p => p.revisions) ?? []
  const active = list.data?.pages[0]?.active ?? null

  // The comparison: the newer revision (active by default) against the one before it (0 when none).
  const [fromPick, setFromPick] = useState<number | null>(null)
  const [toPick, setToPick] = useState<number | null>(null)
  const to = toPick ?? active
  // Null while the one before is on a page not loaded yet: 0 would compare with the deployment.
  const previous = to === null ? null
    : revisions.find(r => r.revision < to)?.revision ?? (list.hasNextPage ? null : 0)
  const from = fromPick ?? previous
  const compare = useQuery({
    queryKey: ['settings', 'llm', 'compare', from, to],
    queryFn: () => fetchComparison(from as number, to as number),
    enabled: from !== null && to !== null,
  })

  // The restore in progress: the revision whose preview is open, and what the administrator set.
  const [target, setTarget] = useState<number | null>(null)
  const [leaveOut, setLeaveOut] = useState<string[]>([])
  // The preview opens below the table: the focus brings it into view, and tells a screen reader.
  const panel = useRef<HTMLDivElement>(null)
  useEffect(() => { if (target !== null) panel.current?.focus() }, [target])
  const [reason, setReason] = useState('')
  const [status, setStatus] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  // The preview is keyed by the revision and the names left out: an answer for another key never shows.
  const preview = useQuery({
    queryKey: ['settings', 'llm', 'restore-preview', target, leaveOut],
    queryFn: () => previewRestore(target as number, leaveOut),
    enabled: target !== null,
  })

  const closeIfShowing = (revision: number) => setTarget(t => (t === revision ? null : t))

  const restore = useMutation({
    mutationFn: (v: RestoreVars) => restoreRevision(v.revision, {
      expected_revision: v.expected, reason: v.reason, leave_out: v.leaveOut,
    }),
    onMutate: () => setError(null),
    onSuccess: (answer, v) => {
      closeIfShowing(v.revision)
      setStatus(`Revision ${answer.revision} now holds the values of revision ${v.revision}.`)
      void qc.invalidateQueries({ queryKey: ['settings', 'llm'] })
      // A restore may hold another provider or model: the installation page diagnoses them (#1450).
      void qc.invalidateQueries({ queryKey: ['llmDiagnostic'] })
    },
    onError: (err, v) => {
      if (err instanceof RestoreRefusedError && err.status === 409) {
        // The active revision moved on: the preview is stale, so it closes and the history reloads.
        closeIfShowing(v.revision)
        setError(`The active revision changed to ${err.activeRevision ?? 'none'} since the preview was made. Nothing was restored.`)
        void qc.invalidateQueries({ queryKey: ['settings', 'llm'] })
        return
      }
      if (err instanceof RestoreRefusedError) {
        setError(refusalText(err.errors))
        void qc.invalidateQueries({ queryKey: ['settings', 'llm', 'restore-preview'] })
        return
      }
      setError(`The restore failed: ${errorDetail(err)}`)
    },
  })

  const openRestore = (revision: number) => {
    setStatus(null)
    setError(null)
    setLeaveOut([])
    setReason('')
    setTarget(revision)
  }

  const data: RestorePreview | undefined = preview.data
  // The choice, the figures and the OCR language count as a change: the server keeps them out of `changes` (#1452).
  const choiceChange = data?.choice_change ?? null
  const visionChange = data?.vision_choice_change ?? null
  const ocrChange = data?.ocr_lang_change ?? null
  const anyChange = data !== undefined && (data.changes.length > 0 || choiceChange !== null || visionChange !== null || ocrChange !== null)
  // The restore sends the revision the preview showed, never a fresh read.
  const canRestore = data !== undefined && data.valid && anyChange && !preview.isFetching && !restore.isPending

  const notice = (
    <>
      {status && <p role="status" style={{ margin: '8px 0', fontSize: 12, color: 'var(--ink-3)' }}>{status}</p>}
      {error && <p role="alert" style={{ margin: '8px 0', fontSize: 12, color: 'var(--no)', overflowWrap: 'anywhere' }}>{error}</p>}
    </>
  )

  return (
    <section aria-labelledby="settings-history" style={{ marginTop: 32 }}>
      <h2 id="settings-history" style={{ fontSize: 15, margin: '0 0 4px' }}>LLM settings history</h2>
      <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: '0 0 12px' }}>
        Each saved set of settings is a revision. A restore saves the values of an earlier revision as a new one.
        Analyses already running keep the settings they started with.
      </p>

      {list.isError && (
        <p role="alert" style={{ fontSize: 12, color: 'var(--no)' }}>
          Could not load the settings history: {errorDetail(list.error)}
        </p>
      )}
      {list.isPending && !list.isError && <p style={{ fontSize: 12, color: 'var(--ink-3)' }}>Loading the history…</p>}
      {list.isSuccess && revisions.length === 0 && (
        <p style={{ fontSize: 13, color: 'var(--ink-3)' }}>
          No change has been saved yet: analyses use the deployment&apos;s values.
        </p>
      )}

      {target === null && notice}

      {revisions.length > 0 && (
        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
          <caption style={{ position: 'absolute', left: -9999 }}>Settings revisions</caption>
          <thead>
            <tr>
              {['Revision', 'Date', 'Author', 'Reason', 'Changes', ''].map(h => <th key={h} scope="col" style={cell}>{h}</th>)}
            </tr>
          </thead>
          <tbody>
            {revisions.map(r => (
              <tr key={r.revision}>
                <td style={cell}>
                  {r.revision}{' '}
                  {r.revision === active && <span style={{ fontSize: 11, color: 'var(--ok)' }}>active</span>}
                </td>
                <td style={cell}>{when(r.created_at)}</td>
                <td style={cell}>{r.author ?? '—'}</td>
                <td style={{ ...cell, overflowWrap: 'anywhere' }}>{r.reason || '—'}</td>
                <td style={cell}><ChangeList changes={r.changes} /></td>
                <td style={cell}>
                  {r.revision !== active && (
                    <button type="button" style={buttonStyle} aria-label={`Restore revision ${r.revision}`}
                      disabled={restore.isPending}
                      onClick={() => openRestore(r.revision)}>
                      Restore
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {list.hasNextPage && (
        <button type="button" style={{ ...buttonStyle, marginTop: 8 }} disabled={list.isFetchingNextPage}
          onClick={() => void list.fetchNextPage()}>
          Load older
        </button>
      )}

      {active !== null && (
        <div style={{ marginTop: 20 }}>
          <h3 style={{ fontSize: 13, margin: '0 0 8px' }}>Compare two revisions</h3>
          <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'flex-end', marginBottom: 8 }}>
            <label style={{ fontSize: 12, display: 'flex', flexDirection: 'column', gap: 2 }}>From
              <select aria-label="From" style={inputStyle} value={from ?? ''} onChange={e => setFromPick(Number(e.target.value))}>
                {from === null && <option value="" disabled>Choose, or load older</option>}
                <option value={0}>Deployment (no revision)</option>
                {revisions.map(r => <option key={r.revision} value={r.revision}>Revision {r.revision}</option>)}
              </select>
            </label>
            <label style={{ fontSize: 12, display: 'flex', flexDirection: 'column', gap: 2 }}>To
              <select aria-label="To" style={inputStyle} value={to ?? undefined} onChange={e => setToPick(Number(e.target.value))}>
                {revisions.map(r => <option key={r.revision} value={r.revision}>Revision {r.revision}</option>)}
              </select>
            </label>
          </div>
          {compare.isError && (
            <p role="alert" style={{ fontSize: 12, color: 'var(--no)' }}>
              Could not compare the revisions: {errorDetail(compare.error)}
            </p>
          )}
          {compare.data && compare.data.changes.length === 0 && (
            <p style={{ fontSize: 13, color: 'var(--ink-3)' }}>No setting differs between these two.</p>
          )}
          {compare.data && compare.data.changes.length > 0 && (
            <table style={{ width: '100%', borderCollapse: 'collapse' }}>
              <caption style={{ position: 'absolute', left: -9999 }}>Differences between the two revisions</caption>
              <thead>
                <tr>
                  {['Setting', 'From', 'To'].map(h => <th key={h} scope="col" style={cell}>{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {compare.data.changes.map(c => (
                  <tr key={c.key}>
                    <td style={cell}><code style={{ fontSize: 12 }}>{keyText(c)}</code></td>
                    <td style={cell}>{valueText(c.old_value, c.unit)}</td>
                    <td style={cell}>{valueText(c.new_value, c.unit)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {target !== null && (
        <div role="region" ref={panel} tabIndex={-1} aria-label={`Restore revision ${target}`}
          style={{ marginTop: 20, padding: 16, border: '1px solid var(--rule)', borderRadius: 6, background: 'var(--bg-elev)' }}>
          <h3 style={{ fontSize: 13, margin: '0 0 8px' }}>Restore revision {target}</h3>
          {notice}
          {preview.isFetching && <p style={{ fontSize: 12, color: 'var(--ink-3)' }}>Loading the preview…</p>}
          {preview.isError && (
            <p role="alert" style={{ fontSize: 12, color: 'var(--no)' }}>
              Could not preview the restore: {errorDetail(preview.error)}
            </p>
          )}

          {data && (
            <>
              {anyChange && (
                <table style={{ width: '100%', borderCollapse: 'collapse', marginBottom: 8 }}>
                  <caption style={{ position: 'absolute', left: -9999 }}>Changes of the restore</caption>
                  <thead>
                    <tr>
                      {['Setting', 'Now', 'Restored', 'Applies'].map(h => <th key={h} scope="col" style={cell}>{h}</th>)}
                    </tr>
                  </thead>
                  <tbody>
                    {choiceChange && (
                      <>
                        <tr>
                          <td style={cell}>Provider</td>
                          <td style={cell}>{choiceChange.old.provider} <span style={{ color: 'var(--ink-3)' }}>({SOURCE_LABELS[choiceChange.old.source]})</span></td>
                          <td style={cell}>{choiceChange.new.provider} <span style={{ color: 'var(--ink-3)' }}>({SOURCE_LABELS[choiceChange.new.source]})</span></td>
                          <td style={cell}>next analysis</td>
                        </tr>
                        <tr>
                          <td style={cell}>Model</td>
                          <td style={cell}>{choiceChange.old.model} <span style={{ color: 'var(--ink-3)' }}>({SOURCE_LABELS[choiceChange.old.source]})</span></td>
                          <td style={cell}>{choiceChange.new.model} <span style={{ color: 'var(--ink-3)' }}>({SOURCE_LABELS[choiceChange.new.source]})</span></td>
                          <td style={cell}>next analysis</td>
                        </tr>
                      </>
                    )}
                    {visionChange && visionChangeRows(visionChange).map(row => (
                      <tr key={row.name}>
                        <td style={cell}>{row.name}</td>
                        <td style={cell}>{row.old}</td>
                        <td style={cell}>{row.new}</td>
                        <td style={cell}>next analysis</td>
                      </tr>
                    ))}
                    {ocrChange && ocrChangeRows(ocrChange).map(row => (
                      <tr key={row.name}>
                        <td style={cell}>{row.name}</td>
                        <td style={cell}>{row.old}</td>
                        <td style={cell}>{row.new}</td>
                        <td style={cell}>next analysis</td>
                      </tr>
                    ))}
                    {data.changes.map(c => (
                      <tr key={c.key}>
                        <td style={cell}><code style={{ fontSize: 12 }}>{KEY_LABELS[c.key] ?? c.key}</code></td>
                        <td style={cell}>{effectiveText(c.old_value, c.unit)} <span style={{ color: 'var(--ink-3)' }}>({SOURCE_LABELS[c.old_source]})</span></td>
                        <td style={cell}>{effectiveText(c.new_value, c.unit)} <span style={{ color: 'var(--ink-3)' }}>({SOURCE_LABELS[c.new_source]})</span></td>
                        <td style={cell}>next analysis</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              {data.valid && !anyChange && (
                <p style={{ fontSize: 13, color: 'var(--ink-3)' }}>Nothing would change: the active revision already holds these values.</p>
              )}
              {/* A warning key may come twice (#1450): the position keeps the React keys unique. */}
              {data.warnings.map((w, i) => (
                <p key={`${w.key}-${i}`} style={{ fontSize: 12, color: 'var(--warn)', margin: '4px 0' }}>
                  <code style={{ fontSize: 12 }}>{w.key}</code>: {w.message}
                </p>
              ))}
              <p style={{ fontSize: 12, color: data.provider.state === 'failed' ? 'var(--warn)' : 'var(--ink-3)', margin: '4px 0' }}>
                Provider {data.provider.name}: {data.provider.state}. {data.provider.detail}
                {data.provider.state === 'failed' && ' The restore is still possible.'}
              </p>

              {Object.entries(data.errors).map(([name, message]) => (
                <p key={name} style={{ fontSize: 12, color: 'var(--no)', margin: '4px 0', display: 'flex', gap: 8, alignItems: 'baseline', flexWrap: 'wrap' }}>
                  <span><code style={{ fontSize: 12 }}>{name}</code>: {message}</span>
                  <button type="button" style={buttonStyle} aria-label={`Leave out ${name}`} disabled={restore.isPending}
                    onClick={() => setLeaveOut(names => (names.includes(name) ? names : [...names, name]))}>
                    Leave out
                  </button>
                </p>
              ))}
              {leaveOut.length > 0 && (
                <div style={{ fontSize: 12, color: 'var(--ink-3)', margin: '8px 0', display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                  <span>Left out (the deployment&apos;s value applies):</span>
                  {leaveOut.map(name => (
                    <button key={name} type="button" style={buttonStyle} aria-label={`Put back ${name}`} disabled={restore.isPending}
                      onClick={() => setLeaveOut(names => names.filter(n => n !== name))}>
                      {name}: put back
                    </button>
                  ))}
                </div>
              )}
              {!data.valid && (
                <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: '4px 0' }}>
                  The restore is off until each refused setting is left out.
                </p>
              )}

              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, margin: '12px 0 8px' }}>
                <span style={{ fontSize: 12, color: 'var(--ink-3)' }}>Reason (optional, {REASON_MAX} characters at most)</span>
                <textarea rows={2} maxLength={REASON_MAX} value={reason} onChange={e => setReason(e.target.value)}
                  style={{ ...inputStyle, resize: 'vertical' }} />
              </label>
            </>
          )}
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <button type="button" className="btn-primary" disabled={!canRestore}
              onClick={() => data && restore.mutate({ revision: target, expected: data.revision, reason: reason.trim(), leaveOut })}>
              Restore
            </button>
            <button type="button" style={buttonStyle} disabled={restore.isPending} onClick={() => setTarget(null)}>Cancel</button>
          </div>
        </div>
      )}
    </section>
  )
}
