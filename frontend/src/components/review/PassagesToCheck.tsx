import { useRef, useState } from 'react'
import { errorDetail, rerunJob } from '../../api/client'
import type { RerunResult, StageRecord } from '../../types'
import { useReadOnly } from './readOnly'
import { filterOf, passageLabel, type PassageFilter, type PassageToCheck, type UnreadPassages } from './unreadPassages'

interface Props {
  stages: StageRecord[] | undefined
  unread: UnreadPassages
  filter: PassageFilter
  onFilter: (filter: PassageFilter) => void
  /** The passages Previous / Next walk: those of the filter that have a position. */
  walk: PassageToCheck[]
  /** The place in `walk` of the passage last jumped to; null before the first jump. */
  current: number | null
  onStep: (dir: 1 | -1) => void
  /** The report the passages belong to: its failed passages are read again in a child report (#1511). */
  jobId: string
  /** A run of this report is active: its passages cannot be read again yet. */
  running: boolean
  /** Called with the 202 answer: the parent navigates to the child report. */
  onRerun: (result: RerunResult) => void
}

const FILTERS: Array<{ id: PassageFilter; label: string }> = [
  { id: 'unread', label: 'Not read' },
  { id: 'empty', label: 'Read, nothing found' },
]

const BAR = {
  padding: '6px 22px', fontSize: 12.5, color: 'var(--ink-2)', flexShrink: 0,
  background: 'var(--bg-soft)', borderBottom: '1px solid var(--rule)',
} as const

const ROW = { display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 8 } as const

const plural = (n: number) => (n === 1 ? 'passage' : 'passages')

/** Read the failed passages again (#1511, ADR-0160): a child report is created, this one does not change.
 *  Nothing is sent before the click.  A second click while the first waits sends nothing. */
function ReadFailedAgain({ jobId, failed, onRerun }: {
  jobId: string
  failed: number
  onRerun: (result: RerunResult) => void
}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const sending = useRef(false)

  const send = async () => {
    if (sending.current) return
    sending.current = true
    setBusy(true)
    setError(null)
    try {
      onRerun(await rerunJob(jobId, { only_failed_passages: true }))
    } catch (err) {
      // A 409 says the whole report must be run again; the server's words are shown as they are.
      setError(errorDetail(err))
    } finally {
      sending.current = false
      setBusy(false)
    }
  }

  return (
    <div style={{ marginTop: 3 }}>
      <button className="btn-ghost" onClick={send} disabled={busy}>
        {`Read the ${failed} failed ${plural(failed)} again`}
      </button>
      <span style={{ marginLeft: 8, color: 'var(--ink-3)' }}>
        A new report is created; this one does not change. The review decisions of this report are carried over to it.
      </span>
      {error && <p className="error" role="alert">{error}</p>}
    </div>
  )
}

/** What became of the whole-document pass (3doc, #1403): it is not the passages —
 *  it can fail when they were all read, and the reverse. */
function documentPass(stages: StageRecord[] | undefined): { text: string; failed: boolean } | null {
  const s = (stages ?? []).find(x => x.stage === '3doc')
  if (!s) return null
  const said = (text: string, failed = false) =>
    ({ text: `Whole-document pass (relationships between distant passages): ${text}`, failed })
  if (s.status === 'failed') return said('failed, they were not looked for.', true)
  if (s.status === 'skipped') return said(`did not run${s.reason ? ` (${s.reason})` : ''}.`)
  if (s.status !== 'ran') return said(`${s.status}${s.reason ? ` (${s.reason})` : ''}.`)
  if (s.outcome === 'no_entities') return said('no entity to relate, the model was not asked.')
  if (s.answer_cut) return said('ran, but its answer was cut: only what came before the cut was read.')
  if (s.partial_reads?.length) return said('ran on part of the document only.')
  return said('ran.')
}

/** The passages of the report the model did not read, or read without finding
 *  anything (#1381).  It reads nothing on its own: its one button sends a request, and only on a click,
 *  to read the failed passages again (#1511).  A reader, or a report whose run is active, has no button. */
export default function PassagesToCheck({ stages, unread, filter, onFilter, walk, current, onStep,
                                          jobId, running, onRerun }: Props) {
  const readOnly = useReadOnly()
  if (unread === 'not_run') {
    // Any other outcome of Stage 3 than "ran" is already said by the "no LLM" banner.
    if ((stages ?? []).some(s => s.stage === '3')) return null
    return <div style={BAR}>No reading of this report by the model is recorded.</div>
  }
  const pass = documentPass(stages)
  const passLine = pass && (
    <div style={{ marginTop: 3, color: pass.failed ? 'var(--warn)' : 'var(--ink-3)' }}>{pass.text}</div>
  )
  if (unread === 'unknown') {
    return (
      <div style={BAR}>
        Which passages the model read was not recorded for this report.
        {passLine}
      </div>
    )
  }
  // Every passage was read and something was found in each: only a failed
  // whole-document pass is left to say.
  if (unread.items.length === 0 && unread.failed === 0 && !pass?.failed) return null

  const shown = unread.items.filter(p => filterOf(p.state) === filter)
  const byLabel = new Map<string, number>()
  for (const p of shown) {
    const label = passageLabel(p.state, p.reason)
    byLabel.set(label, (byLabel.get(label) ?? 0) + 1)
  }
  const unplaced = shown.filter(p => !p.ranges).length
  const here = current === null ? undefined : walk[current]

  return (
    <div role="region" aria-label="Passages to check" className="passages-check" style={BAR}>
      {unread.noneRead ? (
        <div>The model read no passage of this report in full, so no passage is marked in the text.</div>
      ) : (
        <div style={ROW}>
          <strong>Passages to check</strong>
          {FILTERS.map(f => (
            <button key={f.id} className="btn-ghost" aria-pressed={filter === f.id}
                    style={filter === f.id ? { fontWeight: 700, color: 'var(--accent)' } : undefined}
                    onClick={() => onFilter(f.id)}>
              {f.label} ({unread.items.filter(p => filterOf(p.state) === f.id).length})
            </button>
          ))}
          {walk.length > 0 && (
            <>
              <button className="btn-ghost" onClick={() => onStep(-1)} title="Previous passage (Shift+N)">
                Previous
              </button>
              <button className="btn-ghost" onClick={() => onStep(1)} title="Next passage (N)">
                Next
              </button>
            </>
          )}
          <span aria-live="polite">
            {here && `${current! + 1} of ${walk.length}: ${passageLabel(here.state, here.reason)}`}
          </span>
        </div>
      )}
      {byLabel.size > 0 && (
        <div style={{ marginTop: 3, color: 'var(--ink-3)' }}>
          {[...byLabel].map(([label, n]) => `${label}: ${n} ${plural(n)}`).join(' · ')}
        </div>
      )}
      {unplaced > 0 && !unread.noneRead && (
        <div style={{ marginTop: 3, color: 'var(--ink-3)' }}>
          {unplaced} {plural(unplaced)} without a recorded position, so not shown in the text.
        </div>
      )}
      {!readOnly && !running && unread.failed > 0 && (
        <ReadFailedAgain key={jobId} jobId={jobId} failed={unread.failed} onRerun={onRerun} />
      )}
      {passLine}
    </div>
  )
}
