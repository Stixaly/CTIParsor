import { AlertTriangle } from 'lucide-react'
import type { StageRecord } from '../../types'

interface Props {
  stages: StageRecord[] | undefined
}

const refusedEgress = (s: StageRecord) => s.egress?.allowed === false
// A degraded stage ran, but its output is incomplete (#982): it is as loud as a failure.
const isLoud = (s: StageRecord) => refusedEgress(s) || s.status === 'failed' || s.status === 'degraded'

function StageLine({ s }: { s: StageRecord }) {
  const loud = isLoud(s)
  return (
    <li style={{ display: 'flex', alignItems: 'flex-start', gap: 6 }}
        data-egress-refusal={refusedEgress(s) ? 'true' : undefined}>
      <AlertTriangle size={13} aria-hidden="true"
                     style={{ flexShrink: 0, marginTop: 2, color: loud ? 'var(--warn)' : 'var(--ink-3)' }} />
      <span>
        <strong style={{ fontWeight: loud ? 700 : 600 }}>
          Stage {s.stage}{s.label ? ` — ${s.label}` : ''}: {s.status}
        </strong>
        {' — '}{s.reason}
      </span>
    </li>
  )
}

const LIST = { margin: 0, padding: 0, listStyle: 'none', display: 'flex', flexDirection: 'column', gap: 3 } as const

const notRun = (stages: StageRecord[] | undefined) => (stages ?? []).filter(s => s.status !== 'ran' && s.reason)

/** The ordinary skips: a disabled stage, one with nothing to do, one after a stage that
 *  did not run. */
export const skippedStages = (stages: StageRecord[] | undefined): StageRecord[] =>
  notRun(stages).filter(s => !isLoud(s))

/** The stages that did not run, or not fully, and must be seen (ADR-0059).  A failed or
 *  degraded stage (#982) and an egress refusal (ADR-0097) stay in view: the refusal is why
 *  a bundle has no LLM content, so it says what to do about it.  The other skips are in
 *  "Run details" (SkippedStages): an install without the optional models skips a dozen. */
export default function StageRefusals({ stages }: Props) {
  const loud = notRun(stages).filter(isLoud)
  if (loud.length === 0) return null
  return (
    <div role="region" aria-label="Stages that did not run" className="stage-refusals"
         style={{
           padding: '6px 22px', fontSize: 12.5, color: 'var(--ink-2)', flexShrink: 0,
           maxHeight: '30vh', overflowY: 'auto',
           background: 'color-mix(in oklab, var(--warn) 8%, var(--bg-soft))',
           borderBottom: '1px solid var(--rule)',
         }}>
      <ul style={LIST}>{loud.map(s => <StageLine key={s.stage} s={s} />)}</ul>
      {loud.some(refusedEgress) && (
        <div style={{ marginTop: 4, color: 'var(--ink-3)' }}>
          This is why the bundle holds no LLM extraction. Mark the report CLEAR or GREEN if that is allowed,
          or configure a local model (vllm, ollama or lmstudio on this machine or network).
        </div>
      )}
    </div>
  )
}

/** The ordinary skips with their reasons, a section of "Run details". */
export function SkippedStages({ stages }: Props) {
  const skipped = skippedStages(stages)
  if (skipped.length === 0) return null
  return (
    <section aria-label="Skipped stages">
      <div className="run-details-title">Skipped stages</div>
      <ul style={LIST}>{skipped.map(s => <StageLine key={s.stage} s={s} />)}</ul>
    </section>
  )
}

/** The stages that ran and have something to say: what they left out, or could not use. */
export const stagesWithNotes = (stages: StageRecord[] | undefined): StageRecord[] =>
  (stages ?? []).filter(s => s.status === 'ran' && !!s.reason)

/** What the stages that ran left out (#1241), a section of "Run details". */
export function StageNotes({ stages }: Props) {
  const noted = stagesWithNotes(stages)
  if (noted.length === 0) return null
  return (
    <section aria-label="Stage notes">
      <div className="run-details-title">Stage notes</div>
      <ul style={LIST}>{noted.map(s => <StageLine key={s.stage} s={s} />)}</ul>
    </section>
  )
}
