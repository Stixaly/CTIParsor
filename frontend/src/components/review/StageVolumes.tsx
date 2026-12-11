import type { JobFunnel, StageVolume } from '../../types'

interface Props {
  funnel: JobFunnel | null | undefined
}

const ROW = { display: 'flex', gap: 10, alignItems: 'baseline', padding: '2px 0' } as const
const CELL = { fontSize: 12, color: 'var(--ink-2)', whiteSpace: 'nowrap' as const }

/** One stage's line: label, status, output count, removals by reason. */
function VolumeRow({ v }: { v: StageVolume }) {
  const removed = Object.entries(v.removed ?? {})
  return (
    <div style={ROW} data-stage={v.stage} data-status={v.status ?? undefined}>
      <span style={{ ...CELL, minWidth: 170, fontWeight: 600, color: 'var(--ink-1)' }}>
        {v.stage}{v.label ? ' — ' + v.label : ''}
      </span>
      <span style={CELL}>{v.status ?? ''}{v.reason ? ' (' + v.reason + ')' : ''}</span>
      <span style={CELL}>output {v.out ?? '—'}</span>
      <span style={{ ...CELL, flex: 1, whiteSpace: 'normal' }}>
        {removed.length === 0
          ? <span style={{ color: 'var(--ink-3)' }}>nothing removed</span>
          : removed.map(([reason, n]) => reason + ' ×' + n).join(', ')}
      </span>
    </div>
  )
}

/** The per-stage volumes of the report (ADR-0109): what each stage put out and what
 *  it removed, by reason — no gold needed, so every report with a stage report has
 *  one.  A section of "Run details" on the review page. */
export default function StageVolumes({ funnel }: Props) {
  if (!funnel || funnel.stages.length === 0) return null
  const stages = funnel.stages.length
  const reasons = funnel.stages.reduce((n, v) => n + Object.keys(v.removed ?? {}).length, 0)
  return (
    <section aria-label="Stage volumes">
      <div className="run-details-title">
        Stage volumes (ADR-0109) — {stages} {stages === 1 ? 'stage' : 'stages'},{' '}
        {reasons} removal {reasons === 1 ? 'reason' : 'reasons'}
      </div>
      <div style={{ display: 'flex', flexDirection: 'column' }}>
        {funnel.stages.map(v => <VolumeRow key={v.stage} v={v} />)}
      </div>
    </section>
  )
}

/** The removals no reason was recorded for (ADR-0109): none should exist, so they are
 *  a warning in view, not a line of "Run details". */
export function RemovalAudit({ funnel }: Props) {
  const audit = funnel?.removal_audit ?? []
  if (audit.length === 0) return null
  return (
    <div role="alert" style={{
      padding: '6px 22px', fontSize: 12.5, color: 'var(--warn)', flexShrink: 0,
      background: 'var(--bg-soft)', borderBottom: '1px solid var(--rule)',
    }}>
      {audit.length} {audit.length === 1 ? 'removal' : 'removals'} without a recorded reason:{' '}
      {audit.slice(0, 5).join('; ')}{audit.length > 5 ? `; and ${audit.length - 5} more` : ''}
    </div>
  )
}
