import { ChevronDown } from 'lucide-react'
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
      <span style={CELL}>sorties {v.out ?? '—'}</span>
      <span style={{ ...CELL, flex: 1, whiteSpace: 'normal' }}>
        {removed.length === 0
          ? <span style={{ color: 'var(--ink-3)' }}>aucun retrait</span>
          : removed.map(([reason, n]) => reason + ' ×' + n).join(', ')}
      </span>
    </div>
  )
}

/** The per-stage volumes of the report (ADR-0109): what each stage put out and what
 *  it removed, by reason — no gold needed, so every report with a stage report has
 *  one.  Folded by default; an unchanged pipeline reads as one line.  A removal
 *  without a recorded reason is listed as a warning: none should exist. */
export default function StageVolumes({ funnel }: Props) {
  if (!funnel || funnel.stages.length === 0) return null
  const audit = funnel.removal_audit ?? []
  return (
    <div role="region" aria-label="Volumes par étape" className="stage-volumes"
         style={{
           padding: '4px 22px', fontSize: 12.5, color: 'var(--ink-2)', flexShrink: 0,
           background: 'var(--bg-soft)', borderBottom: '1px solid var(--rule)',
         }}>
      <details>
        <summary style={{ cursor: 'pointer', color: 'var(--ink-3)', display: 'flex', alignItems: 'center', gap: 4 }}>
          <ChevronDown size={13} aria-hidden="true" />
          Volumes par étape (ADR-0109) — {funnel.stages.length} étapes,{' '}
          {funnel.stages.reduce((n, v) => n + Object.keys(v.removed ?? {}).length, 0)} raisons de retrait
        </summary>
        <div style={{ marginTop: 4, display: 'flex', flexDirection: 'column' }}>
          {funnel.stages.map(v => <VolumeRow key={v.stage} v={v} />)}
        </div>
      </details>
      {audit.length > 0 && (
        <div role="alert" style={{ marginTop: 4, color: 'var(--warn)' }}>
          {audit.length} retrait(s) sans raison enregistrée : {audit.slice(0, 5).join(' ; ')}
        </div>
      )}
    </div>
  )
}
