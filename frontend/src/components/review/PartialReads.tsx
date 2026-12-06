import { AlertTriangle } from 'lucide-react'
import type { PartialRead, StageRecord } from '../../types'

interface Props {
  stages: StageRecord[] | undefined
}

interface Row extends PartialRead {
  stage: string
  stageLabel?: string
}

const LIST = { margin: 0, padding: 0, listStyle: 'none', display: 'flex', flexDirection: 'column', gap: 3 } as const

/** The stages that read this document only in part (#940, ADR-0110): a bound
 *  (a character cap, a figure cap, a candidate cap, a model token limit) cut
 *  what the stage read.  A warning, not an error: the stage ran and its result
 *  is usable, only part of the document was read — an empty result at the end
 *  of the document may mean "nothing there", not "never read". */
export default function PartialReads({ stages }: Props) {
  const rows: Row[] = (stages ?? []).flatMap(s =>
    (s.partial_reads ?? []).map(pr => ({ ...pr, stage: s.stage, stageLabel: s.label })))
  if (rows.length === 0) return null
  return (
    <div role="region" aria-label="Stages that read the document in part" className="partial-reads"
         style={{
           padding: '6px 22px', fontSize: 12.5, color: 'var(--ink-2)', flexShrink: 0,
           background: 'color-mix(in oklab, var(--warn) 8%, var(--bg-soft))',
           borderBottom: '1px solid var(--rule)',
         }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 600, color: 'var(--warn)' }}>
        <AlertTriangle size={13} aria-hidden="true" />
        Read in part — a limit cut what these stages read of this document
      </div>
      <ul style={{ ...LIST, marginTop: 4 }}>
        {rows.map((r, i) => (
          <li key={`${r.stage}:${r.bound}:${i}`}>
            <strong>Stage {r.stage}{r.stageLabel ? ` — ${r.stageLabel}` : ''}:</strong> {r.message}
          </li>
        ))}
      </ul>
    </div>
  )
}
