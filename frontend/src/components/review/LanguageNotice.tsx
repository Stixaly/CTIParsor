import { AlertTriangle } from 'lucide-react'
import type { StageRecord } from '../../types'

/** What the language of the report means for its extraction (#685): a warning, the
 *  analysis ran.  Nothing is shown for an English report, or one analysed before. */
export default function LanguageNotice({ stages }: { stages: StageRecord[] | undefined }) {
  const warnings = (stages ?? []).flatMap(s => s.language?.warnings ?? [])
  if (warnings.length === 0) return null
  return (
    <div role="region" aria-label="Language of the report" className="partial-reads"
         style={{
           padding: '6px 22px', fontSize: 12.5, color: 'var(--ink-2)', flexShrink: 0,
           display: 'flex', alignItems: 'flex-start', gap: 6,
           background: 'color-mix(in oklab, var(--warn) 8%, var(--bg-soft))',
           borderBottom: '1px solid var(--rule)',
         }}>
      <AlertTriangle size={13} aria-hidden="true" style={{ flexShrink: 0, marginTop: 2, color: 'var(--warn)' }} />
      <div>{warnings.map(w => <div key={w}>{w}</div>)}</div>
    </div>
  )
}
