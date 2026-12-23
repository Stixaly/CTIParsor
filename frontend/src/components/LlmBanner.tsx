// The two "no LLM" banners (ADR-0112, issue #939): one on the dashboard, driven by the
// install diagnostic (GET /api/llm/diagnostic); one on a report's page, driven by the
// run's own stage report.  Both say what the result is missing — technique selection,
// LLM relationships, figure reading — and link to the Installation page, which says
// how to configure a provider (the qualified configuration, ADR-0100).

import { Link } from 'react-router-dom'
import { AlertTriangle } from 'lucide-react'
import type { LlmDiagnostic, StageRecord } from '../types'

/** Stage 3's outcome when the report ran without the LLM; undefined when it ran. */
export const llmSkipped = (stages: StageRecord[] | undefined): StageRecord | undefined =>
  (stages ?? []).find(s => s.stage === '3' && s.status !== 'ran')

const WHAT_IS_MISSING =
  'Technique selection, LLM relationships and figure reading did not run — the bundle holds only what the offline stages found.'

const bannerStyle: React.CSSProperties = {
  display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap',
  padding: '9px 12px', borderRadius: 10, fontSize: 12.5, color: 'var(--ink-2)',
  background: 'color-mix(in oklab, var(--warn) 8%, var(--bg-elev))',
  border: '1px solid color-mix(in oklab, var(--warn) 30%, var(--rule))',
}

const linkStyle: React.CSSProperties = { fontSize: 11.5, fontWeight: 600, flexShrink: 0 }

/** The headline names the cause: a missing worker or an unreported state is not a missing key (#1442). */
const installHeadline = (d: LlmDiagnostic): string => {
  const state = d.evaluated_by?.state
  if (state === 'no_worker') return 'No worker is running'
  if (state === 'pending') return 'The worker has not reported its LLM state yet'
  if (!d.provider_configured) return 'No LLM is configured'
  return 'The LLM stage would not run'
}

/** Dashboard: shown while the installation's Stage 3 would not run. */
export function LlmInstallBanner({ diagnostic }: { diagnostic: LlmDiagnostic }) {
  if (diagnostic.stage3.would_run) return null
  return (
    <div role="alert" style={bannerStyle}>
      <AlertTriangle size={14} style={{ color: 'var(--warn)', flexShrink: 0 }} />
      <span style={{ flex: 1, minWidth: 220 }}>
        <strong>{installHeadline(diagnostic)}</strong> — Stage 3 (LLM enrichment) would not run on this
        installation. {WHAT_IS_MISSING}
        {diagnostic.stage3.reasons.length > 0 && (
          <span style={{ display: 'block', marginTop: 2, color: 'var(--ink-3)' }}>
            {diagnostic.stage3.reasons.join(' · ')}
          </span>
        )}
      </span>
      <Link to="/install" className="btn-ghost" style={linkStyle}>Installation status</Link>
    </div>
  )
}

/** A report's page: shown when this report's Stage 3 did not run, whatever the reason. */
export function LlmReportBanner({ stages }: { stages: StageRecord[] | undefined }) {
  const skipped = llmSkipped(stages)
  if (!skipped) return null
  return (
    <div role="alert" style={{ ...bannerStyle, borderRadius: 0, borderLeft: 'none', borderRight: 'none' }}>
      <AlertTriangle size={14} style={{ color: 'var(--warn)', flexShrink: 0 }} />
      <span style={{ flex: 1, minWidth: 220 }}>
        <strong>This report was processed without an LLM</strong> — Stage 3 {skipped.status}
        {skipped.reason ? `: ${skipped.reason}` : ''}. {WHAT_IS_MISSING}
      </span>
      <Link to="/install" className="btn-ghost" style={linkStyle}>Installation status</Link>
    </div>
  )
}
