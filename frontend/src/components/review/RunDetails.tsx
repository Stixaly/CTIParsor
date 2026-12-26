// The one folded line of the review page that says how the run went (ADR-0059,
// ADR-0109, ADR-0112): the stages that were skipped, what the others left out, the run configuration and the
// volumes of each stage.  They were three panels of one line each, over the report; what
// changes how the result is read (no LLM, a failed or degraded stage, an egress
// refusal, a partial read, a removal without a reason) stays out of here, in view.

import type { JobFunnel, RunConfig, StageRecord } from '../../types'
import RunConfigDetails, { hasRunConfig } from './RunConfigDetails'
import { SkippedStages, StageNotes, skippedStages, stagesWithNotes } from './StageRefusals'
import StageVolumes from './StageVolumes'

interface Props {
  stages: StageRecord[] | undefined
  runConfig: RunConfig | undefined
  funnel: JobFunnel | null | undefined
}

export default function RunDetails({ stages, runConfig, funnel }: Props) {
  const skipped = skippedStages(stages)
  const llmModel = runConfig?.manifest?.llm?.model
  const volumes = funnel?.stages.length ?? 0
  const parts: string[] = []
  if (skipped.length > 0) {
    parts.push(`${skipped.length} ${skipped.length === 1 ? 'stage' : 'stages'} skipped (${skipped.map(s => s.stage).join(', ')})`)
  }
  const notes = stagesWithNotes(stages).length
  if (notes > 0) parts.push(`${notes} stage ${notes === 1 ? 'note' : 'notes'}`)
  if (hasRunConfig(runConfig)) parts.push(`run configuration${llmModel ? ` (${llmModel})` : ''}`)
  if (volumes > 0) parts.push(`volumes of ${volumes} ${volumes === 1 ? 'stage' : 'stages'}`)
  if (parts.length === 0) return null
  return (
    <details className="run-details">
      <summary><strong>Run details</strong> — {parts.join(' · ')}</summary>
      {/* Bounded and scrolled on its own, so that opening it never pushes the report out of
          the window; focusable, so that the keyboard can scroll it. */}
      <div className="run-details-body" role="region" aria-label="Run details" tabIndex={0}>
        <SkippedStages stages={stages} />
        <StageNotes stages={stages} />
        <RunConfigDetails runConfig={runConfig} />
        <StageVolumes funnel={funnel} />
      </div>
    </details>
  )
}
