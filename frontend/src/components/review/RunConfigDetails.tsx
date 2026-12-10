// The run configuration of one report, a section of "Run details" on the review page
// (ADR-0094 item 13, made readable from the interface by ADR-0112): the stage
// availability the run recorded, the allow-listed environment variables and the
// model the run used.  The server captures an allow-list only — no key, no base
// URL — so what is shown here is safe to show (api/run_config.py).

import type { RunConfig } from '../../types'

const MONO = "'JetBrains Mono', ui-monospace, monospace"

/** Whether the run recorded anything this section can show. */
export const hasRunConfig = (c: RunConfig | undefined): boolean =>
  Object.keys(c?.env ?? {}).length > 0 || Object.keys(c?.stages ?? {}).length > 0 || !!c?.manifest?.llm?.model

export default function RunConfigDetails({ runConfig }: { runConfig: RunConfig | undefined }) {
  if (!runConfig || !hasRunConfig(runConfig)) return null
  const env = Object.entries(runConfig.env ?? {})
  const stages = Object.entries(runConfig.stages ?? {})
  const llmModel = runConfig.manifest?.llm?.model ?? null
  return (
    <section aria-label="Run configuration">
      <div className="run-details-title">Run configuration{llmModel ? ` — ${llmModel}` : ''}</div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        {stages.length > 0 && (
          <div style={{ fontFamily: MONO, fontSize: 11, color: 'var(--ink-3)' }}>
            stages: {stages.map(([k, v]) => `${k}=${v ?? 'unknown'}`).join(', ')}
          </div>
        )}
        {env.length > 0 && (
          <div style={{ fontFamily: MONO, fontSize: 11, color: 'var(--ink-3)', wordBreak: 'break-all' }}>
            {env.map(([k, v]) => `${k}=${v}`).join('\n')}
          </div>
        )}
        {runConfig.git_rev && (
          <div style={{ fontFamily: MONO, fontSize: 11, color: 'var(--ink-4)' }}>
            git {String(runConfig.git_rev).slice(0, 12)}
          </div>
        )}
      </div>
    </section>
  )
}
