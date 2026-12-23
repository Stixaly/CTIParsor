// The figures on the LLM settings page (#1452, Stage 1f): the provider and the model the figures of a report are read
// with, the test of that pair, and the limits of the figure reading. Apart from the text: its own block, its own
// test, its own errors. The address and the key of each provider stay in the deployment, as for the text.

import type { ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { fetchLlmDiagnostic } from '../../api/client'
import {
  figuresPair, shownVision, visionError, type VisionChoice, type VisionDraft,
} from '../../api/llmSettings'
import type { InferenceCandidate } from '../../types'
import { buttonStyle, inputStyle } from '../TokenPanel'
import InferenceAnswer from './InferenceAnswer'
import { samePair, useInferenceTest } from './useInferenceTest'

/** The figures' block. `value` is the form (`visionOf`); `textPair` is the text's pair on screen, which `auto` follows;
 *  `figures` is the pair the figures' test asks for (null: none). `children` are the limits of the figure reading. */
export default function FiguresChoice({
  vision, value, textProvider, deploymentTextProvider, textPair, figures, errors, onChange, children,
}: {
  vision: VisionChoice
  value: VisionDraft
  /** The text's provider in use, and the deployment's: what `auto` names for the figures' pair. */
  textProvider: string
  deploymentTextProvider: string
  textPair: InferenceCandidate
  figures: InferenceCandidate | null
  errors: Record<string, string>
  onChange: (next: VisionDraft) => void
  children: ReactNode
}) {
  // What the worker knows of the vision providers, and the probe's own limit. Absent or empty on an older worker.
  const diagnostic = useQuery({ queryKey: ['llmDiagnostic'], queryFn: fetchLlmDiagnostic, retry: false })
  const described = diagnostic.data?.choices ?? []
  const probe = diagnostic.data?.vision

  const { run, busy, startError, readError, visionAnswer } = useInferenceTest()
  const answer = visionAnswer(figures)
  const problem = visionError(value)

  const shown = shownVision(vision, value)
  const shownNone = shown.provider === 'none'
  const namesModel = shown.provider !== 'auto' && shown.provider !== 'none'
  // Under auto the figures go to the text's provider: the warning follows the provider they go to.
  const sentTo = shown.provider === 'auto' ? textPair.provider : shown.provider
  const sentInfo = described.find(c => c.provider === sentTo)
  // A provider the worker does not describe is not warned about: its locality is not known.
  const remote = !shownNone && sentInfo !== undefined && !sentInfo.local

  // The test is asked for a pair the server does not hold yet: the setting changed, and the pair is neither the one in
  // use nor the deployment's (#1452).  A change of the text's provider under auto is only a warning (SettingsEditor).
  const activeFigures = figuresPair({ provider: vision.provider, model: vision.model ?? '' }, textProvider)
  const deploymentFigures = figuresPair(
    { provider: vision.deployment_provider, model: vision.deployment_model ?? '' }, deploymentTextProvider)
  const changed = value.on && (value.provider !== vision.provider || value.model.trim() !== (vision.model ?? '').trim())
  const needsTest = changed && figures !== null && !samePair(figures, activeFigures) && !samePair(figures, deploymentFigures)

  // Checked, the form starts from the active pair; when the active provider is refused, from the deployment's.
  const toggle = (on: boolean) => {
    if (!on) {
      onChange({ on: false, provider: '', model: '' })
      return
    }
    const from = vision.refused
      ? { provider: vision.deployment_provider, model: vision.deployment_model ?? '' }
      : { provider: vision.provider, model: vision.model ?? '' }
    onChange({ on: true, ...from })
  }

  return (
    <section style={{ marginTop: 16 }}>
      <h3 style={{ fontSize: 13, margin: '0 0 4px' }}>Figures</h3>
      <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: '0 0 4px' }}>
        Figures are the images of a report, read by a vision model apart from its text.
      </p>
      <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: '0 0 4px' }}>
        Now: {vision.provider}{vision.model ? `, ${vision.model}` : ''} ({vision.source})
      </p>
      {vision.refused && (
        <p role="alert" style={{ fontSize: 12, color: 'var(--no)', margin: '4px 0' }}>
          The figures provider this revision saved, {vision.provider}, is no longer allowed by this deployment.
          New analyses fail until another provider and model are saved.
        </p>
      )}
      <label style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 12, margin: '4px 0' }}>
        <input type="checkbox" checked={value.on} onChange={e => toggle(e.target.checked)} />
        Override the deployment&apos;s figures provider and model
      </label>

      {value.on && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: '4px 0 0' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
            <select aria-label="Figures provider" style={inputStyle} value={value.provider}
              aria-invalid={errors.VISION_PROVIDER ? true : undefined}
              onChange={e => onChange({ on: true, provider: e.target.value, model: value.model })}>
              {value.provider === '' && <option value="" disabled>Choose a provider</option>}
              <option value="auto">auto (follow the text provider)</option>
              <option value="none">none (do not read figures)</option>
              {vision.allowed.map(p => <option key={p} value={p}>{p}</option>)}
            </select>
            {!shownNone && value.provider !== '' && (
              <input type="text" aria-label="Figures model" list="figure-models" maxLength={200} style={{ ...inputStyle, width: 320 }}
                value={value.model} aria-invalid={errors.VISION_MODEL || problem ? true : undefined}
                onChange={e => onChange({ on: true, provider: value.provider, model: e.target.value })} />
            )}
            <datalist id="figure-models">
              {(probe?.available_models ?? []).map(m => <option key={m} value={m} />)}
            </datalist>
          </div>
          {!shownNone && value.provider !== '' && (
            <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: 0 }}>
              {namesModel ? 'The model is required for this provider.' : 'Optional: with auto, the text provider reads the figures with this model.'}
            </p>
          )}
          {remote && (
            <p style={{ fontSize: 12, color: 'var(--warn)', margin: 0 }}>
              The figures of reports marked TLP:CLEAR or TLP:GREEN will be sent to this remote provider.
            </p>
          )}
          <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: 0 }}>
            The address and the key of each provider are set by the deployment: they cannot be changed here.
          </p>
          {errors.VISION_PROVIDER && (
            <p style={{ fontSize: 12, color: 'var(--no)', margin: 0 }}>
              <code style={{ fontSize: 12 }}>VISION_PROVIDER</code>: {errors.VISION_PROVIDER}
            </p>
          )}
          {errors.VISION_MODEL && (
            <p style={{ fontSize: 12, color: 'var(--no)', margin: 0 }}>
              <code style={{ fontSize: 12 }}>VISION_MODEL</code>: {errors.VISION_MODEL}
            </p>
          )}
          {problem && <p style={{ fontSize: 12, color: 'var(--no)', margin: 0 }}>{problem}</p>}

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
            <button type="button" style={buttonStyle} disabled={busy || problem !== null || figures === null}
              onClick={() => void run(textPair, figures)}>
              Test the figures&apos; provider and model
            </button>
            {figures === null && (
              <span style={{ fontSize: 12, color: 'var(--ink-3)' }}>
                {shownNone ? 'No figure is sent: there is nothing to test.' : 'Name a model to test the figures.'}
              </span>
            )}
          </div>
          {startError && <p role="alert" style={{ fontSize: 12, color: 'var(--no)', margin: 0, overflowWrap: 'anywhere' }}>{startError}</p>}
          {readError !== null && (
            <p role="alert" style={{ fontSize: 12, color: 'var(--no)', margin: 0, overflowWrap: 'anywhere' }}>
              The result of the test could not be read ({readError}). You can run it again.
            </p>
          )}
          <InferenceAnswer answer={answer} step="vision" title="Figures" busy={busy} />
          {needsTest && (
            <p style={{ fontSize: 12, color: 'var(--warn)', margin: 0 }}>
              Saving these figures needs a successful test of them less than 15 minutes old.
            </p>
          )}
        </div>
      )}

      <div style={{ marginTop: 12 }}>
        <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: '0 0 4px' }}>
          The image probe of the diagnostic has its own limit
          {probe?.timeout_s != null ? ` (VISION_PROBE_TIMEOUT_S, ${probe.timeout_s} s, read only)` : ' (VISION_PROBE_TIMEOUT_S, read only)'}.
          It is not the limit of an analysis: that one is VISION_TIMEOUT_S below.
        </p>
        {children}
      </div>
    </section>
  )
}
