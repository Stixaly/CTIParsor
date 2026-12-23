// The provider and the model of the text, on the LLM settings page (#1450): the administrator picks one of the
// providers this deployment allows and its model, tests the pair on a worker, then previews and saves it with the
// other settings (SettingsEditor). The address and the key of each provider stay in the deployment.

import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { errorDetail, fetchInferenceTest, fetchLlmDiagnostic, InferenceTestError, requestInferenceTest } from '../../api/client'
import { choiceError, type ChoiceDraft, type LlmChoice } from '../../api/llmSettings'
import type { InferenceCandidate, InferenceStep, InferenceTestStatus } from '../../types'
import { buttonStyle, inputStyle, when } from '../TokenPanel'

// While the test asked for is queued or running: read it every 2 s, as the installation page does (#1445).
const TEST_POLL_MS = 2_000

/** The test this page asked for: its identifier, when it was requested, and the pair it tests. */
interface Asked {
  request_id: string
  requested_at: string
  candidate: InferenceCandidate
}

const sameChoice = (a: InferenceCandidate, b: InferenceCandidate): boolean => a.provider === b.provider && a.model === b.model

/** Is this the test asked for, or a later one (another administrator's)? Both times come from the database clock. */
const answersRequest = (t: InferenceTestStatus, asked: Asked): boolean =>
  t.request_id === asked.request_id || (t.requested_at ?? '') > asked.requested_at

/** Is the test asked for still waiting, queued or running, or not read yet? */
const testInFlight = (t: InferenceTestStatus | undefined, asked: Asked | null): boolean =>
  asked !== null && !(t !== undefined && answersRequest(t, asked) && (t.state === 'done' || t.state === 'expired'))

/** One step of the test: its status and the fixed sentence the server gives for it. */
const stepText = (step: InferenceStep | null): string => (step === null ? 'no result was stored' : `${step.status}. ${step.detail}`)

/** Why the test was not started, in words; the server's detail follows. */
function startErrorText(err: unknown): string {
  if (err instanceof InferenceTestError) {
    if (err.status === 403) return 'The test was not started: only an administrator can run it.'
    const retry = err.status === 429 && err.retryAfter ? ` — try again in ${err.retryAfter} s` : ''
    return `The test was not started (${err.message})${retry}.`
  }
  return `The test was not started (${errorDetail(err)}).`
}

/** The provider and the model on the form, and the test of the pair. `errors` are the server's refusals of the last preview. */
export default function ProviderChoice({ choice, value, errors, onChange }: {
  choice: LlmChoice
  value: ChoiceDraft
  errors: Record<string, string>
  onChange: (next: ChoiceDraft) => void
}) {
  // What the worker knows of each provider: its host, what it lacks. Absent or empty on an older worker.
  const diagnostic = useQuery({ queryKey: ['llmDiagnostic'], queryFn: fetchLlmDiagnostic, retry: false })
  const described = diagnostic.data?.choices ?? []
  const info = described.find(c => c.provider === value.provider)
  const modelKey = choice.model_keys[value.provider]
  const modelProblem = (modelKey !== undefined ? errors[modelKey] : undefined) ?? choiceError(value)

  const [asked, setAsked] = useState<Asked | null>(null)
  const [starting, setStarting] = useState(false)
  const [startError, setStartError] = useState<string | null>(null)
  const test = useQuery({
    queryKey: ['inferenceTest'],
    queryFn: fetchInferenceTest,
    // Read again while the test asked for is in flight; the reads stop after an error.
    refetchInterval: query => (testInFlight(query.state.data, asked) && query.state.status !== 'error' ? TEST_POLL_MS : false),
    retry: false,
  })
  // An error ends the wait: the button is usable again, and the reason is on screen.
  const busy = starting || (testInFlight(test.data, asked) && !test.isError)
  // The answer is shown only for the pair typed: an answer for another pair says nothing about this one.
  const answer = test.data && test.data.candidate && sameChoice(test.data.candidate, value) ? test.data : null

  // A new provider brings the model the worker describes for it, else the one the settings know, or none.
  const knownModel = (provider: string): string =>
    provider === choice.provider ? choice.model : provider === choice.deployment_provider ? choice.deployment_model : ''
  const pickProvider = (provider: string) => onChange({
    on: true, provider, model: described.find(c => c.provider === provider)?.model ?? knownModel(provider),
  })
  // Checked, the form starts from the active pair; when the active provider is refused, from the deployment's.
  const toggle = (on: boolean) => {
    if (!on) {
      onChange({ on: false, provider: '', model: '' })
      return
    }
    const from = choice.refused
      ? { provider: choice.deployment_provider, model: choice.deployment_model }
      : { provider: choice.provider, model: choice.model }
    onChange({ on: true, ...from })
  }

  const runTest = async () => {
    const candidate = { provider: value.provider, model: value.model }
    setStartError(null)
    setStarting(true)
    try {
      const requested = await requestInferenceTest(candidate)
      setAsked({ ...requested, candidate })
    } catch (err) {
      // The last answer stays on screen; the reason is said beside the button.
      setStartError(startErrorText(err))
    } finally {
      setStarting(false)
    }
    void test.refetch()
  }

  // The server asks for a fresh test of a pair that is neither the active one nor the deployment's; it decides.
  const isActive = sameChoice(value, { provider: choice.provider, model: choice.model })
  const isDeployment = sameChoice(value, { provider: choice.deployment_provider, model: choice.deployment_model })
  const needsTest = value.on && !isActive && !isDeployment
  const remote = info !== undefined && !info.local

  return (
    <fieldset style={{ border: 0, margin: '0 0 8px', padding: 0, minWidth: 0 }}>
      <legend style={{ fontSize: 13, margin: '0 0 4px', padding: 0 }}>Provider and model</legend>
      <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: '0 0 4px' }}>
        Now: {choice.provider}, {choice.model} ({choice.source})
      </p>
      {choice.refused && (
        <p role="alert" style={{ fontSize: 12, color: 'var(--no)', margin: '4px 0' }}>
          The provider this revision saved, {choice.provider}, is no longer allowed by this deployment.
          New analyses fail until another provider and model are saved.
        </p>
      )}
      <label style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 12, margin: '4px 0' }}>
        <input type="checkbox" checked={value.on} onChange={e => toggle(e.target.checked)} />
        Override the deployment&apos;s provider and model
      </label>

      {value.on && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: '4px 0 0' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
            <select aria-label="Provider" style={inputStyle} value={value.provider}
              aria-invalid={errors.LLM_PROVIDER ? true : undefined}
              onChange={e => pickProvider(e.target.value)}>
              {value.provider === '' && <option value="" disabled>Choose a provider</option>}
              {choice.allowed.map(p => <option key={p} value={p}>{p}</option>)}
            </select>
            <input type="text" aria-label="Model" list="choice-models" maxLength={200} style={{ ...inputStyle, width: 320 }}
              value={value.model} aria-invalid={modelProblem ? true : undefined}
              onChange={e => onChange({ on: true, provider: value.provider, model: e.target.value })} />
            <datalist id="choice-models">
              {(info?.model_probe.available_models ?? []).map(m => <option key={m} value={m} />)}
            </datalist>
          </div>
          <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: 0 }}>
            {info
              ? `Host: ${info.host ?? 'none'} (${info.local ? 'local' : 'remote'}).${info.missing.length > 0 ? ` Missing: ${info.missing.join(', ')}.` : ''}`
              : diagnostic.isPending
                ? 'Reading the providers…'
                : 'The worker has not described this provider: its host and what it lacks are not known.'}
          </p>
          {remote && (
            <p style={{ fontSize: 12, color: 'var(--warn)', margin: 0 }}>
              The text of CLEAR and GREEN reports will be sent to this remote provider.
            </p>
          )}
          <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: 0 }}>
            The address and the key of each provider are set by the deployment: they cannot be changed here.
          </p>
          {errors.LLM_PROVIDER && (
            <p style={{ fontSize: 12, color: 'var(--no)', margin: 0 }}>
              <code style={{ fontSize: 12 }}>LLM_PROVIDER</code>: {errors.LLM_PROVIDER}
            </p>
          )}
          {modelKey !== undefined && errors[modelKey] && (
            <p style={{ fontSize: 12, color: 'var(--no)', margin: 0 }}>
              <code style={{ fontSize: 12 }}>{modelKey}</code>: {errors[modelKey]}
            </p>
          )}
          {choiceError(value) && <p style={{ fontSize: 12, color: 'var(--no)', margin: 0 }}>{choiceError(value)}</p>}

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
            <button type="button" style={buttonStyle} disabled={busy || choiceError(value) !== null}
              onClick={() => void runTest()}>
              Test this provider and model
            </button>
          </div>
          {startError && <p role="alert" style={{ fontSize: 12, color: 'var(--no)', margin: 0, overflowWrap: 'anywhere' }}>{startError}</p>}
          {asked !== null && test.isError && (
            <p role="alert" style={{ fontSize: 12, color: 'var(--no)', margin: 0, overflowWrap: 'anywhere' }}>
              The result of the test could not be read ({errorDetail(test.error)}). You can run it again.
            </p>
          )}
          {busy && answer === null && (
            <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: 0 }}>Waiting for a worker to answer the test.</p>
          )}
          {answer?.state === 'queued' && (
            <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: 0 }}>Queued: the test waits for a worker to take it.</p>
          )}
          {answer?.state === 'running' && (
            <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: 0 }}>Running: a worker is making the two calls.</p>
          )}
          {answer?.state === 'expired' && (
            <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: 0 }}>
              The test expired: no worker took it, or the worker stopped before it finished. You can run it again.
            </p>
          )}
          {answer?.state === 'done' && (
            <div style={{ fontSize: 12, color: 'var(--ink-2)' }}>
              {answer.finished_at && <p style={{ margin: '2px 0' }}>Tested {when(answer.finished_at)}.</p>}
              <p style={{ margin: '2px 0' }}>Text: {stepText(answer.text)}</p>
              <p style={{ margin: '2px 0' }}>Vision: {stepText(answer.vision)}</p>
            </div>
          )}
          {needsTest && (
            <p style={{ fontSize: 12, color: 'var(--warn)', margin: 0 }}>
              Saving this provider and model needs a successful test of them less than 15 minutes old.
            </p>
          )}
        </div>
      )}
    </fieldset>
  )
}
