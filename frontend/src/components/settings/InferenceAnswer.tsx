// The answer of the inference test to one pair on the LLM settings page (#1450, #1452): the state of the test while it
// runs, then the result of its step. The caller passes only the answer for the pair it shows (useInferenceTest).

import type { InferenceStep, InferenceTestStatus } from '../../types'
import { when } from '../TokenPanel'

// What each step status says, in short words; the server's fixed sentence follows it.
const STEP_LABELS: Record<string, string> = {
  ok: 'ok',
  not_configured: 'the key or the SDK is missing',
  egress_refused: 'the TLP marking forbids this provider',
  disabled: 'disabled',
  not_allowed: 'not allowed by this deployment',
  timeout: 'the time limit was exceeded',
  unreachable: 'the server cannot be reached',
  access_denied: 'access refused (HTTP 401 or 403)',
  model_absent: 'the model is not served',
  http_error: 'the server answered with an HTTP error',
  incompatible: 'the model does not read images',
  empty_answer: 'the model answered with nothing',
  truncated: 'the answer was cut at the token limit',
  invalid_answer: 'the answer is not the structured output asked for',
  wrong_answer: 'the answer is not the one expected',
  failed: 'the step failed',
}

/** One step's result: its status in words, then the server's sentence. */
export const stepText = (step: InferenceStep | null): string =>
  step === null ? 'no result was stored' : `${STEP_LABELS[step.status] ?? step.status}. ${step.detail}`

/** The state of the test, then the result of the step (`step`) under `title`. A test that asked for no pair for the
 *  figures read its image with the figures' active setting: the text's block then says so too (`step` text). */
export default function InferenceAnswer({ answer, step, title, busy }: {
  answer: InferenceTestStatus | null
  step: 'text' | 'vision'
  title: string
  busy: boolean
}) {
  const result = answer ? answer[step] : null
  return (
    <>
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
          <p style={{ margin: '2px 0' }}>{title}: {stepText(result)}</p>
          {step === 'text' && !answer.vision_candidate && (
            <p style={{ margin: '2px 0' }}>Vision: {stepText(answer.vision)}</p>
          )}
          {/* A waived probe skips only the capability check: the image is still read (api/inference_test.py). */}
          {step === 'vision' && result?.probe_waived === true && (
            <p style={{ margin: '2px 0' }}>
              The image probe is waived by VISION_ASSUME_CAPABLE: this answer comes from a real read of the image.
            </p>
          )}
        </div>
      )}
    </>
  )
}
