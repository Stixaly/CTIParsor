// The inference test of the LLM settings page (#1450, #1452): asks a worker to test a text pair and, with it, the
// figures' pair, then reads the answer while it is in flight. The provider block and the figures block share it.
// The server keeps only the last test, so an answer counts only for the pair it shows: `textAnswer` and
// `visionAnswer` return the test for their pair, and null for any other.

import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { errorDetail, fetchInferenceTest, InferenceTestError, requestInferenceTest } from '../../api/client'
import type { InferenceCandidate, InferenceTestStatus } from '../../types'

// While the test asked for is queued or running: read it every 2 s, as the installation page does (#1445).
const TEST_POLL_MS = 2_000

/** The test this page asked for: its identifier, when it was requested, and the pairs it tests. */
interface Asked {
  request_id: string
  requested_at: string
  text: InferenceCandidate
  figures: InferenceCandidate | null
}

/** The same provider and model; a missing pair is never the same. */
export const samePair = (a: InferenceCandidate | null | undefined, b: InferenceCandidate | null | undefined): boolean =>
  !!a && !!b && a.provider === b.provider && a.model === b.model

/** Is this the test asked for, or a later one (another administrator's)? Both times come from the database clock. */
const answersRequest = (t: InferenceTestStatus, asked: Asked): boolean =>
  t.request_id === asked.request_id || (t.requested_at ?? '') > asked.requested_at

/** Is a test still waiting: the one asked for and not read yet, or any test a worker has not finished? */
const testInFlight = (t: InferenceTestStatus | undefined, asked: Asked | null): boolean =>
  (asked !== null && !(t !== undefined && answersRequest(t, asked) && (t.state === 'done' || t.state === 'expired'))) ||
  t?.state === 'queued' || t?.state === 'running'

/** Why the test was not started, in words; the server's detail follows. */
function startErrorText(err: unknown): string {
  if (err instanceof InferenceTestError) {
    if (err.status === 403) return 'The test was not started: only an administrator can run it.'
    const retry = err.status === 429 && err.retryAfter ? ` — try again in ${err.retryAfter} s` : ''
    return `The test was not started (${err.message})${retry}.`
  }
  return `The test was not started (${errorDetail(err)}).`
}

/** The test, its start and its reads. `busy` is true while a test is asked for or in flight; a read that failed ends it. */
export function useInferenceTest() {
  const [asked, setAsked] = useState<Asked | null>(null)
  const [starting, setStarting] = useState(false)
  const [startError, setStartError] = useState<string | null>(null)
  const test = useQuery({
    queryKey: ['inferenceTest'],
    queryFn: fetchInferenceTest,
    // Read again while a test is in flight; the reads stop after an error.
    refetchInterval: query => (testInFlight(query.state.data, asked) && query.state.status !== 'error' ? TEST_POLL_MS : false),
    retry: false,
  })
  // An error ends the wait: the buttons are usable again, and the reason is on screen.
  const busy = starting || (testInFlight(test.data, asked) && !test.isError)

  /** Asks for the test of `text`, and of `figures` when there is a pair for them; the answer is read from then on. */
  const run = async (text: InferenceCandidate, figures: InferenceCandidate | null) => {
    setStartError(null)
    setStarting(true)
    try {
      const requested = figures === null ? await requestInferenceTest(text) : await requestInferenceTest(text, figures)
      setAsked({ ...requested, text, figures })
    } catch (err) {
      // The last answer stays on screen; the reason is said beside the button.
      setStartError(startErrorText(err))
    } finally {
      setStarting(false)
    }
    void test.refetch()
  }

  /** The test, when it asked for the text pair shown; null for another pair. */
  const textAnswer = (pair: InferenceCandidate): InferenceTestStatus | null =>
    test.data && samePair(test.data.candidate, pair) ? test.data : null

  /** The test, when it asked for the figures' pair shown; null for another pair or none. */
  const visionAnswer = (pair: InferenceCandidate | null): InferenceTestStatus | null =>
    test.data && samePair(test.data.vision_candidate, pair) ? test.data : null

  return {
    run,
    busy,
    startError,
    readError: asked !== null && test.isError ? errorDetail(test.error) : null,
    textAnswer,
    visionAnswer,
  }
}
