// #1256 — the async finalize must not swallow the answer of waitForBundleCurrent:
// when the rebuild did not publish (timeout → false, or a failed status poll) the
// page must NOT claim "Completed" / offer "Download STIX", it keeps the bundle
// stale and tells the analyst.  Completion additionally requires the job re-read
// from the server to come back 'completed'.
//
// The decision is a pure function of Review.tsx (decideFinalizeOutcome) so it can
// be tested without rendering the page (the .tsx render tests hit a pre-existing
// double-React environment issue in this worktree).
import { describe, it, expect } from 'vitest'
import { decideFinalizeOutcome } from './Review'

describe('decideFinalizeOutcome (#1256)', () => {
  it('a timeout of waitForBundleCurrent (false) is NOT a completion', () => {
    expect(decideFinalizeOutcome({ bundleCurrent: false, refused: null, serverStatus: 'for_review' }))
      .toBe('not-current')
  })

  it('a failed status poll, swallowed to false, is NOT a completion either', () => {
    expect(decideFinalizeOutcome({ bundleCurrent: false, refused: null, serverStatus: null }))
      .toBe('not-current')
  })

  it('a 409 refusal is reported as refused, never as completed', () => {
    expect(decideFinalizeOutcome({ bundleCurrent: true, refused: 'stage 5 refused the bundle', serverStatus: 'for_review' }))
      .toBe('refused')
  })

  it('completion requires the job re-read from the server to be completed', () => {
    expect(decideFinalizeOutcome({ bundleCurrent: true, refused: null, serverStatus: 'completed' }))
      .toBe('completed')
    // the bundle is current but the server did not complete the report
    expect(decideFinalizeOutcome({ bundleCurrent: true, refused: null, serverStatus: 'for_review' }))
      .toBe('not-confirmed')
    // the job could not be re-read: no confirmation, no "Completed"
    expect(decideFinalizeOutcome({ bundleCurrent: true, refused: null, serverStatus: null }))
      .toBe('not-confirmed')
  })

  it('refusal wins over everything else', () => {
    expect(decideFinalizeOutcome({ bundleCurrent: false, refused: 'refused', serverStatus: 'completed' }))
      .toBe('refused')
  })
})
