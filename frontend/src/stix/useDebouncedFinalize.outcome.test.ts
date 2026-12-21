// #1256 — the debounced rebuild must not swallow the answer of waitForBundleCurrent:
// a timeout (false) or a failed status poll keeps the bundle `pending` and flags
// `failed`, so the Graph page never serves/announces a bundle that was not rebuilt.
import { describe, it, expect } from 'vitest'
import { rebuildOutcome } from './useDebouncedFinalize'

describe('rebuildOutcome (#1256)', () => {
  it('a rebuild that did not publish (timeout / poll error → false) stays pending and failed', () => {
    expect(rebuildOutcome(false, 1, 1)).toEqual({ pending: true, failed: true })
  })

  it('a current bundle with no edit since the rebuild started clears pending', () => {
    expect(rebuildOutcome(true, 1, 1)).toEqual({ pending: false, failed: false })
  })

  it('an edit made during the rebuild keeps it pending, but is not a failure (#809)', () => {
    expect(rebuildOutcome(true, 2, 1)).toEqual({ pending: true, failed: false })
  })

  it('a timed-out rebuild with a newer edit is pending AND failed', () => {
    expect(rebuildOutcome(false, 2, 1)).toEqual({ pending: true, failed: true })
  })
})
