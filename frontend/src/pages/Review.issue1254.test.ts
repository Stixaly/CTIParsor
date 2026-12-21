// #1254 — changeType was silent when an OLDER type change failed while a newer one
// was already sent (`!res.ok && !res.latest`), unlike setAccepted which reports
// "an earlier decision … was not saved; the newer one stands".
//
// NOTE: this is a .ts test on purpose. Rendering <Review /> in this worktree hits a
// double-React resolution (Review.writes.test.tsx fails the same way on the base
// commit 3228e8ff), so the failure note is extracted as a pure exported function of
// Review.tsx — `changeTypeFailureNote` — and tested here without rendering.

import { describe, it, expect } from 'vitest'
import type { WriteResult } from '../components/review/rowWrites'

// Loaded once for all the tests (the page module is heavy).  The base has no such
// export: these assertions fail there because the note is undefined, i.e. because
// the base silently drops `!res.ok && !res.latest`.
const reviewModule = import('./Review') as Promise<
  { changeTypeFailureNote?: (r: WriteResult, l: string) => unknown }
>

async function noteFor(res: WriteResult, label: string) {
  const mod = await reviewModule
  return mod.changeTypeFailureNote?.(res, label)
}

const failed = (latest: boolean): WriteResult => ({ ok: false, error: new Error('500: database unavailable'), latest })

describe('Review — changeType failure note (#1254)', () => {
  it('reports an older failed type change: "an earlier … was not saved; the newer one stands", no retry', { timeout: 60_000 }, async () => {
    expect(await noteFor(failed(false), 'WellMess')).toEqual({
      message: 'An earlier type change on "WellMess" was not saved; the newer one stands.',
      canRetry: false,
    })
  })

  it('still reports a failed LATEST type change, with a retry (existing behaviour kept)', { timeout: 60_000 }, async () => {
    expect(await noteFor(failed(true), 'WellMess')).toEqual({
      message: 'The type of "WellMess" was not saved; the page shows the server\'s copy again.',
      canRetry: true,
    })
  })

  it('is silent on success', { timeout: 60_000 }, async () => {
    expect(await noteFor({ ok: true }, 'WellMess')).toBeNull()
  })

  it('falls back to the id when the value is unknown', { timeout: 60_000 }, async () => {
    expect(await noteFor(failed(false), 'e-42')).toEqual({
      message: 'An earlier type change on "e-42" was not saved; the newer one stands.',
      canRetry: false,
    })
  })
})
