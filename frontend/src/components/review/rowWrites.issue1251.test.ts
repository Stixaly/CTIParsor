// #1251 — unit level of the undo banner: tallyWriteFailures must count only the
// failed writes that are still the newest on their row (`latest`), and count a
// superseded failure separately — a newer decision already stands on the row.

import { describe, it, expect } from 'vitest'
import { RowWrites, trackWrite, tallyWriteFailures, type WriteResult } from './rowWrites'

describe('rowWrites — tally of a batch of answers (#1251)', () => {
  it('undo after reject: a superseded failure is not a row still in its old state', async () => {
    const writes = new RowWrites()
    const reverted: string[] = []
    let failUndo!: (e: unknown) => void
    // The undo auto-accept PATCH is sent first…
    const undo = trackWrite(writes, ['e1'], () => new Promise((_res, rej) => { failUndo = rej }),
      id => { reverted.push(id) }, () => {})
    // …then the analyst rejects the same card: a newer write on the row.
    const reject = trackWrite(writes, ['e1'], () => Promise.resolve(),
      id => { reverted.push(id) }, () => {})
    failUndo(new Error('500: database unavailable'))
    const results: WriteResult[] = await Promise.all([undo, reject])

    expect(results[1]).toEqual({ ok: true })
    expect(results[0]).toMatchObject({ ok: false, latest: false })   // superseded by the reject
    expect(reverted).toEqual([])                                       // nothing reverted: the reject stands
    // What the base counted (`!r.ok`) — the misleading "still accepted" count:
    expect(results.filter(r => !r.ok).length).toBe(1)
    // The fix: only a failure that is still the newest write on the row counts.
    expect(tallyWriteFailures(results)).toEqual({ failed: 0, superseded: 1 })
  })

  it('a failure that is still the newest write on the row counts as failed', async () => {
    const writes = new RowWrites()
    const res = await trackWrite(writes, ['e1'], () => Promise.reject(new Error('500')), () => {}, () => {})
    expect(res).toMatchObject({ ok: false, latest: true })
    expect(tallyWriteFailures([res])).toEqual({ failed: 1, superseded: 0 })
  })
})
