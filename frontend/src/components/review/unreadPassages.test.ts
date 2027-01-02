import { describe, expect, it } from 'vitest'
import type { PassageRecord, PassageState, StageRecord } from '../../types'
import { passageLabel, unreadPassages, type PassageList } from './unreadPassages'

type Item = PassageRecord['items'][number]

/** A passage given by string indices of `text`, sent as the server does: in characters. */
const at = (text: string, start: number, end: number, state: PassageState, reason?: Item['reason']): Item => ({
  chunk: 1, id: `${state}-${start}`, state, reason,
  start: [...text.slice(0, start)].length, end: [...text.slice(0, end)].length,
})

const stages = (items: Item[], status = 'ran'): StageRecord[] =>
  [{ stage: '3', status, passages: { version: 1, text_sha256: '', items } }]

const list = (text: string, items: Item[]) => unreadPassages(stages(items), text) as PassageList

const texts = (text: string, items: Item[]) =>
  list(text, items).items.map(p => [p.state, p.ranges?.map(([a, b]) => text.slice(a, b))])

describe('unreadPassages', () => {
  it('keeps the exact text with accents, emoji and Cyrillic before and inside it', () => {
    const text = 'Été 😀𝒜: lu. Привет 😀 пропущено. fin'
    const start = text.indexOf('Привет')
    const end = text.indexOf(' fin')
    expect(texts(text, [at(text, 0, start, 'read'), at(text, start, end, 'not_sent', 'short')]))
      .toEqual([['not_sent', ['Привет 😀 пропущено.']]])
  })

  it('takes what a read passage covers out of the others, edges trimmed', () => {
    const text = 'aaaa bbbb cccc dddd'
    expect(texts(text, [at(text, 0, 9, 'read'), at(text, 5, 19, 'failed', 'exception')]))
      .toEqual([['failed', ['cccc dddd']]])
    expect(texts(text, [at(text, 0, 14, 'read_empty'), at(text, 10, 19, 'not_sent', 'no_signal')]))
      .toEqual([['read_empty', ['aaaa bbbb cccc']], ['not_sent', ['dddd']]])
    expect(texts(text, [at(text, 0, 9, 'read'), at(text, 5, 19, 'read_empty')]))
      .toEqual([['read_empty', ['cccc dddd']]])
  })

  it('drops a passage its neighbours read entirely, and splits one read in its middle', () => {
    const text = 'aaaa bbbb cccc dddd'
    expect(texts(text, [at(text, 0, 14, 'read'), at(text, 5, 15, 'failed')])).toEqual([])
    expect(texts(text, [at(text, 5, 9, 'read'), at(text, 0, 19, 'not_sent')]))
      .toEqual([['not_sent', ['aaaa', 'cccc dddd']]])
  })

  it('gives an overlap of two unread passages to failed, then not_sent, then techniques_only', () => {
    const text = 'aaaa bbbb cccc dddd'
    expect(texts(text, [
      at(text, 0, 9, 'techniques_only', 'short'),
      at(text, 5, 14, 'not_sent', 'short'),
      at(text, 10, 19, 'failed', 'provider_failed'),
    ])).toEqual([['techniques_only', ['aaaa']], ['not_sent', ['bbbb']], ['failed', ['cccc dddd']]])
  })

  it('keeps id, state and reason, and lists a passage without a position last', () => {
    const text = 'aaaa bbbb'
    const nowhere: Item = { chunk: 2, id: 'x', start: null, end: null, state: 'failed', reason: 'exception' }
    expect(list(text, [nowhere, at(text, 0, 4, 'not_sent', 'short')]).items).toEqual([
      { id: 'not_sent-0', state: 'not_sent', reason: 'short', ranges: [[0, 4]] },
      { id: 'x', state: 'failed', reason: 'exception', ranges: null },
    ])
  })

  it('says when no passage was read', () => {
    const text = 'aaaa bbbb'
    expect(list(text, [at(text, 0, 4, 'failed'), at(text, 5, 9, 'techniques_only')]).noneRead).toBe(true)
    expect(list(text, [at(text, 0, 4, 'failed'), at(text, 5, 9, 'read_empty')]).noneRead).toBe(false)
    expect(list(text, []).noneRead).toBe(false)
  })

  it('counts every failed passage of the record, one that a neighbour read included (#1511)', () => {
    const text = 'aaaa bbbb'
    expect(list(text, [at(text, 0, 4, 'failed'), at(text, 5, 9, 'read_empty')]).failed).toBe(1)
    // Over the same text, a passage that read it (read_empty) takes it: the failed one is not listed, but counted.
    const covered = list(text, [at(text, 0, 4, 'read_empty'), at(text, 0, 4, 'failed'), at(text, 5, 9, 'not_sent', 'short')])
    expect(covered.items.map(p => p.state)).toEqual(['read_empty', 'not_sent'])
    expect(covered.failed).toBe(1)
    expect(list(text, []).failed).toBe(0)
  })

  it('never takes a missing or unknown record for "all read"', () => {
    expect(unreadPassages([{ stage: '3', status: 'ran' }], 'x')).toBe('unknown')
    expect(unreadPassages([{ stage: '3', status: 'ran',
                             passages: { version: 2, text_sha256: '', items: [] } }], 'x')).toBe('unknown')
    expect(unreadPassages(stages([at('x', 0, 1, 'later' as PassageState)]), 'x')).toBe('unknown')
    expect(unreadPassages(undefined, 'x')).toBe('not_run')
    expect(unreadPassages([{ stage: '3', status: 'skipped' }], 'x')).toBe('not_run')
  })

  it('reads the record of a failed stage', () => {
    const found = unreadPassages(stages([at('abcd', 0, 4, 'failed')], 'failed'), 'abcd') as PassageList
    expect(found.noneRead).toBe(true)
  })

  it('handles 200 overlapping passages of a 600,000 character report', () => {
    const text = 'word '.repeat(119_999) + '𝒜word'
    const items: Item[] = Array.from({ length: 200 }, (_, n) => ({
      chunk: n + 1, id: String(n), start: n * 3000, end: Math.min(n * 3000 + 3400, 600_000),
      state: n % 2 ? 'read' : 'not_sent', reason: n % 2 ? undefined : 'short',
    }))
    expect(list(text, items).items).toHaveLength(100)
  })

  it('words each reason', () => {
    expect(passageLabel('not_sent', 'short')).toBe('Too short to be sent to the model')
    expect(passageLabel('not_sent', 'no_signal'))
      .toBe('No indicator and no known name in it: not sent to the model')
    expect(passageLabel('techniques_only', 'short')).toBe('Too short: only techniques were looked for')
    expect(passageLabel('failed', 'provider_failed')).toBe('The model did not answer')
    expect(passageLabel('failed', 'no_usable_answer')).toBe("The model's answer could not be used")
    expect(passageLabel('read_empty')).toBe('Read, nothing found')
  })
})
