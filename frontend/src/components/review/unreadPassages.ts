// What the model did not read of a report, or read without finding anything (#1381),
// from the record Stage 3 keeps of its passages (pipeline/passages.py).  Pure.

import type { PassageReason, PassageRecord, PassageState, StageRecord } from '../../types'
import { toStringIndex } from './textSelection'

export type PassageFilter = 'unread' | 'empty'
export type ShownState = Exclude<PassageState, 'read'>

/** A passage to check.  `ranges` are string indices of the report text, without what
 *  another passage read; null when the position was not recorded. */
export interface PassageToCheck {
  /** The identifier of the passage in the record: identical passages share it. */
  id: string
  state: ShownState
  reason?: PassageReason
  ranges: Array<[number, number]> | null
}

export interface PassageList {
  /** In the order of the text, the passages without a position last. */
  items: PassageToCheck[]
  /** Every passage of the record in state `failed`, covered by a neighbour or not (#1511). */
  failed: number
  /** No passage of the report was read in full: said once, nothing is marked. */
  noneRead: boolean
}

/** `unknown`: Stage 3 ran and kept no record.  `not_run`: it did not run. */
export type UnreadPassages = 'unknown' | 'not_run' | PassageList

/** One stretch of the text the reader marks: sorted, never overlapping. */
export interface PassageMark {
  start: number
  end: number
  /** The place of the passage in the list the page walks. */
  key: number
  kind: PassageFilter
  title: string
}

export const filterOf = (state: ShownState): PassageFilter => (state === 'read_empty' ? 'empty' : 'unread')

/** Why a passage is in the list, in the words of the page. */
export function passageLabel(state: ShownState, reason?: PassageReason): string {
  if (state === 'read_empty') return 'Read, nothing found'
  if (state === 'failed') {
    if (reason === 'provider_failed') return 'The model did not answer'
    if (reason === 'no_usable_answer') return "The model's answer could not be used"
    return 'Reading it stopped on an error'
  }
  const why = reason === 'short' ? 'Too short' : reason === 'no_signal' ? 'No indicator and no known name in it' : ''
  if (state === 'techniques_only') {
    return why ? `${why}: only techniques were looked for` : 'Only techniques were looked for'
  }
  if (reason === 'short') return 'Too short to be sent to the model'
  return why ? `${why}: not sent to the model` : 'Not sent to the model'
}

// Where passages overlap, the first state of this list keeps the text.
const RANK: Record<PassageState, number> = { read: 0, read_empty: 1, failed: 2, not_sent: 3, techniques_only: 4 }

/** The record when it is one this page can read: it is stored JSON. */
function isRecordV1(record: PassageRecord | undefined): record is PassageRecord {
  return record?.version === 1 && Array.isArray(record.items) && record.items.every(i => !!i && i.state in RANK)
}

export function unreadPassages(stages: StageRecord[] | undefined, text: string): UnreadPassages {
  const stage = (stages ?? []).find(s => s.stage === '3')
  if (!stage || stage.status === 'skipped') return 'not_run'
  const record = stage.passages
  if (!isRecordV1(record)) return 'unknown'

  const at = toStringIndex(text)
  const spans = record.items.map(i =>
    i.start === null || i.end === null ? null : [at(i.start), at(i.end)] as const)

  // The text is cut at every bound; each cut goes to the first passage that asks for
  // it, best rank first.  `next` skips the cuts already taken, so this stays n log n.
  const bounds = [...new Set(spans.flatMap(s => s ?? []))].sort((a, b) => a - b)
  const place = new Map(bounds.map((b, i) => [b, i] as const))
  const next = bounds.map((_, i) => i)
  const free = (i: number): number => {
    while (next[i] !== i) i = next[i] = next[next[i]]
    return i
  }
  const taken = record.items.map((): Array<[number, number]> => [])
  const byRank = record.items.map((_, n) => n)
    .sort((a, b) => RANK[record.items[a].state] - RANK[record.items[b].state] || a - b)
  for (const n of byRank) {
    const span = spans[n]
    if (!span) continue
    const last = place.get(span[1])!
    for (let i = free(place.get(span[0])!); i < last; i = free(i + 1)) {
      next[i] = i + 1
      const ranges = taken[n]
      if (ranges.length && ranges[ranges.length - 1][1] === bounds[i]) ranges[ranges.length - 1][1] = bounds[i + 1]
      else ranges.push([bounds[i], bounds[i + 1]])
    }
  }

  const items: PassageToCheck[] = []
  record.items.forEach((item, n) => {
    if (item.state === 'read') return
    const passage = { id: item.id, state: item.state, reason: item.reason }
    if (!spans[n]) {
      items.push({ ...passage, ranges: null })
      return
    }
    const ranges = taken[n].flatMap(([start, end]): Array<[number, number]> => {
      while (start < end && /\s/.test(text[start])) start++
      while (end > start && /\s/.test(text[end - 1])) end--
      return start < end ? [[start, end]] : []
    })
    // Nothing left: all of it was read through its neighbours.
    if (ranges.length) items.push({ ...passage, ranges })
  })
  const first = (p: PassageToCheck) => p.ranges?.[0][0] ?? Number.MAX_SAFE_INTEGER
  items.sort((a, b) => first(a) - first(b))

  return {
    items,
    failed: record.items.filter(i => i.state === 'failed').length,
    noneRead: record.items.length > 0 && record.items.every(i => i.state !== 'read' && i.state !== 'read_empty'),
  }
}
