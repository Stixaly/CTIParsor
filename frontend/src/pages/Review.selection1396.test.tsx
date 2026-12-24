// #1396 — the passage an analyst selects goes to the server with the new entity,
// and the reader marks it where the server says it is.

import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ThemeProvider } from '../context/ThemeContext'
import type { Entity } from '../types'
import Review from './Review'

const TEXT = 'Orion was seen.\n\nÉté 𝒜𝒜, evil[.]example.com: then Orion came back.'
const SECOND = TEXT.lastIndexOf('Orion')          // a string index: 2 more than in characters

let rows: Entity[] = []
let posted: Array<Record<string, unknown>> = []
let refuse = false

beforeEach(() => {
  rows = []; posted = []; refuse = false
  Element.prototype.scrollIntoView = vi.fn()
  vi.spyOn(console, 'error').mockImplementation(() => {})
  Range.prototype.getBoundingClientRect = () => ({ left: 0, width: 0, bottom: 0 }) as DOMRect
  vi.stubGlobal('alert', vi.fn())
  vi.stubGlobal('fetch', vi.fn(async (input: string, init: RequestInit = {}) => {
    const url = String(input)
    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
    if (init.method === 'POST' && url.endsWith('/entities')) {
      const body = JSON.parse(String(init.body))
      posted.push(body)
      if (refuse) return json({ detail: 'reload the report and select it again' }, 409)
      const { start, end } = body.selection
      const row = {
        id: 'e1', job_id: 'job-1', context: '', confidence: 1, mitre_id: null, accepted: null, source: 'manual',
        decision_origin: null, control_sample: false, value: body.value, entity_type: body.entity_type,
        mentions: [{ start, end, sentence: 'then Orion came back.', mapped: true }],
      } as Entity
      rows = [row]
      return json(row)
    }
    if (url.endsWith('/entities')) return json(rows)
    if (url.endsWith('/relationships')) return json([])
    if (url.endsWith('/jobs/job-1')) {
      return json({ id: 'job-1', original_filename: 'r.txt', status: 'for_review', report_text: TEXT,
                    created_at: '', updated_at: '' })
    }
    return json({ detail: 'not in this test' }, 404)
  }))
})

afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals() })

const open = async () => {
  render(
    <ThemeProvider>
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter initialEntries={['/review/job-1']}>
          <Routes><Route path="/review/:jobId" element={<Review />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>
    </ThemeProvider>)
  await waitFor(() => expect(document.querySelector('article.doc')).not.toBeNull())
}

const pieceAt = (index: number) =>
  Array.from(document.querySelectorAll<HTMLElement>('article.doc [data-start]'))
    .filter(el => Number(el.dataset.start) <= index).pop()!

const selectSecondAndCreate = async () => {
  const piece = pieceAt(SECOND)
  const at = SECOND - Number(piece.dataset.start)
  const range = document.createRange()
  range.setStart(piece.firstChild!, at)
  range.setEnd(piece.firstChild!, at + 5)
  window.getSelection()!.removeAllRanges()
  window.getSelection()!.addRange(range)
  fireEvent.mouseUp(document.querySelector('article.doc')!)
  const search = await screen.findByPlaceholderText('Filter types…')
  fireEvent.change(search, { target: { value: 'malware' } })
  await act(async () => { fireEvent.keyDown(search, { key: 'Enter' }) })
}

it('sends the second occurrence, in characters, and marks that one', async () => {
  await open()
  await selectSecondAndCreate()
  await waitFor(() => expect(posted).toHaveLength(1))
  const start = [...TEXT.slice(0, SECOND)].length
  expect(start).toBe(SECOND - 2)
  expect(posted[0]).toMatchObject({ value: 'Orion', entity_type: 'malware',
                                    selection: { start, end: start + 5, text: 'Orion' } })
  await waitFor(() => expect(document.querySelectorAll('mark[data-eid="e1"]')).toHaveLength(1))
  const mark = document.querySelector<HTMLElement>('mark[data-eid="e1"]')!
  expect([mark.textContent, Number(mark.dataset.start)]).toEqual(['Orion', SECOND])
})

it('says why when the server refuses a stale selection', async () => {
  refuse = true
  await open()
  await selectSecondAndCreate()
  await waitFor(() => expect(window.alert).toHaveBeenCalledWith(expect.stringContaining('select it again')))
  expect(document.querySelector('mark')).toBeNull()
})
