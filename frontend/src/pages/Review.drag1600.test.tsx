// #1600 — a drag from one mark to another opens one panel, for the two marks.
// #1402 — a relationship list the server cut says so.

import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ThemeProvider } from '../context/ThemeContext'
import type { Entity } from '../types'
import Review from './Review'

const TEXT = 'APT29 used WellMess and then SUNBURST.'
const entity = (id: string, value: string) => ({
  id, job_id: 'job-1', context: '', confidence: 1, mitre_id: null, accepted: null, source: 'llm',
  decision_origin: null, control_sample: false, value, entity_type: 'malware', mentions: [],
}) as unknown as Entity
const ENTITIES = [entity('e1', 'APT29'), entity('e2', 'WellMess'), entity('e3', 'SUNBURST')]
let relTotal = 0

beforeEach(() => {
  relTotal = 0
  Element.prototype.scrollIntoView = vi.fn()
  vi.spyOn(console, 'error').mockImplementation(() => {})
  Range.prototype.getBoundingClientRect = () => ({ left: 0, width: 0, bottom: 0 }) as DOMRect
  vi.stubGlobal('fetch', vi.fn(async (input: string) => {
    const url = String(input)
    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
    if (url.endsWith('/entities')) return json(ENTITIES)
    if (url.endsWith('/relationships')) {
      return json([{ id: 'r1', job_id: 'job-1', source_value: 'APT29', relationship_type: 'uses',
                     target_value: 'WellMess', confidence: 1, accepted: null }])
    }
    if (url.includes('/bundle/meta')) {
      const none = { accepted: 0, rejected: 0, pending: 0, held: 0 }
      return json({ counts: { entities: { ...none, pending: 3 }, relationships: { ...none, pending: relTotal } },
                    unreviewed: { entities: 0, relationships: 0 } })
    }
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
  await waitFor(() => expect(document.querySelectorAll('mark[data-eid]')).toHaveLength(3))
}

const mark = (id: string) => document.querySelector<HTMLElement>(`mark[data-eid="${id}"]`)!

const select = (from: Node, to: Node) => {
  const range = document.createRange()
  range.setStart(from, 0)
  range.setEnd(to, to.textContent!.length)
  window.getSelection()!.removeAllRanges()
  window.getSelection()!.addRange(range)
}

it('a drag that passes over a third mark relates the two ends, in one panel', async () => {
  await open()
  document.elementFromPoint = () => mark('e3')
  fireEvent.pointerDown(mark('e1'), { button: 0, clientX: 0, clientY: 0 })
  fireEvent.pointerMove(window, { clientX: 90, clientY: 0 })
  select(mark('e1').firstChild!, mark('e3').firstChild!)     // what the browser selects meanwhile
  await act(async () => {
    fireEvent.pointerUp(window, { clientX: 90, clientY: 0 })
    fireEvent.mouseUp(document.querySelector('article.doc')!)
  })
  const panel = document.querySelector<HTMLElement>('.rc-pop')!
  expect(panel.textContent).toContain('SUNBURST')
  expect(panel.textContent).not.toContain('WellMess')
  expect(screen.queryByPlaceholderText('Filter types…')).toBeNull()
})

it('a selection that starts in a mark and ends in the text still names an entity', async () => {
  await open()
  document.elementFromPoint = () => document.querySelector('article.doc')
  fireEvent.pointerDown(mark('e1'), { button: 0, clientX: 0, clientY: 0 })
  fireEvent.pointerMove(window, { clientX: 40, clientY: 0 })
  select(mark('e1').firstChild!, mark('e1').nextSibling!.firstChild ?? mark('e1').nextSibling!)
  await act(async () => {
    fireEvent.pointerUp(window, { clientX: 40, clientY: 0 })
    fireEvent.mouseUp(document.querySelector('article.doc')!)
  })
  expect(await screen.findByPlaceholderText('Filter types…')).toBeInTheDocument()
  expect(document.querySelector('.rc-pop')).toBeNull()
})

it('says how many relationships are missing when the list was cut', async () => {
  relTotal = 5001
  await open()
  expect(await screen.findByText('1 of 5 001 loaded')).toHaveAttribute('role', 'status')
})

it('says nothing when the list is whole', async () => {
  relTotal = 1
  await open()
  await waitFor(() => expect(vi.mocked(fetch).mock.calls.some(c => String(c[0]).includes('/bundle/meta'))).toBe(true))
  expect(screen.queryByText(/loaded$/)).toBeNull()
})
