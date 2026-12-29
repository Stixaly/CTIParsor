// #1381 — the passages the model did not read are listed, marked in the text and
// walked, without anything being sent to the server.

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ThemeProvider } from '../context/ThemeContext'
import { useCanWrite } from '../context/AuthContext'
import Review from './Review'

vi.mock('../context/AuthContext', () => ({ useCanWrite: vi.fn(() => true) }))

// "Orion" is in the passage the model read, and again in one it did not.
const TEXT = 'Orion was seen.\n\nÉté 𝒜𝒜: then Orion came back.\n\nShort 😀 end.'
const SECOND = TEXT.lastIndexOf('Orion')
const chars = (index: number) => [...TEXT.slice(0, index)].length
const passage = (from: string, to: string, state: string, reason?: string) => ({
  chunk: 1, id: state, state, reason,
  start: chars(TEXT.indexOf(from)), end: chars(TEXT.indexOf(to) + to.length),
})

const ITEMS = [
  passage('Orion', 'seen.', 'read'),
  passage('Été', 'back.', 'not_sent', 'no_signal'),
  passage('Short', 'end.', 'failed', 'provider_failed'),
]

let writes: string[] = []
let posted: Array<Record<string, unknown>> = []
let scrolled: string[] = []

beforeEach(() => {
  writes = []; posted = []; scrolled = []
  vi.mocked(useCanWrite).mockReturnValue(true)
  Element.prototype.scrollIntoView = vi.fn(function (this: Element) { scrolled.push(this.textContent ?? '') })
  vi.spyOn(console, 'error').mockImplementation(() => {})
  Range.prototype.getBoundingClientRect = () => ({ left: 0, width: 0, bottom: 0 }) as DOMRect
  vi.stubGlobal('alert', vi.fn())
  vi.stubGlobal('fetch', vi.fn(async (input: string, init: RequestInit = {}) => {
    const url = String(input)
    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
    if (init.method && init.method !== 'GET') writes.push(`${init.method} ${url}`)
    if (init.method === 'POST' && url.endsWith('/entities')) {
      posted.push(JSON.parse(String(init.body)))
      return json({ detail: 'not in this test' }, 409)
    }
    if (url.endsWith('/entities')) return json([])
    if (url.endsWith('/relationships')) return json([])
    if (url.endsWith('/jobs/job-1')) {
      return json({ id: 'job-1', original_filename: 'r.txt', status: 'for_review', report_text: TEXT,
                    created_at: '', updated_at: '',
                    stages: [{ stage: '3', status: 'ran', passages: { version: 1, text_sha256: '', items: ITEMS } }] })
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
  await screen.findByRole('region', { name: 'Passages to check' })
}

const announced = () => document.querySelector('.passages-check [aria-live="polite"]')!.textContent
const marked = () => Array.from(document.querySelectorAll('article.doc [data-passage]')).map(e => e.textContent)
const current = () => Array.from(document.querySelectorAll('article.doc .passage-current')).map(e => e.textContent)
const press = (key: string, shiftKey = false, target: Element | Window = window) =>
  act(async () => { fireEvent.keyDown(target, { key, shiftKey }) })

const FIRST_UNREAD = 'Été 𝒜𝒜: then Orion came back.'

describe('passages to check on the review page', () => {
  it('marks the unread text only, and walks it with the buttons and n / Shift+N', async () => {
    await open()
    expect(marked()).toEqual([FIRST_UNREAD, 'Short 😀 end.'])
    expect(document.querySelectorAll('.doc-para.has-passage')).toHaveLength(2)

    await act(async () => { fireEvent.click(screen.getByText('Next')) })
    expect(announced()).toBe('1 of 2: No indicator and no known name in it: not sent to the model')
    expect(current()).toEqual([FIRST_UNREAD])
    await press('n')
    expect(announced()).toBe('2 of 2: The model did not answer')
    await press('N', true)
    expect(announced()).toContain('1 of 2')
    expect(scrolled).toEqual([FIRST_UNREAD, 'Short 😀 end.', FIRST_UNREAD])
    expect(writes).toEqual([])
  })

  it('does not take n typed in a field', async () => {
    await open()
    const input = document.body.appendChild(document.createElement('input'))
    await press('n', false, input)
    expect(announced()).toBe('')
    input.remove()
  })

  it('does not move behind an open window', async () => {
    await open()
    await press('?')
    await press('n')
    expect(announced()).toBe('')
    await press('Escape')
    await press('n')
    expect(announced()).toContain('1 of 2')
  })

  it('shows the Text view first, and works for a reader', async () => {
    vi.mocked(useCanWrite).mockReturnValue(false)
    await open()
    fireEvent.click(screen.getByText('Preview'))
    expect(document.querySelector('article.doc')).toBeNull()
    await press('n')
    expect(current()).toEqual([FIRST_UNREAD])
    expect(scrolled).toContain(FIRST_UNREAD)
    expect(writes).toEqual([])
  })

  it('marks nothing and walks nothing under a filter with no passage', async () => {
    await open()
    fireEvent.click(screen.getByText('Read, nothing found (0)'))
    expect(marked()).toEqual([])
    expect(screen.queryByText('Next')).toBeNull()
  })

  it('sends the exact position of the second occurrence, selected in an unread passage', async () => {
    await open()
    await press('n')
    const piece = Array.from(document.querySelectorAll<HTMLElement>('article.doc [data-start]'))
      .filter(el => Number(el.dataset.start) <= SECOND).pop()!
    expect(piece.dataset.passage).toBeDefined()
    const range = document.createRange()
    range.setStart(piece.firstChild!, SECOND - Number(piece.dataset.start))
    range.setEnd(piece.firstChild!, SECOND - Number(piece.dataset.start) + 5)
    window.getSelection()!.removeAllRanges()
    window.getSelection()!.addRange(range)
    fireEvent.mouseUp(document.querySelector('article.doc')!)
    const search = await screen.findByPlaceholderText('Filter types…')
    fireEvent.change(search, { target: { value: 'malware' } })
    await act(async () => { fireEvent.keyDown(search, { key: 'Enter' }) })
    await waitFor(() => expect(posted).toHaveLength(1))
    expect(posted[0]).toMatchObject({ selection: { start: chars(SECOND), end: chars(SECOND) + 5, text: 'Orion' } })
  })
})
