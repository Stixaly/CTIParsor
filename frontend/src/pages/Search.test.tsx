// The Search page (#688, ADR-0115): debounced query, pages walked through the
// cursor, excerpts rendered as text — a snippet carrying markup-looking text is
// shown literally, never parsed as HTML.

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { SearchPage } from '../types'
import Search from './Search'

const api = vi.hoisted(() => ({ searchReports: vi.fn() }))

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  searchReports: api.searchReports,
}))

const PAGE_1: SearchPage = {
  nextCursor: 'cursor-2',
  hits: [{
    job_id: 'job-1', filename: 'apt-report.pdf', status: 'for_review',
    tlp_level: 'AMBER', pap_level: null, created_at: '2026-12-01T10:00:00Z',
    matches: [
      { source: 'entity', field: 'value', match: 'exact_ioc', value: 'evil.com', entity_type: 'domain',
        snippet: 'evil.com' },
      { source: 'entity', field: 'context', match: 'text', value: 'evil.com', entity_type: 'domain',
        snippet: 'mail to <script>alert(1)</script> admin@evil.com was seen' },
    ],
  }],
}
const PAGE_2: SearchPage = {
  nextCursor: null,
  hits: [{
    job_id: 'job-2', filename: 'other.pdf', status: 'completed',
    tlp_level: null, pap_level: null, created_at: '2026-11-30T09:00:00Z',
    matches: [{ source: 'report', field: 'report_text', match: 'text', value: null, entity_type: null,
                snippet: '…the actor used evil.com hourly…' }],
  }],
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/search']}>
        <Search />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  api.searchReports.mockReset()
  api.searchReports.mockResolvedValueOnce(PAGE_1).mockResolvedValueOnce(PAGE_2)
})

describe('Search page (#688)', () => {
  it('searches after the debounce and shows the hits with their excerpts', async () => {
    renderPage()
    fireEvent.change(screen.getByLabelText('Search query'), { target: { value: 'evil[.]com' } })

    expect(await screen.findByText('apt-report.pdf')).toBeTruthy()
    await waitFor(() => expect(api.searchReports).toHaveBeenCalledWith('evil[.]com', 20, undefined))
    expect(screen.getByText('exact IoC')).toBeTruthy()
    expect(screen.getAllByText('evil.com').length).toBeGreaterThan(0)
    // the excerpt is plain text: shown literally, never parsed
    expect(screen.getByText(/<script>alert\(1\)<\/script>/)).toBeTruthy()
  })

  it('renders a snippet as text, not as HTML', async () => {
    const { container } = renderPage()
    fireEvent.change(screen.getByLabelText('Search query'), { target: { value: 'evil' } })
    await screen.findByText('apt-report.pdf')
    expect(container.querySelector('script')).toBeNull()
    expect(container.textContent).toContain('<script>alert(1)</script>')
  })

  it('walks the cursor with the More results button', async () => {
    renderPage()
    fireEvent.change(screen.getByLabelText('Search query'), { target: { value: 'evil' } })
    const more = await screen.findByRole('button', { name: /More results/ })
    fireEvent.click(more)
    await waitFor(() => expect(api.searchReports).toHaveBeenCalledWith('evil', 20, 'cursor-2'))
    expect(await screen.findByText('other.pdf')).toBeTruthy()
    // the last page has no cursor: the button is gone
    await waitFor(() => expect(screen.queryByRole('button', { name: /More results/ })).toBeNull())
  })

  it('shows when nothing matches', async () => {
    api.searchReports.mockReset().mockResolvedValue({ hits: [], nextCursor: null })
    renderPage()
    fireEvent.change(screen.getByLabelText('Search query'), { target: { value: 'nothing' } })
    expect(await screen.findByText(/No report matches/)).toBeTruthy()
  })

  it('does not search while the input is empty', async () => {
    renderPage()
    await new Promise(resolve => setTimeout(resolve, 400))
    expect(api.searchReports).not.toHaveBeenCalled()
  })
})
