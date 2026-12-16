import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { RelatedReports } from '../api/client'
import Related from './Related'

const empty: RelatedReports = {
  state: 'no_matches',
  reports: [],
  truncated: false,
  source_limited: false,
  compared_values: 1,
  excluded: { benign: 0, common: 0, oversized: 0, blank: 0, probe_limited: 0, reruns: 0, identical_imports: 0 },
}

// The client the app builds in src/main.tsx: one retry, 5 s stale time.
function appClient() {
  return new QueryClient({ defaultOptions: { queries: { retry: 1, staleTime: 5_000 } } })
}

function renderPage(client: QueryClient = new QueryClient()) {
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/related/source']}>
        <Routes><Route path="/related/:jobId" element={<Related />} /></Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

afterEach(() => vi.unstubAllGlobals())

describe('Related reports', () => {
  it('announces loading, reports a failure, and retries the real client request', async () => {
    let reply: (response: Response) => void = () => { throw new Error('Request did not start') }
    const fetch = vi.fn()
      .mockImplementationOnce(() => new Promise<Response>(resolve => { reply = resolve }))
      .mockResolvedValueOnce(Response.json(empty))
    vi.stubGlobal('fetch', fetch)
    renderPage()
    expect(screen.getByRole('status')).toHaveTextContent('Loading')
    reply(new Response(null, { status: 503 }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not compute related reports')
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('No related reports found.')).toBeVisible()
    expect(fetch).toHaveBeenCalledTimes(2)
    expect(fetch.mock.calls[0][0]).toBe('/api/jobs/source/related')
  })

  it.each([
    ['no matches', Response.json(empty), 'No related reports found.'],
    ['nothing to compare', Response.json({ ...empty, state: 'nothing_to_compare' }), 'This report has no usable values to compare.'],
    ['not ready', new Response(null, { status: 409 }), 'This report has not been analysed yet.'],
  ])('announces %s as its own state', async (_state, response, message) => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response))
    renderPage()
    expect(await screen.findByText(message)).toHaveAttribute('role', 'status')
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('renders filenames and evidence as text, reports caps, and exposes review links', async () => {
    const filename = '<img src=x data-hostile>'
    const value = '<script>example()</script>'
    const match: RelatedReports = {
      ...empty, state: 'matches', truncated: true, source_limited: true,
      excluded: { ...empty.excluded, probe_limited: 1 },
      reports: [{
        job_id: 'target/path', filename, counts: { strong: 1, medium: 0, weak: 0 },
        evidence: [{ entity_type: 'command_line', strength: 'strong', value }],
      }],
    }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json(match)))
    const { container } = renderPage()
    expect(screen.getByRole('heading', { name: 'Related reports' })).toHaveFocus()
    expect(await screen.findByRole('link', { name: filename })).toHaveAttribute('href', '/review/target%2Fpath')
    expect(screen.getByText(value)).toBeVisible()
    expect(container.querySelector('[data-hostile], script')).toBeNull()
    expect(screen.getByText(/Shares 1 strong/)).toBeVisible()
    expect(screen.getByText(/source comparison limit/)).toBeVisible()
    expect(screen.getByText(/lookup limit was reached/)).toBeVisible()
    expect(screen.getByText(/More related reports/)).toBeVisible()
  })

  it('asks the server again when the page is reopened after a decision (spec D5)', async () => {
    const fetch = vi.fn()
      .mockResolvedValueOnce(Response.json(empty))
      .mockResolvedValueOnce(Response.json({ ...empty, state: 'matches' }))
    vi.stubGlobal('fetch', fetch)
    const client = appClient()
    const first = renderPage(client)
    expect(await screen.findByText('No related reports found.')).toBeVisible()
    first.unmount()
    // An analyst accepts or rejects a value in the review page here, then comes back.
    renderPage(client)
    await waitFor(() => expect(fetch).toHaveBeenCalledTimes(2))
  })

  it('renders two evidence rows with the same type and value, without a duplicate-key warning', async () => {
    const item = { entity_type: 'url', value: 'http://evil.com/a', strength: 'strong' as const }
    const match: RelatedReports = {
      ...empty, state: 'matches',
      reports: [{ job_id: 'target', filename: 'Target.pdf', counts: { strong: 2, medium: 0, weak: 0 }, evidence: [item, item] }],
    }
    const errors = vi.spyOn(console, 'error').mockImplementation(() => {})
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json(match)))
    renderPage()
    expect(await screen.findAllByText('http://evil.com/a')).toHaveLength(2)
    const duplicateKey = errors.mock.calls.some(call => String(call[0]).includes('same key'))
    errors.mockRestore()
    expect(duplicateKey).toBe(false)
  })

  it('says the report does not exist, without a retry, when the server answers 404', async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({ detail: 'Job not found' }), { status: 404 }))
    vi.stubGlobal('fetch', fetch)
    renderPage(appClient())
    expect(await screen.findByRole('alert')).toHaveTextContent('This report does not exist.')
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull()
    expect(fetch).toHaveBeenCalledTimes(1)
  })
})
