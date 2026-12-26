// Issue #1660 — Dashboard: the guard "a delete is pending" was global, so while job A
// was being deleted, Delete on job B did nothing and gave no feedback.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import Dashboard from '../pages/Dashboard'
import { AuthContext, type AuthState } from '../context/AuthContext'
import type { Job } from '../types'

const api = vi.hoisted(() => ({
  fetchJobs: vi.fn(),
  fetchLlmDiagnostic: vi.fn(),
  fetchBundleStatus: vi.fn(),
  deleteJob: vi.fn(),
}))

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  ...api,
}))

const job = (id: string): Job => ({
  id, original_filename: `${id}.pdf`, status: 'completed',
  created_at: '2026-12-01T10:00:00Z', updated_at: '2026-12-01T10:05:00Z',
})

// Authentication off: the page may write, as it does by default.
const AUTH: AuthState = {
  status: 'off', me: null, can: () => true,
  setMe: () => undefined, signOut: vi.fn(() => Promise.resolve()), refresh: () => Promise.resolve(),
}

function renderDashboard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={client}>
      <AuthContext.Provider value={AUTH}>
        <MemoryRouter initialEntries={['/dashboard']}>
          <Dashboard />
        </MemoryRouter>
      </AuthContext.Provider>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  api.fetchJobs.mockResolvedValue([job('job-a'), job('job-b')])
  // A configured LLM: the install banner stays out of the way.
  api.fetchLlmDiagnostic.mockResolvedValue({ stage3: { would_run: true, provider_ready: true, egress_allowed: true, reasons: [] } })
  api.fetchBundleStatus.mockResolvedValue({ review_revision: 0, bundle_review_revision: null, bundle_stale: false })
  api.deleteJob.mockReset()
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('#1660 Dashboard — a pending delete does not block another job', () => {
  it('deletes job B while job A is still being deleted', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    api.deleteJob.mockReturnValue(new Promise(() => {}))
    renderDashboard()
    await waitFor(() => expect(screen.getAllByRole('button', { name: 'Delete report' })).toHaveLength(2))

    const [deleteA, deleteB] = screen.getAllByRole('button', { name: 'Delete report' })
    fireEvent.click(deleteA)
    await waitFor(() => expect(api.deleteJob).toHaveBeenCalledWith('job-a'))

    fireEvent.click(deleteB)
    await waitFor(() => expect(api.deleteJob).toHaveBeenCalledWith('job-b'))
    expect(api.deleteJob).toHaveBeenCalledTimes(2)

    // Job A is still being deleted: its card says so, and a second click on it sends nothing.
    expect(deleteA).toBeDisabled()
    fireEvent.click(deleteA)
    await new Promise(resolve => setTimeout(resolve, 20))
    expect(api.deleteJob).toHaveBeenCalledTimes(2)
  })
})
