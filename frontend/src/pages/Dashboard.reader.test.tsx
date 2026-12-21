// #707 — a reader opens a report read-only: the Dashboard does not send the
// analyst's status change before it opens a report "for review".

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { Job } from '../types'
import Dashboard from './Dashboard'
import { AuthContext, type AuthState } from '../context/AuthContext'

const JOB: Job = {
  id: 'job-1', original_filename: 'apt29.pdf', status: 'for_review',
  created_at: '2026-09-28T08:00:00Z', updated_at: '2026-09-28T08:00:00Z',
  entity_count: 12, relationship_count: 3,
}

const api = vi.hoisted(() => ({
  fetchJobs: vi.fn(),
  updateJobStatus: vi.fn(),
  fetchBaselineStatus: vi.fn(),
  fetchLlmDiagnostic: vi.fn(),
}))

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchJobs: api.fetchJobs,
  updateJobStatus: api.updateJobStatus,
  fetchBaselineStatus: api.fetchBaselineStatus,
  fetchLlmDiagnostic: api.fetchLlmDiagnostic,
}))

// A running job shows an activity card, whose rail follows the progress stream.
vi.mock('../hooks/useSSE', () => ({ useSSE: () => ({ latestStage: undefined }) }))

const signedIn = (role: 'reader' | 'analyst'): AuthState => ({
  status: 'signed-in',
  me: { auth_mode: 'local', username: 'u', display_name: 'U', role, auth_source: 'local', csrf_token: 'c' },
  can: minimum => minimum === 'reader' || role === 'analyst',
  setMe: () => undefined, signOut: () => Promise.resolve(), refresh: () => Promise.resolve(),
})

function renderAs(role: 'reader' | 'analyst') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <AuthContext.Provider value={signedIn(role)}>
        <MemoryRouter initialEntries={['/dashboard']}>
          <Routes>
            <Route path="/dashboard" element={<Dashboard />} />
            <Route path="/review/:jobId" element={<p>review page</p>} />
          </Routes>
        </MemoryRouter>
      </AuthContext.Provider>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  api.fetchJobs.mockReset().mockResolvedValue([JOB])
  api.updateJobStatus.mockReset()
  api.fetchBaselineStatus.mockReset().mockResolvedValue({ enabled: false, max_bytes: 0, max_objects: 0 })
  // Stage 3 would run: no no-LLM banner.
  api.fetchLlmDiagnostic.mockReset().mockResolvedValue({
    provider: 'vllm', model: 'm', provider_configured: true, missing: [],
    model_probe: { probed: true, reachable: true, detail: '' },
    vision: { provider: 'vllm', model: 'm', image_probe: true, probed: true, waived: false, reason: '' },
    egress: { tlp: 'AMBER', text: { tlp: 'AMBER', provider: 'vllm', host: '127.0.0.1', local: true, allowed: true, reason: '' }, figures: null },
    stage3: { would_run: true, provider_ready: true, egress_allowed: true, reasons: [] },
    configuration_doc: 'docs/configuration.md#qualified-for-10',
  })
})

describe('Dashboard — a reader opens a report (#707)', () => {
  it('opens a for_review report without sending a status change', async () => {
    renderAs('reader')

    fireEvent.click(await screen.findByRole('button', { name: 'Analyse' }))

    expect(await screen.findByText('review page')).toBeInTheDocument()
    expect(api.updateJobStatus).not.toHaveBeenCalled()
  })

  it('an analyst still moves the report to Reviewing before it opens', async () => {
    api.updateJobStatus.mockResolvedValue({ status: 'reviewing' })
    renderAs('analyst')

    fireEvent.click(await screen.findByRole('button', { name: 'Analyse' }))

    expect(await screen.findByText('review page')).toBeInTheDocument()
    expect(api.updateJobStatus).toHaveBeenCalledWith('job-1', 'reviewing')
  })
})

describe('Dashboard — the remove button of an activity card (#875)', () => {
  const RUNNING: Job = { ...JOB, id: 'job-2', original_filename: 'lazarus.pdf', status: 'processing' }

  it('a reader has no Remove job button on a running report', async () => {
    api.fetchJobs.mockResolvedValue([RUNNING])
    renderAs('reader')

    expect(await screen.findByText('lazarus.pdf')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Remove job' })).not.toBeInTheDocument()
  })

  it('an analyst has it', async () => {
    api.fetchJobs.mockResolvedValue([RUNNING])
    renderAs('analyst')

    expect(await screen.findByRole('button', { name: 'Remove job' })).toBeInTheDocument()
  })
})

// #1273 — DELETE /api/jobs/{id} is an admin's, or the importing analyst's
// (server: may_delete, 403 otherwise). GET /api/jobs carries can_delete per
// entry, and the dashboard shows Delete only where it is true.
describe('Dashboard — Delete follows the server’s can_delete (#1273)', () => {
  const OWN = { ...JOB, id: 'job-own', original_filename: 'own.pdf', can_delete: true } as Job
  const FOREIGN = { ...JOB, id: 'job-foreign', original_filename: 'foreign.pdf', can_delete: false } as Job

  it('an analyst sees Delete only on the report they may delete', async () => {
    api.fetchJobs.mockResolvedValue([OWN, FOREIGN])
    renderAs('analyst')

    await screen.findByText('foreign.pdf')
    expect(screen.getAllByRole('button', { name: 'Delete report' })).toHaveLength(1)
  })

  it('a reader sees no Delete even on a report marked can_delete', async () => {
    api.fetchJobs.mockResolvedValue([OWN])
    renderAs('reader')

    await screen.findByText('own.pdf')
    expect(screen.queryByRole('button', { name: 'Delete report' })).not.toBeInTheDocument()
  })

  it('an entry without can_delete (older server) keeps the analyst’s Delete', async () => {
    api.fetchJobs.mockResolvedValue([JOB])
    renderAs('analyst')

    expect(await screen.findByRole('button', { name: 'Delete report' })).toBeInTheDocument()
  })
})
