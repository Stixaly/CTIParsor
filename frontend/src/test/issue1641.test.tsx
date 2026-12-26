// Issue #1641 — Coverage read bundle.objects without a guard: one null entry (or a
// missing objects array) threw during render and blanked the page. Graph skips such
// entries (buildBundleGraph), so the server can serve them.

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import Coverage from '../pages/Coverage'

const api = vi.hoisted(() => ({
  fetchJob: vi.fn(),
  fetchBundle: vi.fn(),
  fetchCoverage: vi.fn(),
  fetchAttackIndex: vi.fn(),
  fetchCoverageReportRules: vi.fn(),
  fetchDetectionProposals: vi.fn(),
  lookupRules: vi.fn(),
}))

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  ...api,
}))

const COVERAGE = {
  job_id: 'job-1', techniques_total: 1, by_score: {}, validated: false,
  cells: [{
    technique_id: 'T1059', score: 2, corpora: ['corpus-a'], rule_count: 1,
    by_format: {
      sigma: { rule_count: 1, corpora: ['corpus-a'] },
      suricata: { rule_count: 0, corpora: [] },
      yara: { rule_count: 0, corpora: [] },
    },
  }],
}

beforeEach(() => {
  localStorage.clear()
  // A report built on another ATT&CK release than the running index: its own bundle is read.
  api.fetchJob.mockResolvedValue({
    job_id: 'job-1', original_filename: 'report.pdf',
    run_config: { manifest: { attack: { release: '18.1' } } },
  })
  api.fetchCoverage.mockResolvedValue(COVERAGE)
  api.fetchAttackIndex.mockResolvedValue({ release: '19.2', techniques: [], tactics: [] })
  api.fetchCoverageReportRules.mockResolvedValue({
    job_id: 'job-1', techniques: [], technique_total: 0, rule_total: 0, tag_total: 0, evidence_total: 0, evidence_only: false,
  })
  api.fetchDetectionProposals.mockResolvedValue({ job_id: 'job-1', proposals: [] })
  api.lookupRules.mockResolvedValue({ rules: [], requested: 0 })
})

describe('#1641 Coverage with a malformed bundle', () => {
  it('skips entries that are not objects instead of blanking the page', async () => {
    // The bundle arrives after the first paint: its render (the meta memo) is what throws.
    let deliverBundle!: (bundle: unknown) => void
    api.fetchBundle.mockReturnValue(new Promise(resolve => { deliverBundle = resolve }))
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/coverage/job-1']}>
          <Routes>
            <Route path="/coverage/:jobId" element={<Coverage />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(await screen.findByText('Export detection rules')).toBeInTheDocument()
    await waitFor(() => expect(api.fetchBundle).toHaveBeenCalledWith('job-1'))
    // Query updates reach React on a timer: wait for that render, inside act, so a throw there fails the test.
    await act(async () => {
      deliverBundle({
        id: 'bundle--1', type: 'bundle',
        objects: [null, 'junk', { type: 'attack-pattern', x_mitre_id: 'T1059', name: 'Command' }],
      })
      await new Promise(resolve => setTimeout(resolve, 50))
    })
    expect(screen.getByText('Export detection rules')).toBeInTheDocument()
  })
})
