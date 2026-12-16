import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import Coverage from './Coverage'

// #1098.2 — a report built on another ATT&CK track than the one the API runs now
// must be read against ITS OWN release's data (declared in its run manifest,
// run_config.manifest.attack.release — the same field the Navigator layer
// records, #703), not against the running track's index: a technique that exists
// only in the report's track would otherwise be misplaced or dropped.
const api = vi.hoisted(() => ({
  fetchJob: vi.fn(),
  fetchCoverage: vi.fn(),
  fetchAttackIndex: vi.fn(),
  fetchCoverageReportRules: vi.fn(),
  fetchDetectionProposals: vi.fn(),
  fetchBundle: vi.fn(),
  lookupRules: vi.fn(),
  downloadExportSelection: vi.fn(),
}))

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  ...api,
}))

vi.mock('../api/auth', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/auth')>()),
  fetchMe: () => Promise.resolve({
    auth_mode: 'off', username: null, display_name: null, role: null, auth_source: null, csrf_token: null,
  }),
}))

const RULE = {
  id: 'r1', format: 'sigma', corpus: 'corpus-a', license: 'MIT', severity: 'high',
  title: 'Suspicious PowerShell', bytes: 120, evidence_count: 0, title_count: 0, matches: [],
}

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

const REPORT_RULES = {
  job_id: 'job-1', techniques: [{ technique_id: 'T1059', rules: [RULE] }],
  technique_total: 1, rule_total: 1, tag_total: 1, evidence_total: 0, evidence_only: false,
}

// The index of the track the API runs NOW (20.0): it spells T1059 differently and
// files it under Impact — wrong for a report built on 19.2.
const INDEX_20 = {
  release: '20.0',
  tactics: [],
  techniques: [{ id: 'T1059', name: 'Wrong name from 20.0', domain: 'enterprise-attack', tactics: ['impact'] }],
}

// The report's own STIX bundle: its attack-patterns were written from the release
// the report declares (19.2), with the 19.2 name and tactic.
const BUNDLE_19 = {
  id: 'bundle-1', type: 'bundle',
  objects: [{
    id: 'attack-pattern--1', type: 'attack-pattern', name: 'Command and Scripting Interpreter',
    x_mitre_id: 'T1059', x_mitre_domains: ['enterprise-attack'],
    kill_chain_phases: [{ kill_chain_name: 'mitre-attack', phase_name: 'execution' }],
  }],
}

const JOB_19 = {
  id: 'job-1', original_filename: 'report.pdf', status: 'completed',
  run_config: { manifest: { attack: { release: '19.2' } } },
}

function renderPage() {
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
}

beforeEach(() => {
  localStorage.clear()
  api.fetchCoverage.mockResolvedValue(COVERAGE)
  api.fetchCoverageReportRules.mockResolvedValue(REPORT_RULES)
  api.fetchDetectionProposals.mockResolvedValue({ job_id: 'job-1', proposals: [] })
  api.lookupRules.mockResolvedValue({ rules: [], requested: 0 })
  api.downloadExportSelection.mockResolvedValue({ blob: new Blob(['zip']), filename: 'r.zip' })
  URL.createObjectURL = vi.fn(() => 'blob:zip')
  URL.revokeObjectURL = vi.fn()
})

describe('Coverage — a report built on another ATT&CK track than the API runs (#1098.2)', () => {
  it('labels the release the report declares and reads names/tactics from the report’s own bundle', async () => {
    api.fetchJob.mockResolvedValue(JOB_19)
    api.fetchAttackIndex.mockResolvedValue(INDEX_20)
    api.fetchBundle.mockResolvedValue(BUNDLE_19)

    renderPage()

    // The label is the report's declared release, not the API's running one.
    expect(await screen.findByText('ATT&CK 19.2')).toBeInTheDocument()
    expect(screen.queryByText('ATT&CK 20.0')).not.toBeInTheDocument()
    // The technique's name comes from the report's own bundle (19.2), not the 20.0 index.
    expect((await screen.findAllByText('Command and Scripting Interpreter')).length).toBeGreaterThan(0)
    expect(screen.queryAllByText('Wrong name from 20.0')).toHaveLength(0)
    // And it is filed under its 19.2 tactic (Execution), not the 20.0 one (Impact).
    await waitFor(() => expect(screen.getAllByText('Execution').length).toBeGreaterThan(0))
    expect(screen.queryAllByText('Impact')).toHaveLength(0)
    // The report's bundle is what was read.
    await waitFor(() => expect(api.fetchBundle).toHaveBeenCalledWith('job-1'))
  })

  it('uses the API’s index as-is when it is the report’s release', async () => {
    api.fetchJob.mockResolvedValue({
      id: 'job-1', original_filename: 'report.pdf', status: 'completed',
      run_config: { manifest: { attack: { release: '20.0' } } },
    })
    api.fetchAttackIndex.mockResolvedValue(INDEX_20)
    api.fetchBundle.mockResolvedValue(BUNDLE_19)

    renderPage()

    expect(await screen.findByText('ATT&CK 20.0')).toBeInTheDocument()
    expect((await screen.findAllByText('Wrong name from 20.0')).length).toBeGreaterThan(0)
    await waitFor(() => expect(screen.getAllByText('Impact').length).toBeGreaterThan(0))
    expect(api.fetchBundle).not.toHaveBeenCalled()
  })

  it('falls back to the API’s index when the report declares no release (legacy job)', async () => {
    api.fetchJob.mockResolvedValue({ id: 'job-1', original_filename: 'report.pdf', status: 'completed' })
    api.fetchAttackIndex.mockResolvedValue(INDEX_20)

    renderPage()

    expect(await screen.findByText('ATT&CK 20.0')).toBeInTheDocument()
    expect((await screen.findAllByText('Wrong name from 20.0')).length).toBeGreaterThan(0)
    expect(api.fetchBundle).not.toHaveBeenCalled()
  })

  it('reads the report’s own bundle when the running index cannot be loaded (#1098.2)', async () => {
    api.fetchJob.mockResolvedValue(JOB_19)
    api.fetchAttackIndex.mockRejectedValue(new Error('index unavailable'))
    api.fetchBundle.mockResolvedValue(BUNDLE_19)

    renderPage()

    // The report declares 19.2: its bundle is the only source for names/tactics.
    expect((await screen.findAllByText('Command and Scripting Interpreter')).length).toBeGreaterThan(0)
    await waitFor(() => expect(api.fetchBundle).toHaveBeenCalledWith('job-1'))
    expect(await screen.findByText('ATT&CK 19.2')).toBeInTheDocument()
  })

  it('degrades to the running index, labelled as such, when the report’s bundle cannot be fetched', async () => {
    api.fetchJob.mockResolvedValue(JOB_19)
    api.fetchAttackIndex.mockResolvedValue(INDEX_20)
    api.fetchBundle.mockRejectedValue(new Error('no bundle'))

    renderPage()

    // No 19.2 data available: the 20.0 index names the technique, and the label
    // says 20.0 — the release actually joined against — not the declared 19.2.
    expect((await screen.findAllByText('Wrong name from 20.0')).length).toBeGreaterThan(0)
    await waitFor(() => expect(api.fetchBundle).toHaveBeenCalledWith('job-1'))
    expect(await screen.findByText('ATT&CK 20.0')).toBeInTheDocument()
    expect(screen.queryByText('ATT&CK 19.2')).not.toBeInTheDocument()
  })
})
