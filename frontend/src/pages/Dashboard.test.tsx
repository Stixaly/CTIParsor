import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { BaselineIntake, Job, LlmDiagnostic } from '../types'
import Dashboard from './Dashboard'
import { AuthContext } from '../context/AuthContext'

// A server that does not answer must not look like an empty Dashboard, and a
// report that cannot be opened must say so.

// The running card's rail follows the progress stream (#882); jsdom has no
// EventSource, so the hook is stubbed as the card's own tests stub it — with
// the full shape, in case a test ever opens the progress dialog.
const sse = vi.hoisted(() => ({ latestStage: undefined as { stage?: number | string } | undefined }))
vi.mock('../hooks/useSSE', () => ({
  useSSE: () => ({
    latestStage: sse.latestStage, events: [], done: false, lost: false, partialGraphEvents: [],
  }),
}))

const JOB: Job = {
  id: 'job-1', original_filename: 'apt29.pdf', status: 'for_review',
  created_at: '2026-09-28T08:00:00Z', updated_at: '2026-09-28T08:00:00Z',
  entity_count: 12, relationship_count: 3,
}

const BUNDLE_TEXT = JSON.stringify({ type: 'bundle', id: 'bundle--1', objects: [] })
// One report, nothing to choose: what the server answers for a usable bundle.
const INTAKE: BaselineIntake = {
  sha256: 'abc', bundle_id: 'bundle--1', counts: {}, excluded: [], warnings: [],
  reports: [{ id: 'report--a', name: 'APT29 report', published: null, refs: 0 }],
  scope_report_id: 'report--a', needs_report_choice: false, min_tlp: null, min_pap: null,
}

const api = vi.hoisted(() => ({
  fetchJobs: vi.fn(),
  updateJobStatus: vi.fn(),
  fetchBaselineStatus: vi.fn(),
  inspectBaseline: vi.fn(),
  fetchBundleWithVerdict: vi.fn(),
  fetchBundleStatus: vi.fn(),
  fetchLlmDiagnostic: vi.fn(),
  deleteJob: vi.fn(),
  cancelJob: vi.fn(),
  rerunJob: vi.fn(),
}))

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchJobs: api.fetchJobs,
  updateJobStatus: api.updateJobStatus,
  fetchBaselineStatus: api.fetchBaselineStatus,
  inspectBaseline: api.inspectBaseline,
  fetchBundleWithVerdict: api.fetchBundleWithVerdict,
  fetchBundleStatus: api.fetchBundleStatus,
  fetchLlmDiagnostic: api.fetchLlmDiagnostic,
  deleteJob: api.deleteJob,
  cancelJob: api.cancelJob,
  rerunJob: api.rerunJob,
}))

/** A diagnostic answer: `wouldRun=false` is a fresh install with no LLM configured. */
const diag = (wouldRun: boolean): LlmDiagnostic => ({
  provider: 'anthropic',
  model: 'claude-sonnet-5-5',
  provider_configured: wouldRun,
  missing: wouldRun ? [] : ['ANTHROPIC_API_KEY'],
  model_probe: { probed: false, reachable: null, detail: wouldRun ? '' : 'not probed: the provider is not configured (missing: ANTHROPIC_API_KEY)' },
  vision: { provider: 'anthropic', model: 'claude-haiku-5-5', image_probe: wouldRun ? null : false, probed: false, waived: false, reason: wouldRun ? '' : 'no ANTHROPIC_API_KEY' },
  egress: {
    tlp: 'AMBER',
    text: { tlp: 'AMBER', provider: 'anthropic', host: 'api.anthropic.com', local: false, allowed: wouldRun, reason: wouldRun ? '' : 'TLP:AMBER forbids' },
    figures: { tlp: 'AMBER', provider: 'anthropic', host: 'api.anthropic.com', local: false, allowed: wouldRun, reason: wouldRun ? '' : 'TLP:AMBER forbids' },
  },
  stage3: { would_run: wouldRun, provider_ready: wouldRun, egress_allowed: wouldRun,
            reasons: wouldRun ? [] : ['the anthropic provider is not configured — missing: ANTHROPIC_API_KEY'] },
  configuration_doc: 'docs/configuration.md#qualified-for-10',
})

function renderDashboard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/dashboard']}>
        <Routes>
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/review/:jobId" element={<p>review page</p>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  )
  return qc
}

beforeEach(() => {
  api.fetchJobs.mockReset()
  api.updateJobStatus.mockReset()
  api.fetchBaselineStatus.mockReset()
  api.fetchBaselineStatus.mockResolvedValue({ enabled: false, max_bytes: 0, max_objects: 0 })
  api.inspectBaseline.mockReset()
  api.fetchLlmDiagnostic.mockReset().mockResolvedValue(diag(true))
  api.fetchBundleWithVerdict.mockReset()
  // #1360: by default the stored bundle is current at the download click.
  api.fetchBundleStatus.mockReset()
    .mockResolvedValue({ review_revision: 2, bundle_review_revision: 2, bundle_stale: false })
  api.deleteJob.mockReset()
  api.cancelJob.mockReset()
  api.rerunJob.mockReset()
})

describe('Dashboard — a failed load is not an empty list', () => {
  it('says the reports could not be loaded, with no zero counters', async () => {
    api.fetchJobs.mockRejectedValue(new Error('503: Service Unavailable'))
    renderDashboard()

    expect(await screen.findByText('Could not load the reports')).toBeInTheDocument()
    expect(screen.queryByText('Nothing here')).not.toBeInTheDocument()
    expect(screen.getAllByText('—').length).toBeGreaterThanOrEqual(4)
    expect(screen.getByText('reports unavailable')).toBeInTheDocument()

    api.fetchJobs.mockResolvedValue([JOB])
    fireEvent.click(screen.getByRole('button', { name: /Retry/ }))
    expect(await screen.findByText('apt29.pdf')).toBeInTheDocument()
    expect(screen.queryByText('Could not load the reports')).not.toBeInTheDocument()
  })

  it('keeps the last list on a failed refresh, and says it is not current', async () => {
    api.fetchJobs.mockResolvedValueOnce([JOB])
    const qc = renderDashboard()
    expect(await screen.findByText('apt29.pdf')).toBeInTheDocument()

    api.fetchJobs.mockRejectedValue(new Error('503: Service Unavailable'))
    await qc.refetchQueries({ queryKey: ['jobs'] })

    expect(await screen.findByText(/Could not refresh the reports/)).toBeInTheDocument()
    expect(screen.getByText('apt29.pdf')).toBeInTheDocument()
  })
})

describe('Dashboard — opening a report', () => {
  it('moves a report to Reviewing, then opens it', async () => {
    api.fetchJobs.mockResolvedValue([JOB])
    api.updateJobStatus.mockResolvedValue({ status: 'reviewing' })
    renderDashboard()

    fireEvent.click(await screen.findByRole('button', { name: 'Analyse' }))
    expect(await screen.findByText('review page')).toBeInTheDocument()
    expect(api.updateJobStatus).toHaveBeenCalledWith('job-1', 'reviewing')
  })

  it('says why it did not open, and can open it anyway', async () => {
    api.fetchJobs.mockResolvedValue([JOB])
    api.updateJobStatus.mockRejectedValue(new Error('500: Internal Server Error'))
    renderDashboard()

    fireEvent.click(await screen.findByRole('button', { name: 'Analyse' }))
    expect(await screen.findByText(/Could not open “apt29.pdf”/)).toBeInTheDocument()
    expect(screen.queryByText('review page')).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Open anyway' }))
    expect(await screen.findByText('review page')).toBeInTheDocument()
  })
})

describe('Dashboard — a drop on the page (ADR-0090)', () => {
  it('opens the modal with a dropped .json that is not a bundle, and names it as not used', async () => {
    api.fetchJobs.mockResolvedValue([JOB])
    renderDashboard()
    await screen.findByText('apt29.pdf')
    const config = new File(['{"type":"settings"}'], 'config.json', { type: 'application/json' })

    fireEvent.drop(screen.getByText('Dashboard', { selector: 'span' }), { dataTransfer: { files: [config] } })

    expect(await screen.findByText('config.json is not a STIX 2.1 bundle: not used')).toBeInTheDocument()
  })

  it('opens the modal in enrich mode with a dropped report and bundle, both taken', async () => {
    api.fetchJobs.mockResolvedValue([JOB])
    api.fetchBaselineStatus.mockResolvedValue({ enabled: true, max_bytes: 20 * 1048576, max_objects: 50000 })
    api.inspectBaseline.mockResolvedValue(INTAKE)
    renderDashboard()
    await screen.findByText('apt29.pdf')
    const report = new File(['report'], 'lazarus.pdf', { type: 'application/pdf' })
    const bundle = new File([BUNDLE_TEXT], 'apt29-bundle.json', { type: 'application/json' })

    fireEvent.drop(screen.getByText('Dashboard', { selector: 'span' }), { dataTransfer: { files: [report, bundle] } })

    await waitFor(() => expect(screen.getByRole('radio', { name: /Enrich an existing STIX 2.1 bundle/ })).toHaveAttribute('aria-checked', 'true'))
    expect(await screen.findByText('lazarus.pdf')).toBeInTheDocument()
    expect(await screen.findByText('apt29-bundle.json')).toBeInTheDocument()
    await waitFor(() => expect(api.inspectBaseline).toHaveBeenCalledWith(bundle, undefined))
  })
})

describe('Dashboard — enrich jobs (ADR-0090)', () => {
  it('marks an enrich job with a badge, and a full job with none', async () => {
    api.fetchJobs.mockResolvedValue([JOB, { ...JOB, id: 'job-2', original_filename: 'lazarus.pdf', pipeline_mode: 'enrich' }])
    renderDashboard()

    expect(await screen.findByText('lazarus.pdf')).toBeInTheDocument()
    expect(screen.getByTitle('Enriches an existing STIX 2.1 bundle (ADR-0090)')).toHaveTextContent('Enrich')
    expect(screen.getAllByText('Enrich')).toHaveLength(1)
  })
})

describe('Dashboard — what a reader cannot do', () => {
  const as = (role: 'reader' | 'analyst') => ({
    status: 'signed-in' as const,
    me: { auth_mode: 'local' as const, username: 'u', display_name: 'U', role, auth_source: 'local' as const, csrf_token: 'c' },
    can: (minimum: 'reader' | 'analyst' | 'admin') => minimum === 'reader' || role === 'analyst',
    setMe: () => undefined, signOut: () => Promise.resolve(), refresh: () => Promise.resolve(),
  })

  function renderAs(role: 'reader' | 'analyst') {
    api.fetchJobs.mockResolvedValue([JOB])
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <AuthContext.Provider value={as(role)}>
          <MemoryRouter initialEntries={['/dashboard']}>
            <Routes><Route path="/dashboard" element={<Dashboard />} /></Routes>
          </MemoryRouter>
        </AuthContext.Provider>
      </QueryClientProvider>,
    )
  }

  it('a reader has no New report button', async () => {
    renderAs('reader')
    expect(await screen.findByText('apt29.pdf')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /New report/ })).not.toBeInTheDocument()
  })

  it('an analyst has it', async () => {
    renderAs('analyst')
    expect(await screen.findByRole('button', { name: /New report/ })).toBeInTheDocument()
  })
})

describe('Dashboard — a drop that cannot be read (#876)', () => {
  it('says the drop failed in the banner, and can be dismissed', async () => {
    api.fetchJobs.mockResolvedValue([JOB])
    renderDashboard()
    await screen.findByText('apt29.pdf')
    // A file whose bytes cannot be read: the sniff of splitDrop rejects.
    const broken = new File(['{}'], 'broken.json', { type: 'application/json' })
    Object.defineProperty(broken, 'slice', { value: () => { throw new Error('disk gone') } })

    fireEvent.drop(screen.getByText('Dashboard', { selector: 'span' }), { dataTransfer: { files: [broken] } })

    expect(await screen.findByText(/Could not read the dropped files/)).toHaveTextContent('disk gone')
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }))
    expect(screen.queryByText(/Could not read the dropped files/)).not.toBeInTheDocument()
  })
})

describe('Dashboard — the no-LLM banner (ADR-0112, issue #939)', () => {
  it('shows what is missing and the link to the Installation page when Stage 3 would not run', async () => {
    api.fetchJobs.mockResolvedValue([JOB])
    api.fetchLlmDiagnostic.mockResolvedValue(diag(false))
    renderDashboard()

    const banner = await screen.findByRole('alert')
    expect(banner).toHaveTextContent('No LLM is configured')
    expect(banner).toHaveTextContent('Technique selection, LLM relationships and figure reading did not run')
    expect(banner).toHaveTextContent('missing: ANTHROPIC_API_KEY')
    expect(within(banner).getByRole('link', { name: 'Installation status' })).toBeInTheDocument()
  })

  it('shows no banner when Stage 3 would run', async () => {
    api.fetchJobs.mockResolvedValue([JOB])
    api.fetchLlmDiagnostic.mockResolvedValue(diag(true))
    renderDashboard()

    await screen.findByText('apt29.pdf')
    expect(screen.queryByText('No LLM is configured')).not.toBeInTheDocument()
  })
})

describe('Dashboard — the bundle download (#881)', () => {
  it.each([
    ['apt29.pdf', 'apt29_stix.json'],
    ['', 'bundle_stix.json'],
    ['.pdf', 'bundle_stix.json'],
  ])('names the download of "%s" %s', async (filename, expected) => {
    const COMPLETED: Job = { ...JOB, original_filename: filename, status: 'completed' }
    api.fetchJobs.mockResolvedValue([COMPLETED])
    // downloadBundle reads the verdict headers through fetchBundleWithVerdict (ADR-0111).
    api.fetchBundleWithVerdict.mockResolvedValue({
      bundle: { type: 'bundle', id: 'bundle--1', objects: [] },
      validation: 'validated', exportMode: 'all',
    })
    URL.createObjectURL = vi.fn(() => 'blob:bundle')
    URL.revokeObjectURL = vi.fn()
    const names: string[] = []
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      names.push(this.download)
    })
    renderDashboard()

    fireEvent.click(await screen.findByRole('button', { name: 'Download bundle' }))

    await waitFor(() => expect(names).toEqual([expected]))
    click.mockRestore()
  })
})

// #1150: stopping a run from the activity strip, and running a cancelled report
// again.  Both are writer actions: the page gates them on what the session may
// do, the cards on the status, and cancelling waits for its confirmation.
describe('Dashboard — cancelling a run and running again (#1150)', () => {
  const RUNNING: Job = { ...JOB, id: 'job-run', original_filename: 'lazarus.pdf', status: 'processing' }
  const CANCELLED: Job = { ...JOB, id: 'job-dead', original_filename: 'apt41.pdf', status: 'cancelled' }

  function renderAs(role: 'reader' | 'analyst', listed: Job[]) {
    api.fetchJobs.mockResolvedValue(listed)
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <AuthContext.Provider value={{
          status: 'signed-in' as const,
          me: { auth_mode: 'local' as const, username: 'u', display_name: 'U', role, auth_source: 'local' as const, csrf_token: 'c' },
          can: (minimum: 'reader' | 'analyst' | 'admin') => minimum === 'reader' || role === 'analyst',
          setMe: () => undefined, signOut: () => Promise.resolve(), refresh: () => Promise.resolve(),
        }}>
          <MemoryRouter initialEntries={['/dashboard']}>
            <Routes><Route path="/dashboard" element={<Dashboard />} /></Routes>
          </MemoryRouter>
        </AuthContext.Provider>
      </QueryClientProvider>,
    )
  }

  it('cancels only once the confirmation is accepted, and sends nothing when it is declined', async () => {
    api.cancelJob.mockResolvedValue({ job_id: 'job-run', status: 'cancelled' })
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    renderAs('analyst', [RUNNING])

    fireEvent.click(await screen.findByRole('button', { name: 'Cancel lazarus.pdf' }))
    expect(confirm).toHaveBeenCalledWith('Cancel the processing of lazarus.pdf? The source document is kept.')
    expect(api.cancelJob).not.toHaveBeenCalled()

    confirm.mockReturnValue(true)
    fireEvent.click(screen.getByRole('button', { name: 'Cancel lazarus.pdf' }))
    await waitFor(() => expect(api.cancelJob).toHaveBeenCalledWith('job-run'))
    confirm.mockRestore()
  })

  it('runs a cancelled report again from its card', async () => {
    api.rerunJob.mockResolvedValue({
      job_id: 'child-1', parent_job_id: 'job-dead', run_label: null, status: 'queued',
      inherit_decisions: false, overrides: [],
    })
    renderAs('analyst', [CANCELLED])

    expect(await screen.findByText(/Cancelled ·/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Run apt41.pdf again' }))
    await waitFor(() => expect(api.rerunJob).toHaveBeenCalledWith('job-dead'))
  })

  it('gives a reader neither button', async () => {
    renderAs('reader', [RUNNING, CANCELLED])

    expect(await screen.findByText('lazarus.pdf')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Cancel/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Run again/ })).not.toBeInTheDocument()
  })
})

// #1240: deleting a report is irreversible — it asks first (like cancelling,
// #1150), a declined confirm sends nothing, and a double click sends a single
// DELETE (the second would 404 and show a misleading alert).
describe('Dashboard — deleting a report (#1240)', () => {
  const RUNNING: Job = { ...JOB, id: 'job-run', original_filename: 'lazarus.pdf', status: 'processing' }

  function renderAs(role: 'reader' | 'analyst', listed: Job[]) {
    api.fetchJobs.mockResolvedValue(listed)
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <AuthContext.Provider value={{
          status: 'signed-in' as const,
          me: { auth_mode: 'local' as const, username: 'u', display_name: 'U', role, auth_source: 'local' as const, csrf_token: 'c' },
          can: (minimum: 'reader' | 'analyst' | 'admin') => minimum === 'reader' || role === 'analyst',
          setMe: () => undefined, signOut: () => Promise.resolve(), refresh: () => Promise.resolve(),
        }}>
          <MemoryRouter initialEntries={['/dashboard']}>
            <Routes><Route path="/dashboard" element={<Dashboard />} /></Routes>
          </MemoryRouter>
        </AuthContext.Provider>
      </QueryClientProvider>,
    )
  }

  it('sends nothing when the confirmation is declined', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    renderAs('analyst', [JOB])

    fireEvent.click(await screen.findByRole('button', { name: 'Delete report' }))

    expect(confirm).toHaveBeenCalledWith(expect.stringContaining('apt29.pdf'))
    expect(api.deleteJob).not.toHaveBeenCalled()
    confirm.mockRestore()
  })

  it('deletes exactly once when the confirmation is accepted', async () => {
    api.deleteJob.mockResolvedValue({ deleted: 'job-1' })
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
    renderAs('analyst', [JOB])

    fireEvent.click(await screen.findByRole('button', { name: 'Delete report' }))

    expect(confirm).toHaveBeenCalledWith(expect.stringContaining('apt29.pdf'))
    await waitFor(() => expect(api.deleteJob).toHaveBeenCalledTimes(1))
    expect(api.deleteJob).toHaveBeenCalledWith('job-1')
    confirm.mockRestore()
  })

  it('sends a single DELETE on a rapid double click', async () => {
    // The request stays in flight: the second click must not fire a second one.
    api.deleteJob.mockReturnValue(new Promise(() => {}))
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
    renderAs('analyst', [JOB])

    const btn = await screen.findByRole('button', { name: 'Delete report' })
    fireEvent.click(btn)
    await waitFor(() => expect(api.deleteJob).toHaveBeenCalledTimes(1))
    expect(api.deleteJob).toHaveBeenCalledWith('job-1')

    // While the DELETE is in flight the button is disabled; extra clicks —
    // even if they reached the handler — must not send a second request.
    expect(btn).toBeDisabled()
    fireEvent.click(btn)
    fireEvent.click(btn)
    await new Promise(r => setTimeout(r, 20))
    expect(api.deleteJob).toHaveBeenCalledTimes(1)
    confirm.mockRestore()
  })

  it('asks before removing a running job from the activity strip too', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    renderAs('analyst', [RUNNING])

    fireEvent.click(await screen.findByRole('button', { name: 'Remove job' }))
    expect(confirm).toHaveBeenCalledWith(expect.stringContaining('lazarus.pdf'))
    expect(api.deleteJob).not.toHaveBeenCalled()

    api.deleteJob.mockResolvedValue({ deleted: 'job-run' })
    confirm.mockReturnValue(true)
    fireEvent.click(screen.getByRole('button', { name: 'Remove job' }))
    await waitFor(() => expect(api.deleteJob).toHaveBeenCalledWith('job-run'))
    confirm.mockRestore()
  })

  it('gives a reader no delete button', async () => {
    renderAs('reader', [JOB, RUNNING])

    expect(await screen.findByText('apt29.pdf')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Delete report' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Remove job' })).not.toBeInTheDocument()
  })
})

// #1360 — the dashboard's "Download bundle" serves the stored file too, so it must
// follow the same freshness rule as the Review page: never hand out a bundle the
// server says is stale (a decision landed after the last build).
describe('Dashboard — the bundle download refuses a stale stored bundle (#1360)', () => {
  const COMPLETED: Job = { ...JOB, id: 'job-stale', original_filename: 'apt29.pdf', status: 'completed' }

  beforeEach(() => {
    api.fetchJobs.mockResolvedValue([COMPLETED])
    api.fetchBundleWithVerdict.mockResolvedValue({
      bundle: { type: 'bundle', id: 'bundle--1', objects: [] },
      validation: 'validated', exportMode: 'all',
    })
    URL.createObjectURL = vi.fn(() => 'blob:bundle')
    URL.revokeObjectURL = vi.fn()
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    window.alert = vi.fn()
  })

  it('bundle_stale=true → no download of the stored file, an explicit alert', async () => {
    api.fetchBundleStatus.mockResolvedValue({ review_revision: 9, bundle_review_revision: 8, bundle_stale: true })
    renderDashboard()
    fireEvent.click(await screen.findByRole('button', { name: 'Download bundle' }))
    await act(async () => { await new Promise(r => setTimeout(r, 50)) })
    expect(api.fetchBundleWithVerdict).not.toHaveBeenCalled()
    expect(window.alert).toHaveBeenCalledWith(expect.stringMatching(/outdated/i))
  })

  it('a failed status check is fail-closed too — no silent download', async () => {
    api.fetchBundleStatus.mockRejectedValue(new Error('500: database unavailable'))
    renderDashboard()
    fireEvent.click(await screen.findByRole('button', { name: 'Download bundle' }))
    await act(async () => { await new Promise(r => setTimeout(r, 50)) })
    expect(api.fetchBundleWithVerdict).not.toHaveBeenCalled()
    expect(window.alert).toHaveBeenCalled()
  })

  it('control: bundle_stale=false → the download goes through', async () => {
    api.fetchBundleStatus.mockResolvedValue({ review_revision: 8, bundle_review_revision: 8, bundle_stale: false })
    renderDashboard()
    fireEvent.click(await screen.findByRole('button', { name: 'Download bundle' }))
    await waitFor(() => expect(api.fetchBundleWithVerdict).toHaveBeenCalledWith('job-stale', undefined))
  })
})
