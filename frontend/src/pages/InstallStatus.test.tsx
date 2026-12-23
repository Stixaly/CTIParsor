// The Installation page (ADR-0112, issue #939): it reads GET /api/llm/diagnostic
// and renders what runs, what is skipped and why, plus the qualified
// configuration of ADR-0100 to copy and the docs link.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { EvaluatedBy, LlmDiagnostic, ModelProbe, VisionStatus } from '../types'
import InstallStatus from './InstallStatus'

const api = vi.hoisted(() => ({ fetchLlmDiagnostic: vi.fn(), refreshLlmDiagnostic: vi.fn() }))

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchLlmDiagnostic: api.fetchLlmDiagnostic,
  refreshLlmDiagnostic: api.refreshLlmDiagnostic,
}))

const NO_LLM: LlmDiagnostic = {
  provider: 'anthropic', model: 'claude-sonnet-5-5', provider_configured: false,
  missing: ['ANTHROPIC_API_KEY'],
  model_probe: { probed: false, reachable: null, detail: 'not probed: the provider is not configured (missing: ANTHROPIC_API_KEY)' },
  vision: { provider: 'anthropic', model: 'claude-haiku-5-5', image_probe: false, probed: false, waived: false, reason: 'no ANTHROPIC_API_KEY' },
  egress: {
    tlp: 'AMBER',
    text: { tlp: 'AMBER', provider: 'anthropic', host: 'api.anthropic.com', local: false, allowed: false, reason: 'TLP:AMBER forbids sending the report to anthropic' },
    figures: { tlp: 'AMBER', provider: 'anthropic', host: 'api.anthropic.com', local: false, allowed: false, reason: 'TLP:AMBER forbids sending the report to anthropic' },
  },
  stage3: {
    would_run: false, provider_ready: false, egress_allowed: false,
    reasons: ['the anthropic provider is not configured — missing: ANTHROPIC_API_KEY',
              'TLP:AMBER forbids sending the report to anthropic'],
  },
  configuration_doc: 'docs/configuration.md#qualified-for-10',
}

const VLLM_OK: LlmDiagnostic = {
  provider: 'vllm', model: 'Inferact/Qwen3.8-27B-NVFP4', provider_configured: true, missing: [],
  model_probe: { probed: true, reachable: true, detail: '' },
  vision: { provider: 'vllm', model: 'Inferact/Qwen3.8-27B-NVFP4', image_probe: true, probed: true, waived: false, reason: '' },
  egress: {
    tlp: 'AMBER',
    text: { tlp: 'AMBER', provider: 'vllm', host: '127.0.0.1', local: true, allowed: true, reason: '' },
    figures: { tlp: 'AMBER', provider: 'vllm', host: '127.0.0.1', local: true, allowed: true, reason: '' },
  },
  stage3: { would_run: true, provider_ready: true, egress_allowed: true, reasons: [] },
  configuration_doc: 'docs/configuration.md#qualified-for-10',
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/install']}>
        <InstallStatus />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  api.fetchLlmDiagnostic.mockReset()
  api.refreshLlmDiagnostic.mockReset()
})

afterEach(() => {
  vi.useRealTimers()
})

// Fixtures of the #1442 and #1443 fields: the old shape stays valid without them.
const AT = '2026-12-23T10:00:00Z'
const AT_LATER = '2026-12-23T10:00:05Z'
const local = (iso: string) => new Date(iso).toLocaleString()

const byWorker = (over: Partial<EvaluatedBy>): LlmDiagnostic => ({
  ...VLLM_OK,
  evaluated_by: { role: 'api', state: 'current', built_at: AT, ...over },
})

const withProbe = (probe: Partial<ModelProbe>): LlmDiagnostic => ({
  ...VLLM_OK,
  model_probe: { probed: true, reachable: false, detail: 'x', ...probe },
})

const withVision = (vision: Partial<VisionStatus>): LlmDiagnostic => ({
  ...VLLM_OK,
  vision: { ...VLLM_OK.vision, image_probe: false, reason: 'x', ...vision },
})

describe('InstallStatus — a fresh install without an LLM', () => {
  it('says what is skipped and why, and shows the qualified configuration to copy', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(NO_LLM)
    renderPage()

    expect(await screen.findByRole('heading', { name: 'LLM enrichment (Stage 3)' })).toBeInTheDocument()
    expect(screen.getByText('not configured')).toBeInTheDocument()
    expect(screen.getAllByText(/missing: ANTHROPIC_API_KEY/).length).toBeGreaterThan(0)
    expect(screen.getByText(/not probed — /)).toBeInTheDocument()
    expect(screen.getByText('no')).toBeInTheDocument()            // would run: no
    expect(screen.getAllByText(/TLP:AMBER forbids sending the report to anthropic/).length).toBeGreaterThan(0)

    expect(screen.getByRole('heading', { name: 'Figure reading (Stage 1f)' })).toBeInTheDocument()
    expect(screen.getByText(/did not pass — no ANTHROPIC_API_KEY/)).toBeInTheDocument()

    expect(screen.getByRole('heading', { name: 'Network egress for the default marking (TLP:AMBER)' })).toBeInTheDocument()
    expect(screen.getAllByText(/^refused — /).length).toBe(2)   // text + figures, both refused

    // The qualified configuration (ADR-0100), copyable, with the docs link.
    expect(screen.getByRole('heading', { name: 'Qualified configuration (ADR-0100)' })).toBeInTheDocument()
    expect(screen.getByText(/LLM_PROVIDER=vllm/)).toBeInTheDocument()
    expect(screen.getByText(/VISION_PROVIDER=vllm/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'docs/configuration.md#qualified-for-10' }))
      .toHaveAttribute('href', 'https://github.com/Stixaly/CTIParsor/blob/main/docs/configuration.md#qualified-for-10')
  })
})

describe('InstallStatus — an install whose LLM runs', () => {
  it('reports the provider, a passed probe and would-run yes', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(VLLM_OK)
    renderPage()

    expect(await screen.findByText('the server lists this model')).toBeInTheDocument()
    expect(screen.getAllByText('vllm').length).toBeGreaterThan(0)
    expect(screen.getByText('yes')).toBeInTheDocument()           // would run: yes
    expect(screen.getAllByText('passed').length).toBe(1)          // image probe
    expect(screen.getAllByText('allowed').length).toBe(2)         // text + figures
  })
})

describe('InstallStatus — the diagnostic cannot be read', () => {
  it('says so instead of showing an empty status', async () => {
    api.fetchLlmDiagnostic.mockRejectedValue(new Error('503: Service Unavailable'))
    renderPage()

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The diagnostic could not be read (Service Unavailable)')
  })
})

describe('InstallStatus — who evaluated the diagnostic (#1442)', () => {
  it('says the worker answers, and when it computed the answer', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(byWorker({}))
    renderPage()
    expect(await screen.findByText(`the worker, ${local(AT)}`)).toBeInTheDocument()
    expect(screen.getAllByRole('heading', { level: 2 })[0]).toHaveTextContent('Evaluated by')
  })

  it('says an old answer is old', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(byWorker({ state: 'stale' }))
    renderPage()
    expect(await screen.findByText(/this answer is old: the worker has not published a newer one/)).toBeInTheDocument()
  })

  it('says a worker runs but has published nothing yet', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(byWorker({ state: 'pending', built_at: null }))
    renderPage()
    expect(await screen.findByText('a worker is running, its diagnostic is not published yet')).toBeInTheDocument()
  })

  it('says no worker runs, so the queued reports wait', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(byWorker({ state: 'no_worker', built_at: null }))
    renderPage()
    expect(await screen.findByText('no worker is running: queued reports wait')).toBeInTheDocument()
  })

  it('says this process evaluates when the role is all', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(byWorker({ role: 'all', built_at: null }))
    renderPage()
    expect(await screen.findByText('this process')).toBeInTheDocument()
  })

  it('lists every running worker and warns when they disagree', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(byWorker({
      workers: [
        { worker_id: 'host:1:aa', built_at: AT, state: 'current' },
        { worker_id: 'host:2:bb', built_at: null, state: 'pending' },
      ],
      divergent: ['model_probe.reachable', 'vision.status'],
    }))
    renderPage()
    expect(await screen.findByText('host:1:aa')).toBeInTheDocument()
    expect(screen.getByText('host:2:bb')).toBeInTheDocument()
    expect(screen.getByText('The running workers disagree on: model_probe.reachable, vision.status')).toBeInTheDocument()
  })

  it('shows no block for an older server that does not send the field', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(VLLM_OK)
    renderPage()
    expect(await screen.findByRole('heading', { name: 'LLM enrichment (Stage 3)' })).toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: 'Evaluated by' })).toBeNull()
  })
})

describe('InstallStatus — the probes say why (#1443)', () => {
  it.each([
    ['model_absent', 'the server answers but does not serve this model'],
    ['empty_list', 'the server answers but lists no model'],
    ['access_denied', 'the server refused the access (HTTP 401 or 403)'],
    ['unreachable', 'the server cannot be reached'],
    ['http_error', 'the server answered with an HTTP error'],
    ['redirect_refused', 'the server redirected the request, and the redirect was refused'],
    ['invalid_response', 'the server answered with something that is not a model list'],
  ])('words the text probe status %s, then the detail', async (status, label) => {
    api.fetchLlmDiagnostic.mockResolvedValue(withProbe({ status, detail: 'HTTPStatus' }))
    renderPage()
    expect(await screen.findByText(`${label} — HTTPStatus`)).toBeInTheDocument()
  })

  it('words a timeout with its budget', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(withProbe({ status: 'timeout', timeout_s: 3, detail: 'TimeoutError' }))
    renderPage()
    expect(await screen.findByText('no answer within 3 s — TimeoutError')).toBeInTheDocument()
  })

  it('keeps the old text for an older server that sends no status', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(withProbe({ detail: 'ConnectError' }))
    renderPage()
    expect(await screen.findByText('unreachable — ConnectError')).toBeInTheDocument()
  })

  it.each([
    ['incompatible', 'the model does not read images'],
    ['model_absent', 'the server answers but does not serve this model'],
  ])('says the image probe is %s when it did not pass', async (status, label) => {
    api.fetchLlmDiagnostic.mockResolvedValue(withVision({ status, reason: 'HTTP 400' }))
    renderPage()
    expect(await screen.findByText(`did not pass — ${label} — HTTP 400`)).toBeInTheDocument()
  })

  it.each([
    ['no_model', 'no vision model is configured'],
    ['no_backend', 'no vision backend is configured'],
  ])('says the image probe did not run: %s', async (status, label) => {
    api.fetchLlmDiagnostic.mockResolvedValue(withVision({ status, image_probe: null, probed: false, reason: 'nothing named' }))
    renderPage()
    expect(await screen.findByText(`not run — ${label} — nothing named`)).toBeInTheDocument()
  })

  it('says where the vision model comes from', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(withVision({ model_source: 'VLLM_MODEL', image_probe: true, reason: '' }))
    renderPage()
    expect(await screen.findByText(/inherited from VLLM_MODEL/)).toBeInTheDocument()
  })

  it('never reads a listed model as a capable one', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(withVision({
      status: 'incompatible', reason: 'HTTP 400', available_models: ['some-vlm'],
    }))
    renderPage()
    expect(await screen.findByText(/did not pass — the model does not read images/)).toBeInTheDocument()
    expect(screen.queryByText('passed')).toBeNull()
    expect(screen.getByText('Models the server lists (1)')).toBeInTheDocument()
  })
})

describe('InstallStatus — the models the server lists and the suggestion (#1443)', () => {
  it('folds the served models under their count', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue({
      ...VLLM_OK,
      model_probe: { probed: true, reachable: false, detail: 'x', status: 'model_absent', available_models: ['model-a', 'model-b'] },
    })
    renderPage()
    const summary = await screen.findByText('Models the server lists (2)')
    expect(summary.closest('details')).toHaveTextContent('model-b')
  })

  it('shows no served-models block when the server lists none', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(VLLM_OK)
    renderPage()
    await screen.findByRole('heading', { name: 'LLM enrichment (Stage 3)' })
    expect(screen.queryByText(/Models the server lists/)).toBeNull()
  })

  it('copies the suggestion, and changes nothing by itself', async () => {
    const writeText = vi.fn(() => Promise.resolve())
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true })
    api.fetchLlmDiagnostic.mockResolvedValue(withProbe({
      status: 'model_absent', detail: 'x',
      suggestion: { variable: 'VLLM_MODEL', value: 'Inferact/Qwen3.8-27B-NVFP4' },
    }))
    renderPage()
    expect(await screen.findByText('VLLM_MODEL=Inferact/Qwen3.8-27B-NVFP4')).toBeInTheDocument()
    expect(screen.getByText('Change it in .env, then restart the worker.')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Copy' }))
    await waitFor(() => expect(writeText).toHaveBeenCalledWith('VLLM_MODEL=Inferact/Qwen3.8-27B-NVFP4'))
    expect(await screen.findByRole('status')).toHaveTextContent('Copied.')
  })

  it('shows the line to copy by hand when the clipboard is unavailable', async () => {
    Object.defineProperty(navigator, 'clipboard', { value: undefined, configurable: true })
    api.fetchLlmDiagnostic.mockResolvedValue(withVision({
      status: 'model_absent', suggestion: { variable: 'VISION_MODEL', value: 'qwen-vl' },
    }))
    renderPage()
    await screen.findByText('VISION_MODEL=qwen-vl')
    fireEvent.click(screen.getByRole('button', { name: 'Copy' }))
    expect(await screen.findByRole('status')).toHaveTextContent('Clipboard unavailable — copy by hand: VISION_MODEL=qwen-vl')
  })
})

describe('InstallStatus — Refresh (#1442)', () => {
  it('asks the worker again, then shows the answer it publishes', async () => {
    api.fetchLlmDiagnostic.mockResolvedValueOnce(byWorker({ built_at: AT })).mockResolvedValue(byWorker({ built_at: AT_LATER }))
    api.refreshLlmDiagnostic.mockResolvedValue({ requested_at: AT_LATER })
    renderPage()
    await screen.findByText(`the worker, ${local(AT)}`)

    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(api.refreshLlmDiagnostic).toHaveBeenCalledTimes(1)
    expect(screen.getByRole('button', { name: 'Refreshing…' })).toBeDisabled()

    expect(await screen.findByText(`the worker, ${local(AT_LATER)}`, undefined, { timeout: 6000 })).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled())
  })

  it('reads the diagnostic again at once when this process evaluates', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(byWorker({ role: 'all', built_at: null }))
    api.refreshLlmDiagnostic.mockResolvedValue({ requested_at: AT })
    renderPage()
    await screen.findByText('this process')
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    await waitFor(() => expect(api.fetchLlmDiagnostic).toHaveBeenCalledTimes(2))
    expect(api.refreshLlmDiagnostic).toHaveBeenCalledTimes(1)
  })

  it('stops waiting after 20 s and says the worker has not answered yet', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    api.fetchLlmDiagnostic.mockResolvedValue(byWorker({ built_at: AT }))
    api.refreshLlmDiagnostic.mockResolvedValue({ requested_at: AT })
    renderPage()
    await screen.findByText(`the worker, ${local(AT)}`)

    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    await act(async () => {})                 // the POST is answered: the wait starts
    await act(async () => { vi.advanceTimersByTime(20_000) })

    expect(await screen.findByText('The worker has not answered yet.')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled())
    const calls = api.fetchLlmDiagnostic.mock.calls.length
    await act(async () => { vi.advanceTimersByTime(4_000) })
    expect(api.fetchLlmDiagnostic.mock.calls.length).toBe(calls)
  })

  it('shows a refused refresh in an alert and keeps the data on screen', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(byWorker({}))
    api.refreshLlmDiagnostic.mockRejectedValue(new Error('429: too many refresh requests'))
    renderPage()
    await screen.findByText(`the worker, ${local(AT)}`)

    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The refresh was not requested (')
    expect(alert).toHaveTextContent('too many refresh requests')
    expect(screen.getByRole('heading', { name: 'LLM enrichment (Stage 3)' })).toBeInTheDocument()
    expect(screen.getByText(`the worker, ${local(AT)}`)).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('button', { name: 'Refresh' })).toBeEnabled())
  })
})
