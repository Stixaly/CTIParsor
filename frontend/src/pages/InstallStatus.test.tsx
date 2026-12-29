// The Installation page (ADR-0112, issue #939): it reads GET /api/llm/diagnostic
// and renders what runs, what is skipped and why, plus the qualified
// configuration of ADR-0159 to copy and the docs link.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { EvaluatedBy, InferenceStep, InferenceTestStatus, LlmDiagnostic, ModelProbe, VisionStatus } from '../types'
import { InferenceTestError } from '../api/client'
import { AuthContext, type AuthState } from '../context/AuthContext'
import InstallStatus from './InstallStatus'

const api = vi.hoisted(() => ({
  fetchLlmDiagnostic: vi.fn(),
  refreshLlmDiagnostic: vi.fn(),
  fetchInferenceTest: vi.fn(),
  requestInferenceTest: vi.fn(),
}))

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchLlmDiagnostic: api.fetchLlmDiagnostic,
  refreshLlmDiagnostic: api.refreshLlmDiagnostic,
  fetchInferenceTest: api.fetchInferenceTest,
  requestInferenceTest: api.requestInferenceTest,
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
  return render(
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
  api.fetchInferenceTest.mockReset()
  api.requestInferenceTest.mockReset()
  // No test has run: the page reads it on load and asks for nothing.
  api.fetchInferenceTest.mockResolvedValue(NONE_TEST)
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

    // The qualified configuration (ADR-0159), copyable, with the docs link.
    expect(screen.getByRole('heading', { name: 'Qualified configuration (ADR-0159)' })).toBeInTheDocument()
    expect(screen.getByText(/LLM_PROVIDER=vllm/)).toBeInTheDocument()
    expect(screen.getByText(/VISION_PROVIDER=vllm/)).toBeInTheDocument()
    expect(screen.getByText(/VLLM_MODEL=mistral-5-nano\s+VLLM_ENABLE_THINKING=true\s+LLM_TEMPERATURE=0\.6/)).toBeInTheDocument()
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

// ── The inference test (#1445) ──

const NONE_TEST: InferenceTestStatus = {
  state: 'none', request_id: null, requested_at: null, started_at: null, finished_at: null,
  worker_id: null, text: null, vision: null,
}
const testOf = (over: Partial<InferenceTestStatus>): InferenceTestStatus => ({ ...NONE_TEST, ...over })
const MODEL = 'Inferact/Qwen3.8-27B-NVFP4'
const TEXT_OK: InferenceStep = { status: 'ok', provider: 'vllm', model: MODEL, duration_ms: 812, detail: 'the model answered', structured: 'json_schema', probe_waived: null }
const VISION_OK: InferenceStep = { status: 'ok', provider: 'vllm', model: MODEL, duration_ms: 1530, detail: 'the model read the image', structured: 'none', probe_waived: false }
const DONE = (id: string, over: Partial<InferenceTestStatus> = {}): InferenceTestStatus =>
  testOf({ state: 'done', request_id: id, requested_at: AT, started_at: AT, finished_at: AT_LATER, worker_id: 'host:1:aa', text: TEXT_OK, vision: VISION_OK, ...over })
const QUEUED = (id: string): InferenceTestStatus => testOf({ state: 'queued', request_id: id, requested_at: AT })
const RUNNING = (id: string): InferenceTestStatus => testOf({ state: 'running', request_id: id, requested_at: AT, started_at: AT, worker_id: 'host:1:aa' })
const EXPIRED = (id: string): InferenceTestStatus => testOf({ state: 'expired', request_id: id, requested_at: AT, finished_at: AT_LATER })
const ASKED = { request_id: 'r1', requested_at: AT_LATER }

const READY_TEXT = 'Succeeded — the step answered as expected'
const QUEUED_TEXT = 'Queued: the test waits for a worker to take it.'
const RUNNING_TEXT = 'Running: a worker is making the two calls.'
const FINISHED_TEXT = 'The test is finished.'
const EXPIRED_TEXT = 'The test expired: no worker took it, or the worker stopped before it finished. You can run it again.'
const RUN = 'Run the test'

const READER: AuthState = {
  status: 'signed-in',
  me: { auth_mode: 'local', username: 'reader', display_name: 'Reader', role: 'reader', auth_source: 'local', csrf_token: 'c' },
  can: minimum => minimum === 'reader',
  setMe: () => undefined, signOut: () => Promise.resolve(), refresh: () => Promise.resolve(),
}

function renderAsReader() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <AuthContext.Provider value={READER}>
        <MemoryRouter initialEntries={['/install']}>
          <InstallStatus />
        </MemoryRouter>
      </AuthContext.Provider>
    </QueryClientProvider>,
  )
}

describe('InstallStatus — the inference test asked on demand (#1445)', () => {
  beforeEach(() => {
    api.fetchLlmDiagnostic.mockResolvedValue(VLLM_OK)
  })

  it('reads the test on load and sends no request by itself', async () => {
    renderPage()
    expect(await screen.findByText('No test has run on this installation yet.')).toBeInTheDocument()
    expect(api.fetchInferenceTest).toHaveBeenCalled()
    expect(api.requestInferenceTest).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: RUN })).toBeEnabled()
  })

  it('runs the test and shows the text and the image answers apart', async () => {
    api.fetchInferenceTest.mockResolvedValueOnce(NONE_TEST).mockResolvedValue(DONE('r1'))
    api.requestInferenceTest.mockResolvedValue(ASKED)
    renderPage()
    await screen.findByText('No test has run on this installation yet.')

    fireEvent.click(screen.getByRole('button', { name: RUN }))
    expect(await screen.findByText(FINISHED_TEXT)).toBeInTheDocument()
    expect(api.requestInferenceTest).toHaveBeenCalledTimes(1)

    const text = screen.getByRole('heading', { name: 'Text' }).parentElement as HTMLElement
    const image = screen.getByRole('heading', { name: 'Image' }).parentElement as HTMLElement
    expect(text).toHaveTextContent(READY_TEXT)
    expect(text).toHaveTextContent(MODEL)
    expect(text).toHaveTextContent('812 ms')
    expect(text).toHaveTextContent('structured (JSON schema)')
    expect(image).toHaveTextContent(READY_TEXT)
    expect(image).toHaveTextContent('1.5 s')
    expect(image).toHaveTextContent('free text')
    expect(screen.queryByText(/VISION_ASSUME_CAPABLE/)).toBeNull()
  })

  it('says an incompatible image is a failure, in words', async () => {
    api.fetchInferenceTest.mockResolvedValue(DONE('r1', {
      vision: { ...VISION_OK, status: 'incompatible', detail: 'the model does not read images (HTTP 400)', duration_ms: 90, structured: 'none', probe_waived: false },
    }))
    renderPage()
    const image = (await screen.findByRole('heading', { name: 'Image' })).parentElement as HTMLElement
    expect(image).toHaveTextContent('Failed — the model does not read images')
    expect(image).toHaveTextContent('the model does not read images (HTTP 400)')
    expect(screen.getByRole('heading', { name: 'Text' }).parentElement).toHaveTextContent(READY_TEXT)
  })

  it('says a waived probe is a real read of the image', async () => {
    api.fetchInferenceTest.mockResolvedValue(DONE('r1', { vision: { ...VISION_OK, probe_waived: true } }))
    renderPage()
    expect(await screen.findByText(/The probe is waived by VISION_ASSUME_CAPABLE: this result comes from a real read of the image./))
      .toBeInTheDocument()
  })

  it('says a step that is disabled or refused by the TLP policy is not run, not a failure', async () => {
    api.fetchInferenceTest.mockResolvedValue(DONE('r1', {
      text: { ...TEXT_OK, status: 'egress_refused', detail: 'the TLP policy refuses this provider', duration_ms: null, probe_waived: null },
      vision: { ...VISION_OK, status: 'disabled', detail: 'the vision step is disabled', duration_ms: null },
    }))
    renderPage()
    expect(await screen.findByText('Not run — the TLP policy forbids sending the test to this provider')).toBeInTheDocument()
    expect(screen.getByText('Not run — this step is disabled in the settings')).toBeInTheDocument()
    expect(screen.queryByText(/^Failed/)).toBeNull()
    expect(screen.queryByText(/^Succeeded/)).toBeNull()
  })

  it('shows the text step as soon as it is known', async () => {
    api.fetchInferenceTest.mockResolvedValue(testOf({ state: 'running', request_id: 'r0', worker_id: 'host:1:aa', text: TEXT_OK, vision: null }))
    renderPage()
    const text = (await screen.findByRole('heading', { name: 'Text' })).parentElement as HTMLElement
    expect(text).toHaveTextContent(READY_TEXT)
    expect(screen.getByText('not known yet')).toBeInTheDocument()
  })

  it('polls while the test is queued, then stops when it is done', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    api.fetchInferenceTest
      .mockResolvedValueOnce(NONE_TEST)      // on load
      .mockResolvedValueOnce(QUEUED('r1'))   // read once the request is sent
      .mockResolvedValueOnce(RUNNING('r1'))  // first poll
      .mockResolvedValue(DONE('r1'))         // then done
    api.requestInferenceTest.mockResolvedValue(ASKED)
    renderPage()

    fireEvent.click(await screen.findByRole('button', { name: RUN }))
    expect(await screen.findByText(QUEUED_TEXT)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: RUN })).toBeDisabled()
    expect(await screen.findByText(RUNNING_TEXT, undefined, { timeout: 6000 })).toBeInTheDocument()
    expect(await screen.findByText(FINISHED_TEXT, undefined, { timeout: 6000 })).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('button', { name: RUN })).toBeEnabled())

    const calls = api.fetchInferenceTest.mock.calls.length
    await act(async () => { vi.advanceTimersByTime(10_000) })
    expect(api.fetchInferenceTest.mock.calls.length).toBe(calls)
  })

  it('reads a test already running when the page opens, then stops when it is done', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    api.fetchInferenceTest.mockResolvedValueOnce(RUNNING('r0')).mockResolvedValue(DONE('r0'))
    renderPage()
    expect(await screen.findByText(RUNNING_TEXT)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: RUN })).toBeDisabled()
    expect(await screen.findByText(FINISHED_TEXT, undefined, { timeout: 6000 })).toBeInTheDocument()
    expect(api.requestInferenceTest).not.toHaveBeenCalled()
  })

  it('stops reading when the page is unmounted', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    api.fetchInferenceTest.mockResolvedValueOnce(NONE_TEST).mockResolvedValue(QUEUED('r1'))
    api.requestInferenceTest.mockResolvedValue(ASKED)
    const view = renderPage()
    fireEvent.click(await screen.findByRole('button', { name: RUN }))
    expect(await screen.findByText(QUEUED_TEXT)).toBeInTheDocument()
    await waitFor(() => expect(api.fetchInferenceTest.mock.calls.length).toBeGreaterThan(2), { timeout: 6000 })

    view.unmount()
    const calls = api.fetchInferenceTest.mock.calls.length
    await act(async () => { vi.advanceTimersByTime(10_000) })
    expect(api.fetchInferenceTest.mock.calls.length).toBe(calls)
  })

  it('stops reading after three failed reads in a row, and keeps the button usable', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    api.fetchInferenceTest
      .mockResolvedValueOnce(NONE_TEST)
      .mockResolvedValueOnce(QUEUED('r1'))
      .mockRejectedValue(new Error('503: busy'))
    api.requestInferenceTest.mockResolvedValue(ASKED)
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: RUN }))

    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('The page has stopped asking'), { timeout: 15_000 })
    const calls = api.fetchInferenceTest.mock.calls.length
    await act(async () => { vi.advanceTimersByTime(10_000) })
    expect(api.fetchInferenceTest.mock.calls.length).toBe(calls)
    expect(screen.getByRole('button', { name: RUN })).toBeEnabled()
  }, 30_000)

  it('does not show the answer of an older request as the new one', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    api.fetchInferenceTest
      .mockResolvedValueOnce(DONE('r0'))     // on load: the last test, an older one
      .mockResolvedValueOnce(DONE('r0'))     // read once the request is sent: still the older one
      .mockResolvedValueOnce(QUEUED('r1'))   // then the new one waits
      .mockResolvedValue(DONE('r1'))
    api.requestInferenceTest.mockResolvedValue(ASKED)
    renderPage()
    await screen.findByRole('heading', { name: 'Text' })

    fireEvent.click(screen.getByRole('button', { name: RUN }))
    expect(await screen.findByText(QUEUED_TEXT)).toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: 'Text' })).toBeNull()
    expect(screen.queryByText(FINISHED_TEXT)).toBeNull()
    expect(await screen.findByText(FINISHED_TEXT, undefined, { timeout: 6000 })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Text' })).toBeInTheDocument()
  })

  it('follows a later test of another administrator instead of waiting for its own forever', async () => {
    api.fetchInferenceTest
      .mockResolvedValueOnce(NONE_TEST)
      .mockResolvedValue(DONE('r2', { requested_at: '2099-01-01T00:00:00+00:00' }))
    api.requestInferenceTest.mockResolvedValue(ASKED)
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: RUN }))
    expect(await screen.findByText(FINISHED_TEXT)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: RUN })).toBeEnabled()
  })

  it('shows the test another administrator started when its own is refused', async () => {
    api.fetchInferenceTest.mockResolvedValueOnce(NONE_TEST).mockResolvedValue(RUNNING('r2'))
    api.requestInferenceTest.mockRejectedValue(new InferenceTestError(409, 'an inference test is already in progress', null))
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: RUN }))
    expect(await screen.findByText('Running: a worker is making the two calls.')).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent('an inference test is already in progress')
    expect(screen.getByRole('button', { name: RUN })).toBeDisabled()
  })

  it('says an expired test found no worker, and offers to run it again', async () => {
    api.fetchInferenceTest.mockResolvedValueOnce(NONE_TEST).mockResolvedValue(EXPIRED('r1'))
    api.requestInferenceTest.mockResolvedValue(ASKED)
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: RUN }))
    expect(await screen.findByText(EXPIRED_TEXT)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: RUN })).toBeEnabled()
  })

  it('says why a start was refused (403, 409, 429) and keeps the last result', async () => {
    api.fetchInferenceTest.mockResolvedValue(DONE('r0'))
    api.requestInferenceTest
      .mockRejectedValueOnce(new InferenceTestError(403, 'Forbidden', null))
      .mockRejectedValueOnce(new InferenceTestError(409, 'no worker is running: nothing was started', null))
      .mockRejectedValueOnce(new InferenceTestError(429, 'the last inference test ended less than 30 s ago', 25))
    renderPage()
    await screen.findByRole('heading', { name: 'Text' })

    fireEvent.click(screen.getByRole('button', { name: RUN }))
    expect(await screen.findByRole('alert')).toHaveTextContent('The test was not started: only an administrator can run it.')
    fireEvent.click(screen.getByRole('button', { name: RUN }))
    await waitFor(() => expect(screen.getByRole('alert'))
      .toHaveTextContent('The test was not started (no worker is running: nothing was started).'))
    fireEvent.click(screen.getByRole('button', { name: RUN }))
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('try again in 25 s'))

    expect(screen.getByRole('heading', { name: 'Text' })).toBeInTheDocument()
    expect(screen.getByText(FINISHED_TEXT)).toBeInTheDocument()
    expect(api.requestInferenceTest).toHaveBeenCalledTimes(3)
  })

  it('shows a reader the last result and no button, and sends nothing', async () => {
    api.fetchInferenceTest.mockResolvedValue(DONE('r0'))
    renderAsReader()
    expect(await screen.findByRole('heading', { name: 'Text' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: RUN })).toBeNull()
    expect(screen.getByText('Only an administrator can run this test. The last result is shown below.')).toBeInTheDocument()
    expect(screen.getByText(FINISHED_TEXT)).toBeInTheDocument()
    expect(api.requestInferenceTest).not.toHaveBeenCalled()
  })
})

describe('InstallStatus — the OCR of the worker (#1452)', () => {
  const OCR_READY = {
    status: 'ok', missing: [], language: 'auto', used: 'auto', missing_languages: [],
    installed_languages: ['eng'], max_pages: 500, reason: '',
  }
  const block = async () => (await screen.findByRole('heading', { name: 'Scanned-page OCR (Stage 1)' })).closest('section') as HTMLElement

  it('shows the OCR engine next to the figures, with its language and its page limit', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue({ ...VLLM_OK, ocr: OCR_READY })
    renderPage()
    expect(await block()).toHaveTextContent('ready')
    expect((await block()).textContent).toContain('500 pages')
    expect(screen.getByRole('heading', { name: 'Figure reading (Stage 1f)' })).toBeInTheDocument()
  })

  it.each([
    [{ status: 'engine_missing', missing: ['tesseract', 'pdftoppm'] }, 'missing: tesseract, pdftoppm'],
    [{ status: 'language_missing', missing_languages: ['deu'] }, "Tesseract has no data for the deployment's deu"],
    [{ status: 'languages_unknown', reason: 'no tessdata' }, 'the languages cannot be listed — no tessdata'],
    [{ status: 'not_probed' }, 'not checked: the API process has no OCR engine'],
  ])('says the OCR state %o in words', async (over, text) => {
    api.fetchLlmDiagnostic.mockResolvedValue({ ...VLLM_OK, ocr: { ...OCR_READY, ...over } })
    renderPage()
    expect(await block()).toHaveTextContent(text)
  })

  it('says a worker of an earlier version reports no OCR state', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(VLLM_OK)
    renderPage()
    expect(await block()).toHaveTextContent('the worker is of an earlier version: its OCR state is not known')
  })

  it('says the same when the server sends null for that worker', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue({ ...VLLM_OK, ocr: null })
    renderPage()
    expect(await block()).toHaveTextContent('the worker is of an earlier version: its OCR state is not known')
  })

  it('keeps an OCR failure out of the figures block, and the figures out of the OCR block', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue({ ...VLLM_OK, ocr: { ...OCR_READY, status: 'engine_missing', missing: ['tesseract'] } })
    renderPage()
    const figures = (await screen.findByRole('heading', { name: 'Figure reading (Stage 1f)' })).closest('section') as HTMLElement
    expect(figures).not.toHaveTextContent('tesseract')
    expect(figures).toHaveTextContent('passed')
    expect(await block()).not.toHaveTextContent('passed')
  })
})
