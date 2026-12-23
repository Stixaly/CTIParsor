import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import ProviderChoice from './ProviderChoice'
import { InferenceTestError } from '../../api/client'
import type { ChoiceDraft, LlmChoice } from '../../api/llmSettings'
import type { ChoiceProvider, InferenceTestStatus } from '../../types'

const api = vi.hoisted(() => ({
  fetchLlmDiagnostic: vi.fn(),
  fetchInferenceTest: vi.fn(),
  requestInferenceTest: vi.fn(),
}))
vi.mock('../../api/client', async (orig) => ({ ...(await orig<object>()), ...api }))

/** The active choice comes from a revision: vLLM with its served model. */
const REVISION: LlmChoice = {
  provider: 'vllm', model: 'served-model', source: 'revision',
  deployment_provider: 'ollama', deployment_model: 'llama3',
  allowed: ['ollama', 'vllm'], model_keys: { ollama: 'OLLAMA_MODEL', vllm: 'VLLM_MODEL' }, refused: false,
}
const DEPLOYMENT: LlmChoice = { ...REVISION, provider: 'ollama', model: 'llama3', source: 'deployment' }
const REFUSED: LlmChoice = { ...REVISION, refused: true }
const OFF: ChoiceDraft = { on: false, provider: '', model: '' }
const VLLM: ChoiceDraft = { on: true, provider: 'vllm', model: 'served-model' }
const OLLAMA: ChoiceDraft = { on: true, provider: 'ollama', model: 'llama3' }

const CHOICES: ChoiceProvider[] = [
  {
    provider: 'ollama', model: 'llama3', host: 'localhost', local: true, configured: true, missing: [],
    model_probe: { probed: true, reachable: true, detail: 'the model is listed', available_models: ['llama3', 'qwen3'] },
  },
  {
    provider: 'vllm', model: 'served-model', host: 'gpu.example', local: false, configured: false, missing: ['VLLM_API_KEY'],
    model_probe: { probed: false, reachable: null, detail: 'not probed' },
  },
]

const NONE: InferenceTestStatus = {
  state: 'none', request_id: null, requested_at: null, started_at: null, finished_at: null, worker_id: null,
  text: null, vision: null,
}
const OK_STEP = { status: 'ok', provider: 'ollama', model: 'llama3', duration_ms: 120, detail: 'The step answered as expected.', structured: 'none', probe_waived: null }

/** The component under a query client; `setValue` rerenders it with another draft, on the same client. */
function renderChoice(over: { choice?: LlmChoice; value?: ChoiceDraft; errors?: Record<string, string> } = {}) {
  const onChange = vi.fn()
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const ui = (value: ChoiceDraft) => (
    <QueryClientProvider client={qc}>
      <ProviderChoice choice={over.choice ?? REVISION} value={value} errors={over.errors ?? {}} onChange={onChange} />
    </QueryClientProvider>
  )
  const utils = render(ui(over.value ?? OFF))
  return { ...utils, onChange, setValue: (value: ChoiceDraft) => utils.rerender(ui(value)) }
}

const override = () => screen.findByRole('checkbox', { name: 'Override the deployment\'s provider and model' })
const providerSelect = () => screen.findByRole('combobox', { name: 'Provider' })
const modelInput = () => screen.findByRole('combobox', { name: 'Model' })
const testButton = () => screen.findByRole('button', { name: 'Test this provider and model' })

beforeEach(() => {
  api.fetchLlmDiagnostic.mockReset().mockResolvedValue({ choices: CHOICES })
  api.fetchInferenceTest.mockReset().mockResolvedValue(NONE)
  api.requestInferenceTest.mockReset().mockResolvedValue({ request_id: 'r1', requested_at: '2026-12-23T10:00:00+00:00' })
})

describe('ProviderChoice — the active choice (#1450)', () => {
  it('shows the active provider and model with their source, and the override off for the deployment\'s', async () => {
    renderChoice({ choice: DEPLOYMENT })
    expect(screen.getByText('Provider and model')).toBeTruthy()
    expect(screen.getByText('Now: ollama, llama3 (deployment)')).toBeTruthy()
    expect((await override()) as HTMLInputElement).not.toBeChecked()
    expect(screen.queryByRole('combobox', { name: 'Provider' })).toBeNull()
  })

  it('shows a revision\'s choice as overridden, with its provider and model in the fields', async () => {
    renderChoice({ value: VLLM })
    expect(screen.getByText('Now: vllm, served-model (revision)')).toBeTruthy()
    expect(((await override()) as HTMLInputElement).checked).toBe(true)
    expect(((await providerSelect()) as HTMLSelectElement).value).toBe('vllm')
    expect(((await modelInput()) as HTMLInputElement).value).toBe('served-model')
  })

  it('says that a refused provider is no longer allowed, and that new analyses fail', async () => {
    renderChoice({ choice: REFUSED })
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The provider this revision saved, vllm, is no longer allowed by this deployment.')
    expect(alert).toHaveTextContent('New analyses fail until another provider and model are saved.')
  })
})

describe('ProviderChoice — the override (#1450)', () => {
  it('starts from the active pair when the box is checked', async () => {
    const { onChange } = renderChoice()
    fireEvent.click(await override())
    expect(onChange).toHaveBeenLastCalledWith(VLLM)
  })

  it('sends the off state when the box is unchecked', async () => {
    const { onChange } = renderChoice({ value: VLLM })
    fireEvent.click(await override())
    expect(onChange).toHaveBeenLastCalledWith(OFF)
  })

  it('starts from the deployment\'s pair, not the refused one, when the active provider is refused', async () => {
    const { onChange } = renderChoice({ choice: REFUSED })
    expect((await override()) as HTMLInputElement).not.toBeChecked()
    fireEvent.click(await override())
    expect(onChange).toHaveBeenLastCalledWith(OLLAMA)
  })

  it('fills the model from the worker when the provider changes', async () => {
    const { onChange } = renderChoice({ value: VLLM })
    // The worker's description is read first: a provider changed before it arrives gets no model.
    await screen.findByText('Host: gpu.example (remote). Missing: VLLM_API_KEY.')
    fireEvent.change(await providerSelect(), { target: { value: 'ollama' } })
    expect(onChange).toHaveBeenLastCalledWith(OLLAMA)
  })

  it('takes the deployment\'s model without a worker, and none for a provider nobody describes', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue({ choices: [] })
    const { onChange } = renderChoice({
      choice: { ...REVISION, allowed: ['mistral', 'ollama', 'vllm'] }, value: VLLM,
    })
    await screen.findByText('The worker has not described this provider: its host and what it lacks are not known.')
    fireEvent.change(await providerSelect(), { target: { value: 'ollama' } })
    expect(onChange).toHaveBeenLastCalledWith({ on: true, provider: 'ollama', model: 'llama3' })
    fireEvent.change(await providerSelect(), { target: { value: 'mistral' } })
    expect(onChange).toHaveBeenLastCalledWith({ on: true, provider: 'mistral', model: '' })
  })

  it('sends the typed model as it is', async () => {
    const { onChange } = renderChoice({ value: OLLAMA })
    fireEvent.change(await modelInput(), { target: { value: 'qwen3' } })
    expect(onChange).toHaveBeenLastCalledWith({ on: true, provider: 'ollama', model: 'qwen3' })
  })
})

describe('ProviderChoice — the worker\'s description (#1450)', () => {
  it('shows the host, whether it is local or remote, and what the provider lacks', async () => {
    renderChoice({ value: VLLM })
    expect(await screen.findByText('Host: gpu.example (remote). Missing: VLLM_API_KEY.')).toBeTruthy()
    expect(screen.getByText('The text of CLEAR and GREEN reports will be sent to this remote provider.')).toBeTruthy()
    expect(screen.getByText('The address and the key of each provider are set by the deployment: they cannot be changed here.')).toBeTruthy()
  })

  it('does not warn about a local provider', async () => {
    renderChoice({ value: OLLAMA })
    expect(await screen.findByText('Host: localhost (local).')).toBeTruthy()
    expect(screen.queryByText(/sent to this remote provider/)).toBeNull()
  })

  it('suggests the models the local server lists in the model field', async () => {
    renderChoice({ value: OLLAMA })
    await waitFor(() => expect(document.querySelectorAll('#choice-models option')).toHaveLength(2))
    expect(((await modelInput()) as HTMLInputElement).getAttribute('list')).toBe('choice-models')
  })

  it('says it does not know a provider that an older worker does not describe', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue({})
    renderChoice({ value: OLLAMA })
    expect(await screen.findByText('The worker has not described this provider: its host and what it lacks are not known.')).toBeTruthy()
  })
})

describe('ProviderChoice — the pair to test (#1450)', () => {
  it('blocks the test and says so when the model is empty', async () => {
    renderChoice({ value: { on: true, provider: 'ollama', model: '' } })
    expect(await screen.findByText('Enter a model.')).toBeTruthy()
    expect((await testButton()) as HTMLButtonElement).toBeDisabled()
  })

  it('asks the test of the pair typed, then shows it queued and finished', async () => {
    const asked = { request_id: 'r1', requested_at: '2026-12-23T10:00:00+00:00' }
    api.fetchInferenceTest
      .mockResolvedValueOnce(NONE)
      .mockResolvedValueOnce({ ...NONE, ...asked, state: 'queued', candidate: { provider: 'ollama', model: 'llama3' } })
      .mockResolvedValue({
        ...NONE, ...asked, state: 'done', candidate: { provider: 'ollama', model: 'llama3' }, text: OK_STEP,
        vision: { ...OK_STEP, status: 'incompatible', detail: 'the model does not read images', probe_waived: false },
      })
    renderChoice({ value: OLLAMA })
    fireEvent.click(await testButton())
    expect(api.requestInferenceTest).toHaveBeenCalledWith({ provider: 'ollama', model: 'llama3' })
    expect(await screen.findByText('Queued: the test waits for a worker to take it.')).toBeTruthy()
    expect(await screen.findByText('Text: ok. The step answered as expected.', {}, { timeout: 5000 })).toBeTruthy()
    // This test asked for no pair for the figures: what the active figures setting gave is said here (#1452).
    expect(screen.getByText('Vision: the model does not read images. the model does not read images')).toBeTruthy()
  })

  it('frees the button and says so when the result cannot be read', async () => {
    api.fetchInferenceTest.mockResolvedValueOnce(NONE).mockRejectedValue(new Error('503: down'))
    renderChoice({ value: OLLAMA })
    fireEvent.click(await testButton())
    expect(await screen.findByText(/The result of the test could not be read/)).toBeTruthy()
    await waitFor(async () => expect(await testButton()).toBeEnabled())
  })

  it('shows an answer only for the pair it tested', async () => {
    api.fetchInferenceTest.mockResolvedValue({
      ...NONE, state: 'done', request_id: 'r0', requested_at: '2026-12-23T09:00:00+00:00',
      candidate: { provider: 'ollama', model: 'llama3' }, text: OK_STEP, vision: null,
    })
    const { setValue } = renderChoice({ value: OLLAMA })
    expect(await screen.findByText('Text: ok. The step answered as expected.')).toBeTruthy()
    setValue(VLLM)
    await waitFor(() => expect(screen.queryByText(/Text: ok/)).toBeNull())
  })

  it('shows a refusal of the worker beside the button, as an alert', async () => {
    api.requestInferenceTest.mockRejectedValueOnce(new InferenceTestError(409, 'a test is under way'))
    renderChoice({ value: OLLAMA })
    fireEvent.click(await testButton())
    expect(await screen.findByRole('alert')).toHaveTextContent('The test was not started (a test is under way).')
  })

  it('shows the delay the server gives when it answers 429', async () => {
    api.requestInferenceTest.mockRejectedValueOnce(new InferenceTestError(429, 'too soon', 12))
    renderChoice({ value: OLLAMA })
    fireEvent.click(await testButton())
    expect(await screen.findByRole('alert')).toHaveTextContent('The test was not started (too soon) — try again in 12 s.')
  })

  it('says a pair that is neither the active one nor the deployment\'s needs a recent test before it is saved', async () => {
    renderChoice({ value: { on: true, provider: 'ollama', model: 'other' } })
    expect(await screen.findByText('Saving this provider and model needs a successful test of them less than 15 minutes old.')).toBeTruthy()
  })

  it('does not ask for a test of the active pair', async () => {
    renderChoice({ value: VLLM })
    expect(screen.getByRole('button', { name: 'Test this provider and model' })).toBeTruthy()
    expect(screen.queryByText(/less than 15 minutes old/)).toBeNull()
  })
})

describe('ProviderChoice — the server\'s refusals (#1450)', () => {
  it('shows an LLM_PROVIDER refusal beside the provider field', async () => {
    renderChoice({
      value: OLLAMA,
      errors: { LLM_PROVIDER: 'run the inference test of this provider and model first' },
    })
    expect(await screen.findByText(/run the inference test of this provider and model first/)).toBeTruthy()
  })

  it('shows the refusal of the model setting beside the model field, for the provider chosen', async () => {
    renderChoice({
      value: VLLM,
      errors: { VLLM_MODEL: 'the model is not served' },
    })
    expect(await screen.findByText(/the model is not served/)).toBeTruthy()
  })
})
