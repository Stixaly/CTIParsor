import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import FiguresChoice from './FiguresChoice'
import { figuresPair, shownVision, type VisionChoice, type VisionDraft } from '../../api/llmSettings'
import type { ChoiceProvider, InferenceTestStatus } from '../../types'

const api = vi.hoisted(() => ({
  fetchLlmDiagnostic: vi.fn(),
  fetchInferenceTest: vi.fn(),
  requestInferenceTest: vi.fn(),
}))
vi.mock('../../api/client', async (orig) => ({ ...(await orig<object>()), ...api }))

/** The figures come from a revision: vLLM with its vision model. */
const VISION: VisionChoice = {
  provider: 'vllm', model: 'vision-served', source: 'revision', deployment_provider: 'auto', deployment_model: null,
  allowed: ['ollama', 'vllm'], refused: false,
}
const TEXT = { provider: 'ollama', model: 'llama3' }
const VISION_PAIR = { provider: 'vllm', model: 'vision-served' }
const ON: VisionDraft = { on: true, provider: 'vllm', model: 'vision-served' }
const OFF: VisionDraft = { on: false, provider: '', model: '' }

const CHOICES: ChoiceProvider[] = [
  {
    provider: 'ollama', model: 'llama3', host: 'localhost', local: true, configured: true, missing: [],
    model_probe: { probed: true, reachable: true, detail: 'the model is listed' },
  },
  {
    provider: 'vllm', model: 'served-model', host: 'gpu.example', local: false, configured: true, missing: [],
    model_probe: { probed: false, reachable: null, detail: 'not probed' },
  },
]

const NONE: InferenceTestStatus = {
  state: 'none', request_id: null, requested_at: null, started_at: null, finished_at: null, worker_id: null,
  text: null, vision: null,
}
const DONE_VISION = (status: string, detail: string, over: Partial<InferenceTestStatus> = {}): InferenceTestStatus => ({
  ...NONE, state: 'done', request_id: 'r1', requested_at: '2026-12-23T10:00:00+00:00', finished_at: '2026-12-23T10:00:05+00:00',
  candidate: TEXT, vision_candidate: VISION_PAIR,
  text: { status: 'ok', provider: 'ollama', model: 'llama3', duration_ms: 90, detail: 'The step answered as expected.', structured: 'json_schema', probe_waived: null },
  vision: { status, provider: 'vllm', model: 'vision-served', duration_ms: 120, detail, structured: 'json_schema', probe_waived: false },
  ...over,
})

/** The figures' block under a query client; `onChange` gets what the administrator types. */
function renderFigures(over: Partial<{
  value: VisionDraft; figures: { provider: string; model: string } | null; errors: Record<string, string>; vision: VisionChoice
}> = {}) {
  const onChange = vi.fn()
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const vision = over.vision ?? VISION
  // The pair under test follows the form, as the settings page computes it.
  const pairOf = (value: VisionDraft) => figuresPair(shownVision(vision, value), TEXT.provider)
  const ui = (value: VisionDraft) => (
    <QueryClientProvider client={qc}>
      <FiguresChoice vision={vision} value={value} textProvider={TEXT.provider} deploymentTextProvider={TEXT.provider}
        textPair={TEXT} figures={over.figures === undefined ? pairOf(value) : over.figures} errors={over.errors ?? {}} onChange={onChange}>
        <p>the limit rows</p>
      </FiguresChoice>
    </QueryClientProvider>
  )
  const utils = render(ui(over.value ?? ON))
  return { ...utils, onChange, setValue: (value: VisionDraft) => utils.rerender(ui(value)) }
}

const provider = () => screen.findByRole('combobox', { name: 'Figures provider' })
const model = () => screen.findByRole('combobox', { name: 'Figures model' })
const override = () => screen.findByRole('checkbox', { name: 'Override the deployment\'s figures provider and model' })
const testButton = () => screen.findByRole('button', { name: 'Test the figures\' provider and model' })

beforeEach(() => {
  api.fetchLlmDiagnostic.mockReset().mockResolvedValue({ choices: CHOICES, vision: { provider: 'vllm', model: 'vision-served', probed: false, waived: false, status: 'not_probed', reason: '', timeout_s: 10 } })
  api.fetchInferenceTest.mockReset().mockResolvedValue(NONE)
  api.requestInferenceTest.mockReset().mockResolvedValue({ request_id: 'r1', requested_at: '2026-12-23T10:00:00+00:00' })
})

describe('FiguresChoice — the active choice (#1452)', () => {
  it('shows the figures provider and model with their source', async () => {
    renderFigures({ value: OFF })
    expect(screen.getByRole('heading', { name: 'Figures' })).toBeTruthy()
    expect(screen.getByText('Now: vllm, vision-served (revision)')).toBeTruthy()
    expect(((await override()) as HTMLInputElement).checked).toBe(false)
  })

  it('shows the figures as the deployment\'s when no revision holds them', async () => {
    renderFigures({ vision: { ...VISION, provider: 'auto', model: null, source: 'deployment' }, value: OFF })
    expect(screen.getByText('Now: auto (deployment)')).toBeTruthy()
  })

  it('alerts that a refused figures provider is no longer allowed, and that new analyses fail', async () => {
    renderFigures({ vision: { ...VISION, refused: true }, value: OFF })
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The figures provider this revision saved, vllm, is no longer allowed by this deployment.')
    expect(alert).toHaveTextContent('New analyses fail until another provider and model are saved.')
  })
})

describe('FiguresChoice — the choice on the form (#1452)', () => {
  it('starts from the active pair when the override is checked', async () => {
    const { onChange } = renderFigures({ value: OFF })
    fireEvent.click(await override())
    expect(onChange).toHaveBeenLastCalledWith(ON)
  })

  it('starts from the deployment\'s pair, not the refused one, when the active provider is refused', async () => {
    const { onChange } = renderFigures({ vision: { ...VISION, refused: true, deployment_provider: 'ollama', deployment_model: 'vision-llama' }, value: OFF })
    fireEvent.click(await override())
    expect(onChange).toHaveBeenLastCalledWith({ on: true, provider: 'ollama', model: 'vision-llama' })
  })

  it('offers auto, none, then the providers the deployment allows, and no model for none', async () => {
    const { setValue } = renderFigures({ value: ON })
    const options = Array.from((await provider() as HTMLSelectElement).options).map(o => o.value)
    expect(options).toEqual(['auto', 'none', 'ollama', 'vllm'])
    setValue({ on: true, provider: 'none', model: '' })
    expect(screen.queryByRole('combobox', { name: 'Figures model' })).toBeNull()
  })

  it('requires the model of a named provider, and only suggests one for auto', async () => {
    const { setValue } = renderFigures({ value: { on: true, provider: 'vllm', model: '' } })
    expect(await screen.findByText('Enter a model.')).toBeTruthy()
    expect(((await model()) as HTMLInputElement).getAttribute('aria-invalid')).toBe('true')
    expect((await testButton()) as HTMLButtonElement).toBeDisabled()
    setValue({ on: true, provider: 'auto', model: '' })
    expect(screen.getByText('Optional: with auto, the text provider reads the figures with this model.')).toBeTruthy()
    expect(screen.queryByText('Enter a model.')).toBeNull()
  })

  it('sends the typed model on the change of the model field', async () => {
    const { onChange } = renderFigures({ value: ON })
    fireEvent.change(await model(), { target: { value: 'vision-2' } })
    expect(onChange).toHaveBeenLastCalledWith({ on: true, provider: 'vllm', model: 'vision-2' })
  })

  it('shows the figures provider off, with no form, when the override is unchecked', async () => {
    const { onChange } = renderFigures({ value: ON })
    fireEvent.click(await override())
    expect(onChange).toHaveBeenLastCalledWith(OFF)
  })
})

describe('FiguresChoice — the worker\'s description (#1452)', () => {
  it('warns that the figures of CLEAR and GREEN reports go to a remote provider', async () => {
    renderFigures({ value: { on: true, provider: 'vllm', model: 'vision-served' } })
    expect(await screen.findByText('The figures of reports marked TLP:CLEAR or TLP:GREEN will be sent to this remote provider.')).toBeTruthy()
  })

  it('does not warn about a local provider, nor about one the worker does not describe', async () => {
    const { setValue } = renderFigures({ value: { on: true, provider: 'ollama', model: 'llava' } })
    await waitFor(() => expect(api.fetchLlmDiagnostic).toHaveBeenCalled())
    expect(screen.queryByText(/sent to this remote provider/)).toBeNull()
    setValue({ on: true, provider: 'auto', model: 'llava' })
    // Under auto, the figures follow the text's provider, here the local ollama.
    expect(screen.queryByText(/sent to this remote provider/)).toBeNull()
  })

  it('reads the image probe\'s own limit as read only, and says it is not the limit of an analysis', async () => {
    renderFigures({ value: OFF })
    expect(await screen.findByText(/VISION_PROBE_TIMEOUT_S, 10 s, read only/)).toBeTruthy()
    expect(screen.getByText(/that one is VISION_TIMEOUT_S below/)).toBeTruthy()
  })

  it('keeps working with an older worker that describes nothing', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue({})
    renderFigures({ value: { on: true, provider: 'vllm', model: 'vision-served' } })
    expect(await screen.findByText(/VISION_PROBE_TIMEOUT_S, read only/)).toBeTruthy()
    expect(screen.queryByText(/sent to this remote provider/)).toBeNull()
    expect((await testButton()) as HTMLButtonElement).toBeEnabled()
  })

  it('keeps working when the diagnostic cannot be read', async () => {
    api.fetchLlmDiagnostic.mockRejectedValue(new Error('500: boom'))
    renderFigures({ value: { on: true, provider: 'vllm', model: 'vision-served' } })
    expect(await screen.findByText(/VISION_PROBE_TIMEOUT_S, read only/)).toBeTruthy()
    expect(screen.queryByText(/sent to this remote provider/)).toBeNull()
  })
})

describe('FiguresChoice — the test of the pair (#1452)', () => {
  it('asks the test of the text pair and of the figures\' pair together', async () => {
    renderFigures({ value: ON })
    fireEvent.click(await testButton())
    await waitFor(() => expect(api.requestInferenceTest).toHaveBeenCalledWith(TEXT, VISION_PAIR))
  })

  it('takes the pair the figures are read with under auto from the text\'s provider', async () => {
    renderFigures({ value: { on: true, provider: 'auto', model: 'vision-served' }, figures: { provider: 'ollama', model: 'vision-served' } })
    fireEvent.click(await testButton())
    await waitFor(() => expect(api.requestInferenceTest).toHaveBeenCalledWith(TEXT, { provider: 'ollama', model: 'vision-served' }))
  })

  it('cannot test when no figure is sent, and says so', async () => {
    renderFigures({ value: { on: true, provider: 'none', model: '' }, figures: null })
    expect(await screen.findByText('No figure is sent: there is nothing to test.')).toBeTruthy()
    expect((await testButton()) as HTMLButtonElement).toBeDisabled()
  })

  it('asks for a model to test when auto has none', async () => {
    renderFigures({ value: { on: true, provider: 'auto', model: '' }, figures: null })
    expect(await screen.findByText('Name a model to test the figures.')).toBeTruthy()
  })

  it('shows the answer of the pair it tested, in words, for each state of the image read', async () => {
    api.fetchInferenceTest.mockResolvedValue(DONE_VISION('ok', 'The step answered as expected.'))
    renderFigures({ value: ON })
    expect(await screen.findByText('Figures: ok. The step answered as expected.')).toBeTruthy()
  })

  it.each([
    ['incompatible', 'the model does not read images', 'the model does not read images (HTTP 400)'],
    ['unreachable', 'the server cannot be reached', 'the vision server did not answer'],
    ['model_absent', 'the model is not served', 'the server does not list this model'],
    ['timeout', 'the time limit was exceeded', 'no answer within 60 s'],
    ['not_configured', 'the key or the SDK is missing', 'no key for this provider'],
    ['egress_refused', 'the TLP marking forbids this provider', 'TLP:AMBER forbids sending this to vllm'],
  ])('tells the %s status apart', async (status, label, detail) => {
    api.fetchInferenceTest.mockResolvedValue(DONE_VISION(status, detail))
    renderFigures({ value: ON })
    expect(await screen.findByText(`Figures: ${label}. ${detail}`)).toBeTruthy()
  })

  it('says a waived probe is a real read of the image, not a skipped check', async () => {
    api.fetchInferenceTest.mockResolvedValue(DONE_VISION('ok', 'The step answered as expected.', {
      vision: { status: 'ok', provider: 'vllm', model: 'vision-served', duration_ms: 120, detail: 'The step answered as expected.', structured: 'json_schema', probe_waived: true },
    }))
    renderFigures({ value: ON })
    expect(await screen.findByText(/The image probe is waived by VISION_ASSUME_CAPABLE: this answer comes from a real read of the image./))
      .toBeTruthy()
  })

  it('does not show an answer for another pair', async () => {
    api.fetchInferenceTest.mockResolvedValue(DONE_VISION('ok', 'The step answered as expected.', {
      vision_candidate: { provider: 'vllm', model: 'another-model' },
    }))
    renderFigures({ value: ON })
    await waitFor(() => expect(api.fetchInferenceTest).toHaveBeenCalled())
    expect(screen.queryByText(/Figures: ok/)).toBeNull()
  })

  it('does not show a text-only test as a figures answer', async () => {
    api.fetchInferenceTest.mockResolvedValue(DONE_VISION('ok', 'The step answered as expected.', { vision_candidate: null, vision: null }))
    renderFigures({ value: ON })
    await waitFor(() => expect(api.fetchInferenceTest).toHaveBeenCalled())
    expect(screen.queryByText(/^Figures:/)).toBeNull()
  })

  it('reminds that a new pair needs a test of less than 15 minutes, and not for the pair in use', async () => {
    const { setValue } = renderFigures({ value: ON })
    expect(screen.queryByText(/less than 15 minutes old/)).toBeNull()
    setValue({ on: true, provider: 'vllm', model: 'vision-2' })
    expect(await screen.findByText('Saving these figures needs a successful test of them less than 15 minutes old.')).toBeTruthy()
  })
})

describe('FiguresChoice — the server\'s refusals and the limits (#1452)', () => {
  it('shows a refusal of the model beside the model field', async () => {
    renderFigures({ value: ON, errors: { VISION_MODEL: 'is not served by this deployment' } })
    expect(await screen.findByText(/VISION_MODEL/)).toBeTruthy()
    expect(screen.getByText(/is not served by this deployment/)).toBeTruthy()
    expect(((await model()) as HTMLInputElement).getAttribute('aria-invalid')).toBe('true')
  })

  it('shows a refusal of the provider beside the provider field', async () => {
    renderFigures({ value: ON, errors: { VISION_PROVIDER: 'is not a vision provider this deployment allows' } })
    expect(await screen.findByText(/is not a vision provider this deployment allows/)).toBeTruthy()
    expect(screen.getByText('VISION_PROVIDER')).toBeTruthy()
  })

  it('renders the limits it is given, inside the block', async () => {
    renderFigures({ value: OFF })
    expect(await screen.findByText('the limit rows')).toBeTruthy()
  })
})
