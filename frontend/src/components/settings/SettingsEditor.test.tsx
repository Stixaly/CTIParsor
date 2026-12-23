import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import SettingsEditor from './SettingsEditor'
import {
  SettingsRefusedError, type LlmChoice, type LlmSetting, type LlmSettingsAnswer, type OcrLangSetting, type RestorePreview,
  type VisionChoice,
} from '../../api/llmSettings'

const api = vi.hoisted(() => ({
  fetchSettings: vi.fn(),
  previewSettings: vi.fn(),
  saveSettings: vi.fn(),
}))
vi.mock('../../api/llmSettings', async (orig) => ({ ...(await orig<object>()), ...api }))

// The provider and model form reads the worker's description and tests a pair (#1450).
const client = vi.hoisted(() => ({
  fetchLlmDiagnostic: vi.fn(),
  fetchInferenceTest: vi.fn(),
  requestInferenceTest: vi.fn(),
}))
vi.mock('../../api/client', async (orig) => ({ ...(await orig<object>()), ...client }))

const TIMEOUT: LlmSetting = {
  key: 'LLM_TIMEOUT', value: 120, source: 'default', deployment_value: null, default: 120,
  bounds: { lo: 10, hi: 600, integer: true }, unit: 's', kind: 'int', group: 'llm.limits',
  description: 'Seconds to wait for one call.', providers: null, has_effect: true, applies: 'next_analysis',
}
const TEMPERATURE: LlmSetting = {
  key: 'LLM_TEMPERATURE', value: 0.2, source: 'deployment', deployment_value: 0.2, default: 0.1,
  bounds: { lo: 0, hi: 2, integer: false }, unit: '', kind: 'float', group: 'llm.sampling',
  description: 'Randomness of the answers.', providers: null, has_effect: true, applies: 'next_analysis',
}
const THINKING: LlmSetting = {
  key: 'VLLM_ENABLE_THINKING', value: true, source: 'revision', deployment_value: true, default: false,
  bounds: null, unit: '', kind: 'bool', group: 'llm.output',
  description: 'Let the model think before it answers.', providers: ['vllm'], has_effect: true, applies: 'next_analysis',
}
const NUM_CTX: LlmSetting = {
  key: 'OLLAMA_NUM_CTX', value: 4096, source: 'default', deployment_value: null, default: 4096,
  bounds: { lo: 512, hi: 131072, integer: true }, unit: 'tokens', kind: 'int', group: 'llm.budgets',
  description: 'Context size of the model.', providers: ['ollama'], has_effect: false, applies: 'next_analysis',
}

const answer = (settings: LlmSetting[] = [TIMEOUT, TEMPERATURE, THINKING, NUM_CTX]): LlmSettingsAnswer => ({
  revision: 3, provider: 'vllm', max_attempts: 3, settings,
})

/** The active choice comes from a revision: vLLM with its served model. */
const CHOICE: LlmChoice = {
  provider: 'vllm', model: 'served-model', source: 'revision', deployment_provider: 'ollama', deployment_model: 'llama3',
  allowed: ['ollama', 'vllm'], model_keys: { ollama: 'OLLAMA_MODEL', vllm: 'VLLM_MODEL' }, refused: false,
}
const withChoice = (choice: LlmChoice = CHOICE): LlmSettingsAnswer => ({ ...answer(), choice })
const CHOICE_BOX = 'Override the deployment\'s provider and model'
const CHOICES = [
  {
    provider: 'ollama', model: 'llama3', host: 'localhost', local: true, configured: true, missing: [],
    model_probe: { probed: true, reachable: true, detail: 'the model is listed', available_models: ['llama3'] },
  },
  {
    provider: 'vllm', model: 'served-model', host: 'gpu.example', local: false, configured: false, missing: ['VLLM_API_KEY'],
    model_probe: { probed: false, reachable: null, detail: 'not probed' },
  },
]
const NO_TEST = {
  state: 'none', request_id: null, requested_at: null, started_at: null, finished_at: null, worker_id: null,
  text: null, vision: null,
}

const preview = (over: Partial<RestorePreview> = {}): RestorePreview => ({
  revision: 3, valid: true, errors: {},
  changes: [{
    key: 'LLM_TIMEOUT', old_value: 120, old_source: 'default', new_value: 300, new_source: 'revision',
    unit: 's', applies: 'next_analysis',
  }],
  warnings: [],
  provider: { name: 'vllm', state: 'ok', detail: 'the model is listed' },
  ...over,
})

function renderEditor() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <SettingsEditor />
    </QueryClientProvider>,
  )
}

const checkbox = (key: string) => screen.findByRole('checkbox', { name: `Override ${key}` })
const field = (key: string) => screen.findByRole('spinbutton', { name: key })
const choice = (key: string) => screen.findByRole('combobox', { name: key })
const regionOf = () => screen.findByRole('region', { name: 'Preview of the LLM settings changes' })

beforeEach(() => {
  api.fetchSettings.mockReset().mockImplementation(async () => answer())
  api.previewSettings.mockReset().mockImplementation(async () => preview())
  api.saveSettings.mockReset().mockImplementation(async () => answer())
  client.fetchLlmDiagnostic.mockReset().mockResolvedValue({ choices: CHOICES })
  client.fetchInferenceTest.mockReset().mockResolvedValue(NO_TEST)
  client.requestInferenceTest.mockReset()
})

describe('SettingsEditor — list (#1451)', () => {
  it('shows the groups in their order, with the unit, the bounds and the value now with its source', async () => {
    renderEditor()
    expect(await screen.findByRole('heading', { name: 'Sampling' })).toBeTruthy()
    const headings = screen.getAllByRole('heading', { level: 3 }).map(h => h.textContent)
    expect(headings).toEqual(['Sampling', 'Time limits', 'Budgets', 'Output'])
    expect(screen.getByText('LLM_TIMEOUT')).toBeTruthy()
    expect(screen.getByText('Seconds to wait for one call.')).toBeTruthy()
    expect(screen.getByText('Now: 120 s (default)')).toBeTruthy()
    expect(screen.getByText('Bounds: 10 to 600')).toBeTruthy()
    expect(screen.getByText('Now: 0.2 (deployment)')).toBeTruthy()
    expect(screen.getByText('Now: 4096 tokens (default)')).toBeTruthy()
    expect(screen.getByText('Active provider: vllm. Changes apply to the next analysis. Analyses already submitted keep their settings.')).toBeTruthy()
    expect(screen.getByText('A failed call is tried 3 times in all.')).toBeTruthy()
  })

  it('shows a value that is not set as not set', async () => {
    api.fetchSettings.mockResolvedValue(answer([{ ...TIMEOUT, value: null, source: 'default' }]))
    renderEditor()
    expect(await screen.findByText('Now: not set (default)')).toBeTruthy()
  })

  it('fills the field of an overridden setting and disables the field of one left to the deployment', async () => {
    renderEditor()
    expect(((await checkbox('VLLM_ENABLE_THINKING')) as HTMLInputElement).checked).toBe(true)
    expect(((await choice('VLLM_ENABLE_THINKING')) as HTMLSelectElement).value).toBe('true')
    expect(((await checkbox('LLM_TIMEOUT')) as HTMLInputElement).checked).toBe(false)
    expect(((await field('LLM_TIMEOUT')) as HTMLInputElement).disabled).toBe(true)
  })
})

describe('SettingsEditor — override, preview and save (#1451)', () => {
  it('sends the complete set of overrides to the preview, then saves exactly what the preview showed', async () => {
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    const input = await field('LLM_TIMEOUT') as HTMLInputElement
    expect(input.value).toBe('120')
    expect(input.disabled).toBe(false)
    fireEvent.change(input, { target: { value: '300' } })

    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenCalledWith({ VLLM_ENABLE_THINKING: true, LLM_TIMEOUT: 300 }))
    const region = await regionOf()
    expect(within(region).getByText('LLM_TIMEOUT')).toBeTruthy()
    expect(region).toHaveTextContent('120 s (default)')
    expect(region).toHaveTextContent('300 s (revision)')

    fireEvent.change(within(region).getByLabelText(/Reason/), { target: { value: '  why  ' } })
    fireEvent.click(within(region).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({
      values: { VLLM_ENABLE_THINKING: true, LLM_TIMEOUT: 300 }, expected_revision: 3, reason: 'why',
    }))
    expect(await screen.findByRole('status')).toHaveTextContent('Revision 3 saved. It applies to the next analysis.')
    expect(screen.queryByRole('region', { name: 'Preview of the LLM settings changes' })).toBeNull()
  })

  it('takes a setting back to the deployment when its override is unchecked', async () => {
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenCalledWith({ VLLM_ENABLE_THINKING: true }))
  })

  it('resets every override with the reset button', async () => {
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.click(screen.getByRole('button', { name: 'Reset all to the deployment\'s values' }))
    expect((await checkbox('VLLM_ENABLE_THINKING') as HTMLInputElement).checked).toBe(false)
    expect((await checkbox('LLM_TIMEOUT') as HTMLInputElement).checked).toBe(false)
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenCalledWith({}))
  })

  it('sends false and 0 as they are', async () => {
    renderEditor()
    fireEvent.click(await checkbox('LLM_TEMPERATURE'))
    fireEvent.change(await field('LLM_TEMPERATURE'), { target: { value: '0' } })
    fireEvent.change(await choice('VLLM_ENABLE_THINKING'), { target: { value: 'false' } })
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenCalledWith({ VLLM_ENABLE_THINKING: false, LLM_TEMPERATURE: 0 }))
  })

  it('closes the preview when the draft changes after it', async () => {
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    expect(await regionOf()).toHaveFocus()
    fireEvent.change(await field('LLM_TIMEOUT'), { target: { value: '200' } })
    expect(screen.queryByRole('region', { name: 'Preview of the LLM settings changes' })).toBeNull()
  })

  it('ignores an answer to a preview asked before the draft changed', async () => {
    let answerOld: (value: RestorePreview) => void = () => {}
    api.previewSettings.mockImplementation(() => new Promise<RestorePreview>(resolve => { answerOld = resolve }))
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenCalled())
    fireEvent.change(await field('LLM_TIMEOUT'), { target: { value: '200' } })
    await act(async () => answerOld(preview()))
    expect(screen.queryByRole('region', { name: 'Preview of the LLM settings changes' })).toBeNull()
  })

  it('does not save without a preview', async () => {
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull()
    expect(api.saveSettings).not.toHaveBeenCalled()
  })

  it('keeps Save off when the preview has nothing to change', async () => {
    api.previewSettings.mockResolvedValue(preview({ changes: [] }))
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    const region = await regionOf()
    expect(await within(region).findByText('Nothing would change: the active revision already holds these values.')).toBeTruthy()
    expect(within(region).getByRole('button', { name: 'Save' })).toBeDisabled()
  })
})

describe('SettingsEditor — fields (#1451)', () => {
  it('shows a setting without effect with the provider explanation, and its checkbox off', async () => {
    renderEditor()
    expect(await screen.findByText('No effect with the vllm provider. Used by: ollama.')).toBeTruthy()
    expect((await checkbox('OLLAMA_NUM_CTX')).hasAttribute('disabled')).toBe(true)
  })

  it('lets an overridden setting without effect be unchecked, and its field is disabled', async () => {
    api.fetchSettings.mockResolvedValue(answer([{ ...NUM_CTX, source: 'revision', value: 2048 }]))
    renderEditor()
    const box = await checkbox('OLLAMA_NUM_CTX')
    expect(box.hasAttribute('disabled')).toBe(false)
    expect((await field('OLLAMA_NUM_CTX') as HTMLInputElement).disabled).toBe(true)
    fireEvent.click(box)
    expect((await checkbox('OLLAMA_NUM_CTX')).hasAttribute('disabled')).toBe(true)
  })

  it('blocks the preview on an empty field and sends nothing', async () => {
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.change(await field('LLM_TIMEOUT'), { target: { value: '' } })
    expect(screen.getByText('Enter a number.')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Preview changes' })).toBeDisabled()
    expect(api.previewSettings).not.toHaveBeenCalled()
  })

  it('shows the refused fields of a save by name, and keeps Save off', async () => {
    api.saveSettings.mockRejectedValueOnce(new SettingsRefusedError(422, { LLM_TIMEOUT: 'above the bound of 600' }, null))
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.change(await field('LLM_TIMEOUT'), { target: { value: '9999' } })
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    const region = await regionOf()
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Save' })).toBeEnabled())
    fireEvent.click(within(region).getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('LLM_TIMEOUT: above the bound of 600')
    expect(screen.getAllByText(/above the bound of 600/).length).toBeGreaterThan(1)
    expect(within(await regionOf()).getByRole('button', { name: 'Save' })).toBeDisabled()
  })

  it('keeps the draft and reloads the settings when the active revision moved on (409)', async () => {
    api.saveSettings.mockRejectedValueOnce(new SettingsRefusedError(409, {}, 5))
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.change(await field('LLM_TIMEOUT'), { target: { value: '300' } })
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    const region = await regionOf()
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Save' })).toBeEnabled())
    const loads = api.fetchSettings.mock.calls.length
    fireEvent.click(within(region).getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'The active revision changed to 5 since the preview was made. Nothing was saved.',
    )
    expect(screen.queryByRole('region', { name: 'Preview of the LLM settings changes' })).toBeNull()
    await waitFor(() => expect(api.fetchSettings.mock.calls.length).toBeGreaterThan(loads))
    expect((await field('LLM_TIMEOUT') as HTMLInputElement).value).toBe('300')
    expect((await checkbox('LLM_TIMEOUT') as HTMLInputElement).checked).toBe(true)
    expect(api.saveSettings).toHaveBeenCalledTimes(1)
  })

  it('shows an alert when the settings cannot be loaded', async () => {
    api.fetchSettings.mockRejectedValue(new Error('500: boom'))
    renderEditor()
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load the LLM settings')
  })
})

describe('SettingsEditor — another administrator, and a save under way (#1451)', () => {
  it('does not undo a setting another administrator saved since: only the changed fields are in the draft', async () => {
    api.saveSettings.mockRejectedValueOnce(new SettingsRefusedError(409, {}, 4))
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.change(await field('LLM_TIMEOUT'), { target: { value: '300' } })
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await regionOf()
    // Revision 4 of the other administrator sets the temperature.
    api.fetchSettings.mockImplementation(async () => ({
      ...answer([TIMEOUT, { ...TEMPERATURE, value: 0.7, source: 'revision' }, THINKING, NUM_CTX]), revision: 4,
    }))
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('changed to 4')
    await waitFor(async () => expect(await checkbox('LLM_TEMPERATURE')).toBeChecked())
    expect(await field('LLM_TIMEOUT')).toHaveValue(300)
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenLastCalledWith(
      { LLM_TIMEOUT: 300, LLM_TEMPERATURE: 0.7, VLLM_ENABLE_THINKING: true }))
  })

  it('turns the fields off while a save is under way', async () => {
    let finish: (value: LlmSettingsAnswer) => void = () => undefined
    api.saveSettings.mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await regionOf()
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(async () => expect(await field('LLM_TIMEOUT')).toBeDisabled())
    await act(async () => finish(answer()))
    await waitFor(async () => expect(await checkbox('LLM_TIMEOUT')).toBeEnabled())
  })

  it('shows the refusal and no change when a value is refused', async () => {
    api.previewSettings.mockImplementation(async () => preview({ valid: false, errors: { LLM_TIMEOUT: 'is outside the range' } }))
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    const region = await regionOf()
    expect(region).toHaveTextContent('is outside the range')
    expect(within(region).queryByRole('table')).toBeNull()
    expect(within(region).getByRole('button', { name: 'Save' })).toBeDisabled()
  })

  it('shows the value in use in a field that is not overridden, not the deployment one it was computed from', async () => {
    api.fetchSettings.mockImplementation(async () => answer([{ ...TIMEOUT, value: 780, deployment_value: 360 }]))
    renderEditor()
    expect(await field('LLM_TIMEOUT')).toHaveValue(780)
  })

  it('refuses a preview made against a revision the page has not read, keeps the changes and reloads', async () => {
    api.previewSettings.mockResolvedValueOnce(preview({ revision: 4 }))
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.change(await field('LLM_TIMEOUT'), { target: { value: '300' } })
    api.fetchSettings.mockImplementation(async () => ({
      ...answer([TIMEOUT, { ...TEMPERATURE, value: 0.7, source: 'revision' }, THINKING, NUM_CTX]), revision: 4,
    }))
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('changed to 4')
    expect(screen.queryByRole('region', { name: 'Preview of the LLM settings changes' })).toBeNull()
    await waitFor(async () => expect(await checkbox('LLM_TEMPERATURE')).toBeChecked())
    api.previewSettings.mockResolvedValueOnce(preview({ revision: 4 }))
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await regionOf()
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({
      values: { LLM_TIMEOUT: 300, LLM_TEMPERATURE: 0.7, VLLM_ENABLE_THINKING: true }, expected_revision: 4, reason: '',
    }))
  })
})

describe('SettingsEditor — provider and model (#1450)', () => {
  it('sends the provider and its model together, and keeps them when another setting changes', async () => {
    api.fetchSettings.mockResolvedValue(withChoice())
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.change(await field('LLM_TIMEOUT'), { target: { value: '300' } })
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenCalledWith({
      VLLM_ENABLE_THINKING: true, LLM_TIMEOUT: 300, LLM_PROVIDER: 'vllm', VLLM_MODEL: 'served-model',
    }))
  })

  it('sends neither key of the choice once the override is unchecked', async () => {
    api.fetchSettings.mockResolvedValue(withChoice())
    renderEditor()
    fireEvent.click(await screen.findByRole('checkbox', { name: CHOICE_BOX }))
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenCalledWith({ VLLM_ENABLE_THINKING: true }))
  })

  it('allows the save of a change of provider alone, and saves the pair the preview showed', async () => {
    api.fetchSettings.mockResolvedValue(withChoice())
    api.previewSettings.mockResolvedValue(preview({
      changes: [],
      choice_change: {
        old: { provider: 'vllm', model: 'served-model', source: 'revision' },
        new: { provider: 'ollama', model: 'llama3', source: 'revision' },
      },
    }))
    renderEditor()
    // The worker's description is read first: the model of the provider chosen comes from it.
    await screen.findByText('Host: gpu.example (remote). Missing: VLLM_API_KEY.')
    fireEvent.change(await screen.findByRole('combobox', { name: 'Provider' }), { target: { value: 'ollama' } })
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenCalledWith({
      VLLM_ENABLE_THINKING: true, LLM_PROVIDER: 'ollama', OLLAMA_MODEL: 'llama3',
    }))
    const region = await regionOf()
    expect(within(region).getByText('Provider')).toBeTruthy()
    expect(region).toHaveTextContent('vllm (revision)')
    expect(region).toHaveTextContent('ollama (revision)')
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Save' })).toBeEnabled())
    fireEvent.click(within(region).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(api.saveSettings).toHaveBeenCalledWith({
      values: { VLLM_ENABLE_THINKING: true, LLM_PROVIDER: 'ollama', OLLAMA_MODEL: 'llama3' }, expected_revision: 3, reason: '',
    }))
  })

  it('shows the server\'s refusal of the provider and keeps Save off', async () => {
    api.fetchSettings.mockResolvedValue(withChoice())
    api.previewSettings.mockResolvedValue(preview({
      valid: false, changes: [], errors: { LLM_PROVIDER: 'run the inference test of this provider and model first' },
    }))
    renderEditor()
    fireEvent.click(await screen.findByRole('button', { name: 'Preview changes' }))
    const region = await regionOf()
    expect(within(region).getByRole('button', { name: 'Save' })).toBeDisabled()
    // Beside the provider field, and in the list of the preview.
    expect(screen.getAllByText(/run the inference test of this provider and model first/).length).toBeGreaterThan(1)
  })

  it('does not send back the refused pair: the deployment\'s values apply until a new choice is made', async () => {
    api.fetchSettings.mockResolvedValue(withChoice({ ...CHOICE, refused: true }))
    renderEditor()
    expect(await screen.findByText(/no longer allowed by this deployment/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenCalledWith({ VLLM_ENABLE_THINKING: true }))
  })

  it('takes the choice away with the reset of all the settings', async () => {
    api.fetchSettings.mockResolvedValue(withChoice())
    renderEditor()
    fireEvent.click(await screen.findByRole('button', { name: 'Reset all to the deployment\'s values' }))
    const box = await screen.findByRole('checkbox', { name: CHOICE_BOX })
    expect(box).not.toBeChecked()
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenCalledWith({}))
  })

  it('shows the choice that another administrator saved, when this page did not touch the choice', async () => {
    api.fetchSettings.mockResolvedValueOnce(withChoice())
    api.fetchSettings.mockResolvedValue({
      ...withChoice({ ...CHOICE, provider: 'ollama', model: 'llama3', source: 'revision' }), revision: 4,
    })
    api.saveSettings.mockRejectedValueOnce(new SettingsRefusedError(409, {}, 4))
    // The first preview is made against revision 3, the one this page read; the next one against revision 4.
    api.previewSettings.mockResolvedValueOnce(preview()).mockResolvedValue(preview({ revision: 4 }))
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.change(await field('LLM_TIMEOUT'), { target: { value: '300' } })
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    const region = await regionOf()
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Save' })).toBeEnabled())
    const loads = api.fetchSettings.mock.calls.length
    fireEvent.click(within(region).getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('changed to 4')
    await waitFor(() => expect(api.fetchSettings.mock.calls.length).toBeGreaterThan(loads))
    fireEvent.click(await screen.findByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenLastCalledWith({
      LLM_TIMEOUT: 300, VLLM_ENABLE_THINKING: true, LLM_PROVIDER: 'ollama', OLLAMA_MODEL: 'llama3',
    }))
  })

  it('reloads the diagnostic after a save, since it shows the provider and the model', async () => {
    api.fetchSettings.mockResolvedValue(withChoice())
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    const region = await regionOf()
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Save' })).toBeEnabled())
    const loads = client.fetchLlmDiagnostic.mock.calls.length
    fireEvent.click(within(region).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(client.fetchLlmDiagnostic.mock.calls.length).toBeGreaterThan(loads))
  })

  it('shows nothing about the provider when the server gives no choice (an older server)', async () => {
    renderEditor()
    expect(await checkbox('LLM_TIMEOUT')).toBeTruthy()
    expect(screen.queryByText('Provider and model')).toBeNull()
    expect(screen.queryByRole('checkbox', { name: CHOICE_BOX })).toBeNull()
  })

  it('shows two warnings of the same key, each with its own text', async () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    api.previewSettings.mockResolvedValue(preview({
      warnings: [
        { key: 'LLM_TIMEOUT', message: 'the budget is small' },
        { key: 'LLM_TIMEOUT', message: 'the timeout is short' },
      ],
    }))
    renderEditor()
    fireEvent.click(await checkbox('LLM_TIMEOUT'))
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    const region = await regionOf()
    expect(region).toHaveTextContent('LLM_TIMEOUT: the budget is small')
    expect(region).toHaveTextContent('LLM_TIMEOUT: the timeout is short')
    expect(consoleError.mock.calls.some(call => String(call[0]).includes('same key'))).toBe(false)
    consoleError.mockRestore()
  })
})

// The figures and the OCR language (#1452): their blocks, the values the preview gets, and what the preview shows.
const VISION_CHOICE: VisionChoice = {
  provider: 'vllm', model: 'vision-served', source: 'revision', deployment_provider: 'auto', deployment_model: null,
  allowed: ['ollama', 'vllm'], refused: false,
}
const OCR_LANG: OcrLangSetting = { value: 'eng', source: 'revision', deployment_value: 'auto' }
const VISION_TIMEOUT: LlmSetting = {
  key: 'VISION_TIMEOUT_S', value: 120, source: 'default', deployment_value: null, default: 120,
  bounds: { lo: 1, hi: 3600, integer: false }, unit: 's', kind: 'float', group: 'vision.limits',
  description: 'Seconds to wait for one figure.', providers: null, has_effect: true, applies: 'next_analysis',
}
const OCR_PAGES: LlmSetting = {
  key: 'OCR_MAX_PAGES', value: 500, source: 'default', deployment_value: null, default: 500,
  bounds: { lo: 0, hi: 100000, integer: true }, unit: 'pages', kind: 'int', group: 'ocr.limits',
  description: 'Pages read by OCR in one report; 0 is no limit.', providers: null, has_effect: true, applies: 'next_analysis',
}
const withFigures = (): LlmSettingsAnswer => ({
  ...answer([TIMEOUT, TEMPERATURE, THINKING, NUM_CTX, VISION_TIMEOUT, OCR_PAGES]),
  vision_choice: VISION_CHOICE, ocr_lang: OCR_LANG,
})
const FIGURES_BOX = 'Override the deployment\'s figures provider and model'
const figuresProvider = () => screen.findByRole('combobox', { name: 'Figures provider' })

describe('SettingsEditor — the figures and the OCR language (#1452)', () => {
  it('shows the figures and the OCR blocks apart from the list, with their limits in them', async () => {
    api.fetchSettings.mockResolvedValue(withFigures())
    renderEditor()
    expect(await screen.findByRole('heading', { name: 'Figures' })).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'OCR' })).toBeTruthy()
    expect(screen.getByText('Now: vllm, vision-served (revision)')).toBeTruthy()
    expect(screen.getByText('Now: eng (revision)')).toBeTruthy()
    expect(await field('VISION_TIMEOUT_S')).toHaveValue(120)
    expect(await field('OCR_MAX_PAGES')).toHaveValue(500)
    expect(screen.queryByRole('heading', { name: 'vision.limits' })).toBeNull()
  })

  it('sends the figures and the OCR language with the preview, as the form holds them', async () => {
    api.fetchSettings.mockResolvedValue(withFigures())
    renderEditor()
    fireEvent.click(await screen.findByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenCalledWith({
      VLLM_ENABLE_THINKING: true, VISION_PROVIDER: 'vllm', VISION_MODEL: 'vision-served', OCR_LANG: 'eng',
    }))
  })

  it('sends auto with its model, and none alone, and no figure name once the override is unchecked', async () => {
    api.fetchSettings.mockResolvedValue(withFigures())
    renderEditor()
    fireEvent.change(await figuresProvider(), { target: { value: 'auto' } })
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenLastCalledWith({
      VLLM_ENABLE_THINKING: true, VISION_PROVIDER: 'auto', VISION_MODEL: 'vision-served', OCR_LANG: 'eng',
    }))
    fireEvent.change(await figuresProvider(), { target: { value: 'none' } })
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenLastCalledWith({
      VLLM_ENABLE_THINKING: true, VISION_PROVIDER: 'none', OCR_LANG: 'eng',
    }))
    fireEvent.click(screen.getByRole('checkbox', { name: FIGURES_BOX }))
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenLastCalledWith({ VLLM_ENABLE_THINKING: true, OCR_LANG: 'eng' }))
  })

  it('shows where the figures go and the OCR language change in the preview, and allows the save', async () => {
    api.fetchSettings.mockResolvedValue(withFigures())
    api.previewSettings.mockResolvedValue(preview({
      changes: [],
      vision_choice_change: {
        old: { provider: 'auto', model: null, source: 'deployment', figures_provider: 'ollama', figures_model: 'llama3' },
        new: { provider: 'vllm', model: 'vision-served', source: 'revision', figures_provider: 'vllm', figures_model: 'vision-served' },
      },
      ocr_lang_change: { old: 'auto', new: 'eng' },
    }))
    renderEditor()
    fireEvent.click(await screen.findByRole('button', { name: 'Preview changes' }))
    const region = await regionOf()
    expect(within(region).getByText('Figures provider')).toBeTruthy()
    expect(region).toHaveTextContent('auto (deployment)')
    expect(region).toHaveTextContent('vllm / vision-served (revision)')
    expect(within(region).getByText('Figures are sent to')).toBeTruthy()
    expect(region).toHaveTextContent('ollama / llama3')
    expect(within(region).getByText('OCR language')).toBeTruthy()
    expect(region).toHaveTextContent('auto')
    expect(region).toHaveTextContent('eng')
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Save' })).toBeEnabled())
  })

  it('shows a refusal of a figures name beside its field, and keeps Save off', async () => {
    api.fetchSettings.mockResolvedValue(withFigures())
    api.previewSettings.mockResolvedValue(preview({ valid: false, changes: [], errors: { VISION_MODEL: 'is not served here' } }))
    renderEditor()
    fireEvent.click(await screen.findByRole('button', { name: 'Preview changes' }))
    const region = await regionOf()
    expect(await screen.findByRole('combobox', { name: 'Figures model' })).toHaveAttribute('aria-invalid', 'true')
    expect(screen.getAllByText(/is not served here/).length).toBeGreaterThan(1)
    expect(within(region).getByRole('button', { name: 'Save' })).toBeDisabled()
  })

  it('makes the figures\' test ask for the text pair and the figures\' pair together', async () => {
    client.requestInferenceTest.mockResolvedValue({ request_id: 'r1', requested_at: '2026-12-23T10:00:00+00:00' })
    api.fetchSettings.mockResolvedValue({ ...withFigures(), choice: CHOICE })
    renderEditor()
    fireEvent.click(await screen.findByRole('button', { name: 'Test this provider and model' }))
    await waitFor(() => expect(client.requestInferenceTest).toHaveBeenCalledWith(
      { provider: 'vllm', model: 'served-model' }, { provider: 'vllm', model: 'vision-served' }))
  })

  it('shows neither block for an older server, which sends no figures and no OCR language', async () => {
    renderEditor()
    expect(await checkbox('LLM_TIMEOUT')).toBeTruthy()
    expect(screen.queryByRole('heading', { name: 'Figures' })).toBeNull()
    expect(screen.queryByRole('heading', { name: 'OCR' })).toBeNull()
  })

  it('keeps the figures block usable when the diagnostic cannot be read', async () => {
    client.fetchLlmDiagnostic.mockRejectedValue(new Error('500: boom'))
    api.fetchSettings.mockResolvedValue(withFigures())
    renderEditor()
    expect(await screen.findByRole('heading', { name: 'Figures' })).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Preview changes' }))
    await waitFor(() => expect(api.previewSettings).toHaveBeenCalled())
  })
})
