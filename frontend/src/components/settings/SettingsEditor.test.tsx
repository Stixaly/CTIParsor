import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import SettingsEditor from './SettingsEditor'
import {
  SettingsRefusedError, type LlmSetting, type LlmSettingsAnswer, type RestorePreview,
} from '../../api/llmSettings'

const api = vi.hoisted(() => ({
  fetchSettings: vi.fn(),
  previewSettings: vi.fn(),
  saveSettings: vi.fn(),
}))
vi.mock('../../api/llmSettings', async (orig) => ({ ...(await orig<object>()), ...api }))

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
