import { beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import SettingsHistory from './SettingsHistory'
import {
  RestoreRefusedError, type RestorePreview, type RevisionComparison, type RevisionItem, type RevisionPage,
} from '../../api/llmSettings'

const api = vi.hoisted(() => ({
  fetchRevisions: vi.fn(),
  fetchComparison: vi.fn(),
  previewRestore: vi.fn(),
  restoreRevision: vi.fn(),
}))
vi.mock('../../api/llmSettings', async (orig) => ({ ...(await orig<object>()), ...api }))

const REV3: RevisionItem = {
  revision: 3, created_at: '2026-12-20T10:00:00+00:00', author: 'alice', reason: 'raise the timeout',
  changes: [{ key: 'LLM_TIMEOUT', old_value: 300, new_value: 600, unit: 's', administrable: true }],
}
const REV2: RevisionItem = {
  revision: 2, created_at: '2026-12-19T10:00:00+00:00', author: null, reason: '',
  changes: [
    { key: 'LLM_TEMPERATURE', old_value: null, new_value: 0, unit: '', administrable: true },
    { key: 'VLLM_ENABLE_THINKING', old_value: true, new_value: false, unit: '', administrable: true },
  ],
}
const REV1: RevisionItem = {
  revision: 1, created_at: '2026-12-18T10:00:00+00:00', author: 'bob', reason: 'first',
  changes: [{ key: 'LLM_SEED', old_value: null, new_value: 13, unit: '', administrable: true }],
}

const FIRST_PAGE: RevisionPage = { active: 3, revisions: [REV3, REV2], next_before: 2 }
const SECOND_PAGE: RevisionPage = { active: 3, revisions: [REV1], next_before: null }

const COMPARISON: RevisionComparison = {
  from_revision: 2, to_revision: 3,
  changes: [{ key: 'LLM_TEMPERATURE', old_value: null, new_value: 0, unit: '', administrable: true }],
}

const preview = (over: Partial<RestorePreview> = {}): RestorePreview => ({
  revision: 3, valid: true, errors: {},
  changes: [{
    key: 'LLM_TIMEOUT', old_value: 600, old_source: 'revision', new_value: 300, new_source: 'revision',
    unit: 's', applies: 'next_analysis',
  }],
  warnings: [],
  provider: { name: 'vllm', state: 'ok', detail: 'the model is listed' },
  ...over,
})

function renderHistory() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <SettingsHistory />
    </QueryClientProvider>,
  )
}

const restoreButton = (revision: number) => screen.findByRole('button', { name: `Restore revision ${revision}` })
const regionOf = (revision: number) => screen.findByRole('region', { name: `Restore revision ${revision}` })

beforeEach(() => {
  api.fetchRevisions.mockReset().mockImplementation(async (before?: number) => (before === undefined ? FIRST_PAGE : SECOND_PAGE))
  api.fetchComparison.mockReset().mockResolvedValue(COMPARISON)
  api.previewRestore.mockReset().mockImplementation(async () => preview({ revision: 3 }))
  api.restoreRevision.mockReset().mockResolvedValue({ revision: 4 })
})

describe('SettingsHistory — list (#1449)', () => {
  it('lists the revisions newest first, marks the active one and shows the changes', async () => {
    renderHistory()
    const table = await screen.findByRole('table', { name: 'Settings revisions' })
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows[0]).toHaveTextContent('3 active')
    expect(rows[0]).toHaveTextContent('alice')
    expect(rows[0]).toHaveTextContent('LLM_TIMEOUT: 300 s → 600 s')
    expect(rows[1]).toHaveTextContent('2')
    expect(rows[1]).not.toHaveTextContent('active')
    expect(rows[1]).toHaveTextContent('LLM_TEMPERATURE: deployment\'s value → 0')
    expect(rows[1]).toHaveTextContent('VLLM_ENABLE_THINKING: true → false')
    expect(within(table).queryByRole('button', { name: 'Restore revision 3' })).toBeNull()
    expect(await restoreButton(2)).toBeTruthy()
  })

  it('shows a dash for an author who is unknown', async () => {
    renderHistory()
    const table = await screen.findByRole('table', { name: 'Settings revisions' })
    const row = (await restoreButton(2)).closest('tr')!
    expect(within(row).getAllByRole('cell')[2]).toHaveTextContent('—')
    expect(within(table).getByText('alice')).toBeTruthy()
  })

  it('loads the next page from the cursor and lists its revisions', async () => {
    renderHistory()
    fireEvent.click(await screen.findByRole('button', { name: 'Load older' }))
    expect(api.fetchRevisions).toHaveBeenCalledWith(2)
    expect(await restoreButton(1)).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Load older' })).toBeNull()
  })

  it('says that no change has been saved when the history is empty', async () => {
    api.fetchRevisions.mockResolvedValue({ active: null, revisions: [], next_before: null })
    renderHistory()
    expect(await screen.findByText('No change has been saved yet: analyses use the deployment\'s values.')).toBeTruthy()
    expect(screen.queryByRole('table', { name: 'Settings revisions' })).toBeNull()
  })

  it('shows an alert when the history cannot be loaded, without throwing', async () => {
    api.fetchRevisions.mockRejectedValue(new Error('500: boom'))
    renderHistory()
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load the settings history')
  })
})

describe('SettingsHistory — comparison (#1449)', () => {
  it('compares the newer revision with the one before it by default', async () => {
    renderHistory()
    await screen.findByRole('table', { name: 'Settings revisions' })
    await waitFor(() => expect(api.fetchComparison).toHaveBeenCalledWith(2, 3))
  })

  it('compares with revision 0, the state before any revision, and in the other direction', async () => {
    renderHistory()
    await screen.findByRole('table', { name: 'Settings revisions' })
    fireEvent.change(screen.getByRole('combobox', { name: 'From' }), { target: { value: '0' } })
    await waitFor(() => expect(api.fetchComparison).toHaveBeenLastCalledWith(0, 3))
    fireEvent.change(screen.getByRole('combobox', { name: 'From' }), { target: { value: '3' } })
    fireEvent.change(screen.getByRole('combobox', { name: 'To' }), { target: { value: '2' } })
    await waitFor(() => expect(api.fetchComparison).toHaveBeenLastCalledWith(3, 2))
  })

  it('does not take the deployment for a previous revision that is not loaded yet', async () => {
    renderHistory()
    await screen.findByRole('table', { name: 'Settings revisions' })
    api.fetchComparison.mockClear()
    fireEvent.change(screen.getByRole('combobox', { name: 'To' }), { target: { value: '2' } })
    expect(await screen.findByRole('option', { name: 'Choose, or load older' })).toBeTruthy()
    expect(api.fetchComparison).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Load older' }))
    await waitFor(() => expect(api.fetchComparison).toHaveBeenLastCalledWith(1, 2))
  })

  it('shows the deployment\'s value for a null override and the differences in a table', async () => {
    renderHistory()
    const table = await screen.findByRole('table', { name: 'Differences between the two revisions' })
    expect(within(table).getByText('LLM_TEMPERATURE')).toBeTruthy()
    expect(within(table).getByText('deployment\'s value')).toBeTruthy()
    expect(within(table).getByText('0')).toBeTruthy()
  })

  it('shows an alert when a revision of the comparison does not exist', async () => {
    api.fetchComparison.mockRejectedValue(new Error('404: no revision has this number'))
    renderHistory()
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not compare the revisions')
  })
})

describe('SettingsHistory — restore preview (#1449)', () => {
  it('opens the preview of a revision with its changes and an enabled Restore', async () => {
    renderHistory()
    fireEvent.click(await restoreButton(2))
    expect(api.previewRestore).toHaveBeenCalledWith(2, [])
    const region = await regionOf(2)
    expect(await within(region).findByText('LLM_TIMEOUT')).toBeTruthy()
    expect(within(region).getByText('next analysis')).toBeTruthy()
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Restore' })).toBeEnabled())
  })

  it('disables Restore when nothing would change', async () => {
    api.previewRestore.mockResolvedValue(preview({ changes: [] }))
    renderHistory()
    fireEvent.click(await restoreButton(2))
    const region = await regionOf(2)
    expect(await within(region).findByText('Nothing would change: the active revision already holds these values.')).toBeTruthy()
    expect(within(region).getByRole('button', { name: 'Restore' })).toBeDisabled()
  })

  it('says a failed provider does not block the restore', async () => {
    api.previewRestore.mockResolvedValue(preview({ provider: { name: 'vllm', state: 'failed', detail: 'unreachable' } }))
    renderHistory()
    fireEvent.click(await restoreButton(2))
    const region = await regionOf(2)
    expect(await within(region).findByText(/The restore is still possible/)).toBeTruthy()
    expect(within(region).getByRole('button', { name: 'Restore' })).toBeEnabled()
  })
})

describe('SettingsHistory — refused field (#1449)', () => {
  beforeEach(() => {
    api.previewRestore.mockImplementation(async (revision: number, leaveOut: string[]) => (
      leaveOut.includes('LLM_TIMEOUT')
        ? preview({ errors: {} })
        : preview({ valid: false, changes: [], errors: { LLM_TIMEOUT: 'above the bound of 3600' } })
    ))
  })

  it('blocks the restore, leaves the field out, then takes it back', async () => {
    renderHistory()
    fireEvent.click(await restoreButton(2))
    const region = await regionOf(2)
    expect(await within(region).findByText(/above the bound of 3600/)).toBeTruthy()
    expect(within(region).getByRole('button', { name: 'Restore' })).toBeDisabled()

    fireEvent.click(within(region).getByRole('button', { name: 'Leave out LLM_TIMEOUT' }))
    await waitFor(() => expect(api.previewRestore).toHaveBeenLastCalledWith(2, ['LLM_TIMEOUT']))
    expect(await within(region).findByRole('button', { name: 'Put back LLM_TIMEOUT' })).toBeTruthy()
    await waitFor(() => expect(within(region).queryByText(/above the bound of 3600/)).toBeNull())
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Restore' })).toBeEnabled())

    fireEvent.click(within(region).getByRole('button', { name: 'Put back LLM_TIMEOUT' }))
    await waitFor(() => expect(api.previewRestore).toHaveBeenLastCalledWith(2, []))
    expect(await within(region).findByText(/above the bound of 3600/)).toBeTruthy()
  })
})

describe('SettingsHistory — restore (#1449)', () => {
  it('sends the revision the preview showed, the reason and the names left out, then reloads', async () => {
    renderHistory()
    await screen.findByRole('table', { name: 'Settings revisions' })
    const listCalls = api.fetchRevisions.mock.calls.length
    fireEvent.click(await restoreButton(2))
    const region = await regionOf(2)
    fireEvent.change(await within(region).findByLabelText(/Reason/), { target: { value: '  why  ' } })
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Restore' })).toBeEnabled())
    fireEvent.click(within(region).getByRole('button', { name: 'Restore' }))
    await waitFor(() => expect(api.restoreRevision).toHaveBeenCalledWith(2, {
      expected_revision: 3, reason: 'why', leave_out: [],
    }))
    expect(await screen.findByRole('status')).toHaveTextContent('Revision 4 now holds the values of revision 2.')
    expect(screen.queryByRole('region', { name: 'Restore revision 2' })).toBeNull()
    await waitFor(() => expect(api.fetchRevisions.mock.calls.length).toBeGreaterThan(listCalls))
  })

  it('disables Restore while the restore is sent', async () => {
    api.restoreRevision.mockReturnValue(new Promise(() => {}))
    renderHistory()
    fireEvent.click(await restoreButton(2))
    const region = await regionOf(2)
    fireEvent.click(within(region).getByRole('button', { name: 'Restore' }))
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Restore' })).toBeDisabled())
  })

  it('closes the preview and says so when the active revision moved on (409), without retrying', async () => {
    api.restoreRevision.mockRejectedValueOnce(new RestoreRefusedError(409, {}, 5))
    renderHistory()
    fireEvent.click(await restoreButton(2))
    const region = await regionOf(2)
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Restore' })).toBeEnabled())
    fireEvent.click(within(region).getByRole('button', { name: 'Restore' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('changed to 5')
    expect(screen.queryByRole('region', { name: 'Restore revision 2' })).toBeNull()
    expect(api.restoreRevision).toHaveBeenCalledTimes(1)
  })

  it('keeps the preview open and names the reason when the server refuses it (422)', async () => {
    api.restoreRevision.mockRejectedValueOnce(new RestoreRefusedError(422, { reason: 'the reason is too long' }, null))
    renderHistory()
    fireEvent.click(await restoreButton(2))
    const region = await regionOf(2)
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Restore' })).toBeEnabled())
    fireEvent.click(within(region).getByRole('button', { name: 'Restore' }))
    expect(await within(region).findByRole('alert')).toHaveTextContent('reason: the reason is too long')
    expect(api.restoreRevision).toHaveBeenCalledTimes(1)
  })
})

describe('SettingsHistory — late answers (#1449)', () => {
  it('never shows the preview of a revision the administrator closed or left', async () => {
    let answerTwo: (value: RestorePreview) => void = () => {}
    api.previewRestore.mockImplementation((revision: number) => (
      revision === 2
        ? new Promise<RestorePreview>(resolve => { answerTwo = resolve })
        : Promise.resolve(preview({ revision: 3, changes: [{ key: 'LLM_SEED', old_value: null, old_source: 'deployment', new_value: 13, new_source: 'revision', unit: '', applies: 'next_analysis' }] }))
    ))
    renderHistory()
    fireEvent.click(await restoreButton(2))
    fireEvent.click(await screen.findByRole('button', { name: 'Load older' }))
    fireEvent.click(await restoreButton(1))
    const region = await regionOf(1)
    expect(await within(region).findByText('LLM_SEED')).toBeTruthy()

    await act(async () => answerTwo(preview({ revision: 3 })))
    expect(within(await regionOf(1)).queryByText('LLM_TIMEOUT')).toBeNull()
    expect(screen.queryByRole('region', { name: 'Restore revision 2' })).toBeNull()
  })
})

describe('SettingsHistory — provider and model (#1450)', () => {
  it('shows a change of provider and model in the restore preview, with their sources, and enables Restore', async () => {
    api.previewRestore.mockResolvedValue(preview({
      changes: [],
      choice_change: {
        old: { provider: 'vllm', model: 'served-model', source: 'revision' },
        new: { provider: 'ollama', model: 'llama3', source: 'deployment' },
      },
    }))
    renderHistory()
    fireEvent.click(await restoreButton(2))
    const region = await regionOf(2)
    expect(await within(region).findByText('Provider')).toBeTruthy()
    expect(within(region).getByText('Model')).toBeTruthy()
    expect(region).toHaveTextContent('ollama (deployment)')
    expect(region).toHaveTextContent('llama3 (deployment)')
    expect(within(region).queryByText(/Nothing would change/)).toBeNull()
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Restore' })).toBeEnabled())
  })

  it('leaves out the refused provider by its name: the server leaves its model out with it', async () => {
    api.previewRestore.mockImplementation(async (_revision: number, leaveOut: string[]) => (
      leaveOut.includes('LLM_PROVIDER')
        ? preview({ errors: {} })
        : preview({ valid: false, changes: [], errors: { LLM_PROVIDER: 'the provider is not allowed' } })
    ))
    renderHistory()
    fireEvent.click(await restoreButton(2))
    const region = await regionOf(2)
    fireEvent.click(await within(region).findByRole('button', { name: 'Leave out LLM_PROVIDER' }))
    await waitFor(() => expect(api.previewRestore).toHaveBeenLastCalledWith(2, ['LLM_PROVIDER']))
  })

  it('shows two warnings of the same key, each with its own text', async () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    api.previewRestore.mockResolvedValue(preview({
      warnings: [
        { key: 'LLM_TIMEOUT', message: 'the budget is small' },
        { key: 'LLM_TIMEOUT', message: 'the timeout is short' },
      ],
    }))
    renderHistory()
    fireEvent.click(await restoreButton(2))
    const region = await regionOf(2)
    expect(await within(region).findByText(/the budget is small/)).toBeTruthy()
    expect(within(region).getByText(/the timeout is short/)).toBeTruthy()
    expect(consoleError.mock.calls.some(call => String(call[0]).includes('same key'))).toBe(false)
    consoleError.mockRestore()
  })
})

describe('SettingsHistory — focus (#1449)', () => {
  it('moves the focus to the preview, which opens below the table', async () => {
    renderHistory()
    fireEvent.click(await restoreButton(2))
    expect(await regionOf(2)).toHaveFocus()
  })
})

describe('SettingsHistory — figures and OCR language (#1452)', () => {
  const FIGURES: RevisionItem = {
    revision: 3, created_at: '2026-12-20T10:00:00+00:00', author: 'alice', reason: 'read the figures with vLLM',
    changes: [
      { key: 'VISION_PROVIDER', old_value: 'auto', new_value: 'vllm', unit: '', administrable: true },
      { key: 'OCR_LANG', old_value: null, new_value: 'eng', unit: '', administrable: true },
    ],
  }

  it('names the figures\' provider and the OCR language in words in the history and the comparison', async () => {
    api.fetchRevisions.mockResolvedValue({ active: 3, revisions: [FIGURES], next_before: null })
    api.fetchComparison.mockResolvedValue({
      from_revision: 2, to_revision: 3,
      changes: [{ key: 'OCR_LANG', old_value: null, new_value: 'eng', unit: '', administrable: true }],
    })
    renderHistory()
    expect((await screen.findAllByText('Figures provider')).length).toBeGreaterThan(0)
    expect((await screen.findAllByText('OCR language')).length).toBeGreaterThan(0)
    expect(screen.queryByText('VISION_PROVIDER')).toBeNull()
    expect(screen.queryByText('OCR_LANG')).toBeNull()
  })

  it('shows the figures\' and the OCR changes in the restore preview, and enables Restore', async () => {
    api.previewRestore.mockResolvedValue(preview({
      changes: [],
      vision_choice_change: {
        old: { provider: 'auto', model: null, source: 'deployment', figures_provider: 'ollama', figures_model: 'llama3' },
        new: { provider: 'vllm', model: 'vision-served', source: 'revision', figures_provider: 'vllm', figures_model: 'vision-served' },
      },
      ocr_lang_change: { old: 'auto', new: 'eng' },
    }))
    renderHistory()
    fireEvent.click(await restoreButton(2))
    const region = await regionOf(2)
    expect(await within(region).findByText('Figures provider')).toBeTruthy()
    expect(within(region).getByText('Figures are sent to')).toBeTruthy()
    expect(within(region).getByText('OCR language')).toBeTruthy()
    expect(region).toHaveTextContent('vllm / vision-served (revision)')
    expect(region).toHaveTextContent('ollama / llama3')
    expect(within(region).queryByText(/Nothing would change/)).toBeNull()
    await waitFor(() => expect(within(region).getByRole('button', { name: 'Restore' })).toBeEnabled())
  })
})
