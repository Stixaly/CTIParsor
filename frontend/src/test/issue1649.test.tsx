// Issue #1649 — Settings: "Remove" on a corpus deleted it on one click, and a second
// click while the DELETE was in flight sent it again and showed a false 404.

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import Settings from '../pages/Settings'

const api = vi.hoisted(() => ({
  fetchCorpora: vi.fn(),
  fetchFormats: vi.fn(),
  removeCorpus: vi.fn(),
}))

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  ...api,
}))

// The editor and the history have their own requests; they are not under test here.
vi.mock('../components/settings/SettingsEditor', () => ({ default: () => null }))
vi.mock('../components/settings/SettingsHistory', () => ({ default: () => null }))

const CORPUS = {
  name: 'corpus-a', adapter: 'sigma', git: 'https://example.invalid/rules.git', license: 'MIT',
  enabled: true, rules: 3, adapter_available: true, private: false,
}

function renderSettings() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={client}>
      <Settings />
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  api.fetchCorpora.mockResolvedValue({ corpora: [CORPUS] })
  api.fetchFormats.mockResolvedValue({ formats: [] })
  api.removeCorpus.mockReset()
})

describe('#1649 Settings — Remove a corpus', () => {
  it('asks first, and removes nothing when the administrator cancels', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    renderSettings()
    fireEvent.click(await screen.findByRole('button', { name: 'Remove' }))

    expect(confirm).toHaveBeenCalledWith('Remove the corpus corpus-a from the configuration?')
    expect(api.removeCorpus).not.toHaveBeenCalled()
    confirm.mockRestore()
  })

  it('sends one DELETE when clicked twice while the removal is in flight', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
    api.removeCorpus.mockReturnValue(new Promise(() => {}))
    renderSettings()
    const button = await screen.findByRole('button', { name: 'Remove' })
    fireEvent.click(button)
    fireEvent.click(button)

    await waitFor(() => expect(button).toBeDisabled())
    expect(api.removeCorpus).toHaveBeenCalledTimes(1)
    expect(api.removeCorpus).toHaveBeenCalledWith('corpus-a')
    confirm.mockRestore()
  })

  it('keeps the first corpus locked while another one is removed', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
    api.fetchCorpora.mockResolvedValue({ corpora: [CORPUS, { ...CORPUS, name: 'corpus-b' }] })
    api.removeCorpus.mockReturnValue(new Promise(() => {}))
    renderSettings()
    const [a, b] = await screen.findAllByRole('button', { name: 'Remove' })
    fireEvent.click(a)
    fireEvent.click(b)

    await waitFor(() => expect(api.removeCorpus).toHaveBeenCalledTimes(2))
    expect(a).toBeDisabled()
    confirm.mockRestore()
  })
})
