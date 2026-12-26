// Issue #1655 — Policy "Reset" replaced the whole stored policy with the default
// model on one click, with no confirmation.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import Policy from '../pages/Policy'

const api = vi.hoisted(() => ({
  getRelationshipPolicy: vi.fn(),
  putRelationshipPolicy: vi.fn(),
  getPolicyLastRun: vi.fn(),
}))
vi.mock('../api/client', async (orig) => ({ ...(await orig<object>()), ...api }))

const STORED = {
  version: 1, global: 'enforce', rules: [], pin_budget_mode: 'fair-share',
  pin_evidence: { mode: 'cooccurrence', window: 3 }, completion: { alias: true },
}

function renderPolicy() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter><Policy /></MemoryRouter>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  api.getRelationshipPolicy.mockReset().mockResolvedValue(STORED)
  api.getPolicyLastRun.mockReset().mockResolvedValue({ available: false })
  api.putRelationshipPolicy.mockReset().mockResolvedValue(undefined)
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('#1655 Policy — Reset asks before replacing the stored policy', () => {
  it('saves nothing when the administrator cancels', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    renderPolicy()
    await waitFor(() => expect(api.getRelationshipPolicy).toHaveBeenCalled())
    await act(async () => { await Promise.resolve() })
    const reset = await screen.findByRole('button', { name: 'Reset' })
    await waitFor(() => expect(reset).toBeEnabled())
    fireEvent.click(reset)

    expect(confirm).toHaveBeenCalledWith('Replace the whole policy with the default model? Your custom rules will be lost.')
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 50)) })
    expect(api.putRelationshipPolicy).not.toHaveBeenCalled()
  })

  it('saves the default model when the administrator confirms', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    renderPolicy()
    await waitFor(() => expect(api.getRelationshipPolicy).toHaveBeenCalled())
    await act(async () => { await Promise.resolve() })
    const reset = await screen.findByRole('button', { name: 'Reset' })
    await waitFor(() => expect(reset).toBeEnabled())
    fireEvent.click(reset)

    await waitFor(() => expect(api.putRelationshipPolicy).toHaveBeenCalledTimes(1))
    expect(api.putRelationshipPolicy.mock.calls[0][0].global).toBe('enforce')
  })
})
