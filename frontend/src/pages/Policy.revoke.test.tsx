import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { MemoryRouter } from 'react-router-dom'
import Policy from './Policy'

// #1098.3 — the policy download's object URL must be revoked in a finally, so a
// save click that throws (a browser refusing the download, say) does not leak it.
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
  api.putRelationshipPolicy.mockReset()
  URL.createObjectURL = vi.fn(() => 'blob:policy')
  URL.revokeObjectURL = vi.fn()
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('Policy page — the download URL is revoked even when the click throws (#1098.3)', () => {
  it('revokes the object URL in a finally when a.click() throws', async () => {
    // React rethrows an event-handler error to the window; swallow it here — the
    // component's finally is what this test is about, not the global handler.
    const swallow = (e: ErrorEvent) => e.preventDefault()
    window.addEventListener('error', swallow)
    try {
      vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => { throw new Error('save failed') })
      renderPolicy()
      fireEvent.click(await screen.findByRole('button', { name: /Import \/ Export/ }))
      try { fireEvent.click(screen.getByRole('button', { name: /Download/ })) } catch { /* the mocked click throws */ }
      await new Promise(r => setTimeout(r, 200))          // the deferred revocation
      expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:policy')
      expect(document.querySelectorAll('a[download]')).toHaveLength(0)
    } finally {
      window.removeEventListener('error', swallow)
    }
  })

  it('revokes the object URL after a normal click too', async () => {
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    renderPolicy()
    fireEvent.click(await screen.findByRole('button', { name: /Import \/ Export/ }))
    try { fireEvent.click(screen.getByRole('button', { name: /Download/ })) } catch { /* the mocked click throws */ }
    expect(click).toHaveBeenCalledTimes(1)
    await waitFor(() => expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:policy'))
  })
})
