// Issue #1675 — useDebouncedFinalize: StrictMode's simulated unmount aborted the poll
// controller for good, so the next rebuild's wait rejected at once and was read as a
// current bundle (pending cleared, the stale bundle shown as current).
// renderHook does not run the StrictMode effect cycle here, so the page is mounted
// with createRoot, which does.

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { StrictMode, act } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { FINALIZE_DEBOUNCE_MS, useDebouncedFinalize } from '../stix/useDebouncedFinalize'

const api = vi.hoisted(() => ({ finalizeJobQuick: vi.fn(), waitForBundleCurrent: vi.fn() }))
vi.mock('../api/client', () => ({
  finalizeJobQuick: api.finalizeJobQuick,
  waitForBundleCurrent: api.waitForBundleCurrent,
  BundleRefusedError: class extends Error {},
}))

type Hook = ReturnType<typeof useDebouncedFinalize>
let latest: Hook

function Probe() {
  latest = useDebouncedFinalize('job-1')
  return null
}

let root: Root | null = null

beforeEach(() => {
  vi.useFakeTimers()
  ;(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true
  api.finalizeJobQuick.mockReset().mockResolvedValue(undefined)
  // A poll on an aborted signal rejects at once, as the real one does.
  api.waitForBundleCurrent.mockReset().mockImplementation(
    (_id: string, opts: { signal: AbortSignal }) =>
      opts.signal.aborted ? Promise.reject(new Error('aborted')) : Promise.resolve(false),
  )
})
afterEach(() => {
  act(() => { root?.unmount() })
  root = null
  vi.useRealTimers()
})

describe('#1675 useDebouncedFinalize under StrictMode', () => {
  it('polls with a live signal, so a bundle that is not current stays pending', async () => {
    // Dev mode runs the mount effects twice: mount, simulated unmount, mount.
    root = createRoot(document.createElement('div'))
    await act(async () => {
      root!.render(
        <StrictMode>
          <QueryClientProvider client={new QueryClient()}>
            <Probe />
          </QueryClientProvider>
        </StrictMode>,
      )
    })
    act(() => latest.markDirty())
    await act(async () => { vi.advanceTimersByTime(FINALIZE_DEBOUNCE_MS) })
    await act(async () => { await Promise.resolve(); await Promise.resolve(); await Promise.resolve() })

    expect(api.waitForBundleCurrent).toHaveBeenCalled()
    const signal = api.waitForBundleCurrent.mock.calls[0][1].signal as AbortSignal
    expect(signal.aborted).toBe(false)
    expect(latest.pending).toBe(true)
    expect(latest.failed).toBe(true)
  })

  it('does not start polling when the page was left during the rebuild request (#1231)', async () => {
    let answer = () => {}
    api.finalizeJobQuick.mockReturnValue(new Promise<void>(resolve => { answer = resolve }))
    root = createRoot(document.createElement('div'))
    await act(async () => {
      root!.render(<QueryClientProvider client={new QueryClient()}><Probe /></QueryClientProvider>)
    })
    act(() => latest.markDirty())
    await act(async () => { vi.advanceTimersByTime(FINALIZE_DEBOUNCE_MS) })
    act(() => { root!.unmount() })
    root = null
    await act(async () => { answer(); await Promise.resolve(); await Promise.resolve() })

    for (const [, opts] of api.waitForBundleCurrent.mock.calls) expect(opts.signal.aborted).toBe(true)
  })
})
