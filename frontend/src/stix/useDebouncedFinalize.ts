/**
 * Rebuild the stored bundle a few seconds after the last review edit.
 *
 * The Graph page edits relationship rows but never rebuilt the bundle, so its
 * bundle view and its Download button served a bundle that ignored the edits
 * (ADR-0061).  Same debounce and quick finalize as the Review page's
 * auto-finalize; `flush()` runs a pending rebuild now (before a download).
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { BundleRefusedError, finalizeJobQuick, waitForBundleCurrent } from '../api/client'

export const FINALIZE_DEBOUNCE_MS = 4000

/** #1256: what a finished rebuild attempt means for the page's state.
 *  `bundleCurrent=false` means waitForBundleCurrent timed out or its status poll
 *  failed — the worker may not have published the bundle, so the stored bundle can
 *  still be the old one: `pending` stays true and the failure is flagged.  A
 *  current bundle only clears `pending` when no edit landed during the rebuild
 *  (#809); such an edit is still pending but is not a failure. */
export function rebuildOutcome(
  bundleCurrent: boolean, editsNow: number, seq: number,
): { pending: boolean; failed: boolean } {
  return { pending: !(bundleCurrent && editsNow === seq), failed: !bundleCurrent }
}

export function useDebouncedFinalize(jobId: string | undefined) {
  const qc = useQueryClient()
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null)
  /** One AbortController per job (#1231): a rebuild's /bundle/status wait must stop
   *  when the page unmounts — several finalize calls could otherwise leave several
   *  loops polling after the component is gone (up to 120 requests each).  Graph is
   *  not keyed by jobId (App.tsx), so on a job change the render below aborts the
   *  previous job's polls and starts a fresh controller. */
  const abortRef = useRef<{ jobId: string | undefined; controller: AbortController } | null>(null)
  let entry = abortRef.current
  if (entry === null || entry.jobId !== jobId) {
    entry?.controller.abort()
    entry = { jobId, controller: new AbortController() }
    abortRef.current = entry
  }
  /** True from the first edit until a rebuild succeeds. */
  const [pending, setPending] = useState(false)
  const [running, setRunning] = useState(false)
  const [failed, setFailed] = useState(false)

  // The rebuild in flight, so `flush()` can wait for it: `run` clears the
  // timer as it starts, and a flush during the request used to return at once,
  // so the Graph page downloaded the bundle from before the edit (#292).
  const inFlight = useRef<Promise<void> | null>(null)
  // Edits counted, so a rebuild that started before an edit does not mark it saved.
  const edits = useRef(0)

  const run = useCallback(async () => {
    if (timer.current) { clearTimeout(timer.current); timer.current = null }
    if (!jobId) return
    // One rebuild at a time: the next one starts from the edits after the last.
    while (inFlight.current) await inFlight.current
    const seq = edits.current
    // Taken before the request: a page left, or a job changed, during it must find it aborted (#1231).
    const entry = abortRef.current
    const signal = entry?.jobId === jobId ? entry.controller.signal : AbortSignal.abort()
    const attempt = (async () => {
      setRunning(true)
      try {
        await finalizeJobQuick(jobId)
        // The finalize is async (#1063): the 202 only queued the rebuild — wait
        // until the worker published the bundle before refreshing the views.
        // #1256: the answer is checked, not swallowed — a timeout (false) or a
        // failed poll keeps the bundle pending and flags the failure.
        // Aborted on unmount (#1231): leaving the page stops the poll.
        const cur = await waitForBundleCurrent(jobId, { signal }).catch(() => false)
        // An aborted wait (#1231: the page or the job changed) is no failure of
        // this rebuild: it is read as main did before #1256, as a current bundle.
        const outcome = rebuildOutcome(cur || signal.aborted, edits.current, seq)
        setPending(outcome.pending)
        setFailed(outcome.failed)
        qc.invalidateQueries({ queryKey: ['bundle', jobId] })
        qc.invalidateQueries({ queryKey: ['bundle-ledger', jobId] })
        qc.invalidateQueries({ queryKey: ['jobs'] })
      } catch (e) {
        // Keep `pending`: the stored bundle is still behind the edits.
        setFailed(true)
        // A refused rebuild is stored all the same: the view must say so rather
        // than keep drawing the previous build.
        if (e instanceof BundleRefusedError) {
          qc.invalidateQueries({ queryKey: ['bundle', jobId] })
          qc.invalidateQueries({ queryKey: ['bundle-ledger', jobId] })
        }
      } finally {
        setRunning(false)
      }
    })()
    inFlight.current = attempt
    try { await attempt } finally { if (inFlight.current === attempt) inFlight.current = null }
  }, [jobId, qc])

  const markDirty = useCallback(() => {
    edits.current += 1
    setPending(true)
    if (timer.current) clearTimeout(timer.current)
    timer.current = setTimeout(run, FINALIZE_DEBOUNCE_MS)
  }, [run])

  /** Wait for a rebuild in flight, then rebuild now if an edit is waiting for one. */
  const flush = useCallback(async () => {
    while (inFlight.current) await inFlight.current
    if (timer.current) await run()
  }, [run])

  // Leaving the page must not drop a pending rebuild: run it on the way out —
  // and stop polling /bundle/status for it (#1231).  The timer ref is nulled
  // too, so a stale id is never cleared or awaited (#1275).
  useEffect(() => {
    // The simulated unmount of StrictMode aborts this job's controller: the mount that follows needs a live one (#1675).
    const current = abortRef.current
    if (current && current.jobId === jobId && current.controller.signal.aborted) current.controller = new AbortController()
    return () => {
      // On a job change the render has already aborted this job's controller and moved abortRef on.
      const cur = abortRef.current
      if (cur && cur.jobId === jobId) cur.controller.abort()
      if (timer.current) { clearTimeout(timer.current); timer.current = null; if (jobId) void finalizeJobQuick(jobId).catch(() => {}) }
    }
  }, [jobId])

  return { markDirty, flush, rebuild: run, pending, running, failed }
}
