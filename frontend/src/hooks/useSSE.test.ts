import { describe, it, expect, vi, afterEach } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { useSSE } from './useSSE'

const api = vi.hoisted(() => ({ checkSession: vi.fn() }))
vi.mock('../api/client', () => ({ checkSession: api.checkSession }))

// #293: five transport errors end the stream, but say nothing about the run.
class FakeEventSource {
  static last: FakeEventSource | null = null
  onerror: (() => void) | null = null
  listeners = new Map<string, (e: MessageEvent) => void>()
  closed = false
  // 0 CONNECTING, 1 OPEN, 2 CLOSED (a refused handshake, #819).
  readyState = 1
  constructor(public url: string) { FakeEventSource.last = this }
  addEventListener(type: string, fn: (e: MessageEvent) => void) { this.listeners.set(type, fn) }
  removeEventListener(type: string) { this.listeners.delete(type) }
  close() { this.closed = true }
  emit(type: string, data: object) { this.listeners.get(type)?.({ data: JSON.stringify(data) } as MessageEvent) }
}

afterEach(() => { vi.unstubAllGlobals(); api.checkSession.mockClear() })

describe('useSSE', () => {
  it('marks a stream given up after repeated errors as lost, not as a finished run', () => {
    vi.stubGlobal('EventSource', FakeEventSource)
    const { result } = renderHook(() => useSSE('job-1'))
    act(() => { for (let i = 0; i < 5; i++) FakeEventSource.last!.onerror!() })
    expect(result.current.done).toBe(true)
    expect(result.current.lost).toBe(true)
    expect(FakeEventSource.last!.closed).toBe(true)
  })

  // #819: a refused handshake is CLOSED and fires one error; no retry comes, so it ends at once.
  it('a refused stream (CLOSED on the first error) is lost at once, not after five errors (#819)', () => {
    vi.stubGlobal('EventSource', FakeEventSource)
    const { result } = renderHook(() => useSSE('job-1'))
    FakeEventSource.last!.readyState = 2
    act(() => { FakeEventSource.last!.onerror!() })
    expect(result.current.done).toBe(true)
    expect(result.current.lost).toBe(true)
    expect(FakeEventSource.last!.closed).toBe(true)
    expect(api.checkSession).toHaveBeenCalledTimes(1)
  })

  it('a done event is a finished run', () => {
    vi.stubGlobal('EventSource', FakeEventSource)
    const { result } = renderHook(() => useSSE('job-1'))
    act(() => { FakeEventSource.last!.onerror!(); FakeEventSource.last!.emit('done', { status: 'completed' }) })
    expect(result.current.done).toBe(true)
    expect(result.current.lost).toBe(false)
  })
})

// #548: the job id is one encoded path segment, and no id resets the stream.
describe('useSSE follows the job id (#548)', () => {
  it('encodes the job id in the progress URL', () => {
    vi.stubGlobal('EventSource', FakeEventSource)
    renderHook(() => useSSE('a/b c'))
    expect(FakeEventSource.last!.url).toBe('/api/jobs/a%2Fb%20c/progress')
  })

  it('forgets the previous job\'s events and done state when the id goes back to null', () => {
    vi.stubGlobal('EventSource', FakeEventSource)
    const { result, rerender } = renderHook(
      ({ jobId }: { jobId: string | null }) => useSSE(jobId),
      { initialProps: { jobId: 'job-1' as string | null } },
    )
    act(() => { FakeEventSource.last!.emit('done', { status: 'completed' }) })
    expect(result.current.done).toBe(true)

    rerender({ jobId: null })
    expect(result.current.done).toBe(false)
    expect(result.current.events).toEqual([])
  })
})

// #1679: a long run sends one stage event and one graph fragment per chunk.
describe('useSSE keeps what the pages read, not every event', () => {
  it('keeps the last event of a stage and the graph as it grows', () => {
    vi.stubGlobal('EventSource', FakeEventSource)
    const { result } = renderHook(() => useSSE('job-1'))
    const es = FakeEventSource.last!
    act(() => {
      es.emit('stage', { stage: 1, chunks: 500 })
      for (let i = 1; i <= 500; i++) {
        es.emit('stage', { stage: 3, chunk: i, malware: i })
        es.emit('partial_graph', { nodes: [{ id: 'n', type: 'malware', name: 'first' }], links: [] })
      }
      es.emit('partial_graph', {
        nodes: [{ id: 'n', type: 'malware', name: 'later' }, { id: 'm', type: 'tool', name: 'M' }],
        links: [{ source: 'n', type: 'uses', target: 'm' }],
      })
    })
    expect(result.current.events).toEqual([{ stage: 1, chunks: 500 }, { stage: 3, chunk: 500, malware: 500 }])
    expect(result.current.latestStage).toEqual({ stage: 3, chunk: 500, malware: 500 })
    expect(result.current.partialGraphEvents.map(e => [e.nodes?.map(n => n.name), e.links?.length]))
      .toEqual([[['first'], 0], [['M'], 1]])

    // A stage event leaves the graph as it is: the page does not lay it out again.
    const graph = result.current.partialGraphEvents
    act(() => { es.emit('stage', { stage: 4 }); es.emit('done', { status: 'for_review' }) })
    expect(result.current.partialGraphEvents).toBe(graph)
    expect(result.current.events.map(e => e.stage ?? e.status)).toEqual([1, 3, 4, 'for_review'])
  })
})

// #1868: a job that waits in the queue sends `queued` once, when it enters the queue. It is
// kept apart from `events`, which the pages read as the progress of the stages.
describe('useSSE exposes the queued event (#1868)', () => {
  it('exposes the position of a queued event, and keeps it out of events', () => {
    vi.stubGlobal('EventSource', FakeEventSource)
    const { result } = renderHook(() => useSSE('job-1'))
    act(() => { FakeEventSource.last!.emit('queued', { status: 'queued', position: 3 }) })
    expect(result.current.queued).toEqual({ position: 3 })
    expect(result.current.events).toEqual([])
  })

  it('ignores a queued event whose data is not JSON', () => {
    vi.stubGlobal('EventSource', FakeEventSource)
    const { result } = renderHook(() => useSSE('job-1'))
    act(() => { FakeEventSource.last!.listeners.get('queued')!({ data: '{not json' } as MessageEvent) })
    expect(result.current.queued).toBeNull()
  })

  it.each([
    ['zero', 0],
    ['negative', -2],
    ['fractional', 2.5],
    ['a string', '3'],
    ['missing', undefined],
    ['null', null],
  ])('keeps no position when it is %s', (_why, position) => {
    vi.stubGlobal('EventSource', FakeEventSource)
    const { result } = renderHook(() => useSSE('job-1'))
    act(() => { FakeEventSource.last!.emit('queued', { status: 'queued', position }) })
    expect(result.current.queued).toEqual({ position: null })
  })

  it('forgets the queued event when the job changes, and removes its listener', () => {
    vi.stubGlobal('EventSource', FakeEventSource)
    const { result, rerender } = renderHook(
      ({ jobId }: { jobId: string | null }) => useSSE(jobId),
      { initialProps: { jobId: 'job-1' as string | null } },
    )
    const first = FakeEventSource.last!
    act(() => { first.emit('queued', { status: 'queued', position: 1 }) })
    rerender({ jobId: 'job-2' })
    expect(result.current.queued).toBeNull()
    expect(first.listeners.has('queued')).toBe(false)
  })

  it('a queued event resets the error count, as the other events do', () => {
    vi.stubGlobal('EventSource', FakeEventSource)
    const { result } = renderHook(() => useSSE('job-1'))
    act(() => { for (let i = 0; i < 4; i++) FakeEventSource.last!.onerror!() })
    act(() => { FakeEventSource.last!.emit('queued', { status: 'queued', position: 1 }) })
    act(() => { for (let i = 0; i < 4; i++) FakeEventSource.last!.onerror!() })
    expect(result.current.lost).toBe(false)
  })
})
