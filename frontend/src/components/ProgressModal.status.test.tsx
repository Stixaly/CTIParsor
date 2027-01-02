import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import ProgressModal from './ProgressModal'

// What the dialog says about a run that did not succeed: a failed stage is not
// ticked green (#347), and a stream lost after repeated errors is not a
// success (#293).
type SseValue = {
  events: object[]; done: boolean; lost: boolean; partialGraphEvents: object[]
  queued?: { position: number | null } | null
}
const sse = vi.hoisted(() => ({ value: { events: [], done: false, lost: false, partialGraphEvents: [] } as SseValue }))
vi.mock('../hooks/useSSE', () => ({ useSSE: () => sse.value }))
vi.mock('./graph/GraphCanvas', () => ({ default: () => null }))

beforeEach(() => {
  sse.value = { events: [], done: false, lost: false, partialGraphEvents: [] }
})

describe('ProgressModal — the outcome', () => {
  it('does not tick the stage a failed run stopped in', () => {
    sse.value = {
      events: [{ stage: 1, chars: 10, chunks: 1 }, { stage: 2, entities: 3 }, { stage: 3 },
        { status: 'failed' }],
      done: true, lost: false, partialGraphEvents: [],
    }
    const { container } = render(<ProgressModal jobId="j" filename="a.txt" onClose={() => {}} />)
    expect(screen.getByText(/Pipeline failed/)).toBeInTheDocument()
    expect(screen.queryByText(/Complete — ready for review/)).not.toBeInTheDocument()
    // Stages 1 and 2 finished before the failure; stage 3 did not.
    const ticks = container.querySelectorAll('.lucide-circle-check-big, .lucide-check-circle-2, .lucide-circle-check')
    expect(ticks.length).toBe(2)
  })

  it('says the stream was lost instead of announcing a success', () => {
    sse.value = { events: [{ stage: 1, chars: 10, chunks: 1 }], done: true, lost: true, partialGraphEvents: [] }
    const { container } = render(<ProgressModal jobId="j" filename="a.txt" onClose={() => {}} />)
    expect(screen.getByText(/Lost the connection to the progress stream/)).toBeInTheDocument()
    expect(screen.queryByText(/Complete — ready for review/)).not.toBeInTheDocument()
    expect(container.querySelectorAll('.lucide-circle-check-big, .lucide-check-circle-2, .lucide-circle-check').length)
      .toBe(0)
  })

  it('says Cancelled when the final event carries cancelled, never failed (#1150)', () => {
    sse.value = {
      events: [{ stage: 1, chars: 10, chunks: 1 }, { status: 'cancelled' }],
      done: true, lost: false, partialGraphEvents: [],
    }
    const { container } = render(<ProgressModal jobId="j" filename="a.txt" onClose={() => {}} />)
    expect(screen.getByText(/Cancelled — the run stopped/)).toBeInTheDocument()
    expect(screen.queryByText(/Pipeline failed/)).not.toBeInTheDocument()
    expect(screen.queryByText(/Complete — ready for review/)).not.toBeInTheDocument()
    // The stage the cancel stopped in did not complete.
    expect(container.querySelectorAll('.lucide-circle-check-big, .lucide-check-circle-2, .lucide-circle-check').length)
      .toBe(0)
  })

  it.each([
    ['the stream timed out', { status: 'processing', error: 'progress stream timed out' }],
    ['the session ended', { status: 'processing', error: 'session ended' }],
    ['the job was still queued', { status: 'queued', error: 'progress stream timed out' }],
  ])('does not announce a result when %s before the job ended (#1527)', (_why, end) => {
    sse.value = {
      events: [{ stage: 1, chars: 10, chunks: 1 }, { stage: 2, entities: 3 }, end],
      done: true, lost: false, partialGraphEvents: [],
    }
    const { container } = render(<ProgressModal jobId="j" filename="a.txt" onClose={() => {}} />)
    expect(screen.getByRole('status')).toHaveTextContent(/stopped before the result — the job may still be running/)
    expect(screen.queryByText(/Complete — ready for review/)).not.toBeInTheDocument()
    expect(screen.queryByText(/Pipeline failed/)).not.toBeInTheDocument()
    // Stage 1 finished before stage 2 began; stage 2 is not known to have finished.
    expect(container.querySelectorAll('.lucide-circle-check-big, .lucide-check-circle-2, .lucide-circle-check').length)
      .toBe(1)
  })

  it('does not announce a success when the done event could not be read (#1527)', () => {
    sse.value = { events: [{ stage: 1, chars: 10, chunks: 1 }], done: true, lost: false, partialGraphEvents: [] }
    render(<ProgressModal jobId="j" filename="a.txt" onClose={() => {}} />)
    expect(screen.getByText(/stopped before the result/)).toBeInTheDocument()
    expect(screen.queryByText(/Complete — ready for review/)).not.toBeInTheDocument()
  })

  it.each(['for_review', 'completed'])('ticks every stage that ran once the run ended %s', status => {
    sse.value = {
      events: [{ stage: 1, chars: 10, chunks: 1 }, { stage: 2, entities: 3 }, { status }],
      done: true, lost: false, partialGraphEvents: [],
    }
    const { container } = render(<ProgressModal jobId="j" filename="a.txt" onClose={() => {}} />)
    expect(screen.getByText(/Complete — ready for review/)).toBeInTheDocument()
    // Two stage ticks plus the footer's.
    expect(container.querySelectorAll('.lucide-circle-check-big, .lucide-check-circle-2, .lucide-circle-check').length)
      .toBe(3)
  })
})

describe('ProgressModal — a sub-stage id (#882)', () => {
  it('keeps Ingestion ticked while the figures stage "1f" runs', () => {
    sse.value = {
      events: [{ stage: 1, chars: 10, chunks: 1 }, { stage: '1f' }],
      done: false, lost: false, partialGraphEvents: [],
    }
    const { container } = render(<ProgressModal jobId="j" filename="a.txt" onClose={() => {}} />)
    // Stage 1 is ticked; the running stage is not, and no stage is left as "NaN".
    expect(container.querySelectorAll('.lucide-circle-check-big, .lucide-check-circle-2, .lucide-circle-check').length)
      .toBe(1)
    expect(container.innerHTML).not.toContain('NaN')
  })
})

// #1868: a job that waits in the queue says so; no stage is shown as running meanwhile.
describe('ProgressModal — a job waiting in the queue (#1868)', () => {
  it('says the report waits, and where it was in the queue when it was added', () => {
    sse.value = { events: [], done: false, lost: false, partialGraphEvents: [], queued: { position: 3 } }
    const { container } = render(<ProgressModal jobId="j" filename="a.txt" onClose={() => {}} />)
    expect(screen.getByRole('status')).toHaveTextContent('Waiting in the queue (position 3 when it was added)')
    expect(screen.queryByText(/Running pipeline/)).not.toBeInTheDocument()
    expect(container.querySelectorAll('.animate-spin').length).toBe(0)
  })

  it('says the report waits, without a position, when no usable position came', () => {
    sse.value = { events: [], done: false, lost: false, partialGraphEvents: [], queued: { position: null } }
    const { container } = render(<ProgressModal jobId="j" filename="a.txt" onClose={() => {}} />)
    expect(screen.getByRole('status')).toHaveTextContent(/^Waiting in the queue$/)
    expect(screen.queryByText(/Running pipeline/)).not.toBeInTheDocument()
    expect(container.querySelectorAll('.animate-spin').length).toBe(0)
  })

  it('shows the stages once a stage event arrives, as it does without a queue', () => {
    sse.value = {
      events: [{ stage: 1, chars: 10, chunks: 1 }], done: false, lost: false, partialGraphEvents: [],
      queued: { position: 3 },
    }
    render(<ProgressModal jobId="j" filename="a.txt" onClose={() => {}} />)
    expect(screen.queryByText(/Waiting in the queue/)).not.toBeInTheDocument()
    expect(screen.getByText('Running pipeline…')).toBeInTheDocument()
    expect(screen.getByText('10 chars → 1 chunks')).toBeInTheDocument()
  })

  it('stops waiting when the worker takes the job, before any stage number', () => {
    sse.value = {
      events: [{ label: 'Processing started' }], done: false, lost: false, partialGraphEvents: [],
      queued: { position: 3 },
    }
    render(<ProgressModal jobId="j" filename="a.txt" onClose={() => {}} />)
    expect(screen.queryByText(/Waiting in the queue/)).not.toBeInTheDocument()
    expect(screen.getByText('Running pipeline…')).toBeInTheDocument()
  })

  it.each([
    ['the run failed', [{ status: 'failed' }], false, /Pipeline failed/],
    ['the run was cancelled', [{ status: 'cancelled' }], false, /Cancelled — the run stopped/],
    ['the run completed', [{ status: 'completed' }], false, /Complete — ready for review/],
    ['the stream was lost', [], true, /Lost the connection to the progress stream/],
  ])('leaves the end of a queued job unchanged when %s', (_why, events, lost, text) => {
    sse.value = { events, done: true, lost, partialGraphEvents: [], queued: { position: 3 } }
    render(<ProgressModal jobId="j" filename="a.txt" onClose={() => {}} />)
    expect(screen.getByText(text)).toBeInTheDocument()
    expect(screen.queryByText(/Waiting in the queue/)).not.toBeInTheDocument()
  })
})
