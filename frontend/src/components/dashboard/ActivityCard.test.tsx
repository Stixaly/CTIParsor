import { describe, it, expect, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import type { Job } from '../../types'
import ActivityCard from './ActivityCard'
import { relTime } from './relTime'

// The rail of a running report follows the stage the progress stream last sent.
const sse = vi.hoisted(() => ({ latestStage: undefined as { stage?: number | string } | undefined }))
vi.mock('../../hooks/useSSE', () => ({ useSSE: () => ({ latestStage: sse.latestStage }) }))

const JOB: Job = {
  id: 'job-1', original_filename: 'apt29.pdf', status: 'processing',
  created_at: '2026-09-28T08:00:00Z', updated_at: '2026-09-28T08:00:00Z',
}

const railWidth = (container: HTMLElement) =>
  container.querySelector<HTMLElement>('div[style*="transition"]')?.style.width

describe('ActivityCard — the remove button (#875)', () => {
  it('has no remove button without an onDelete handler', () => {
    render(<ActivityCard job={JOB} relTime={relTime} onViewProgress={() => {}} />)
    expect(screen.queryByRole('button', { name: 'Remove job' })).not.toBeInTheDocument()
  })

  it('calls onDelete from the remove button when one is given', () => {
    const onDelete = vi.fn()
    render(<ActivityCard job={JOB} relTime={relTime} onViewProgress={() => {}} onDelete={onDelete} />)
    fireEvent.click(screen.getByRole('button', { name: 'Remove job' }))
    expect(onDelete).toHaveBeenCalledTimes(1)
  })
})

describe('ActivityCard — the rail of a sub-stage (#882)', () => {
  it('places the figures stage "1f" after Ingestion, not as NaN', () => {
    sse.latestStage = { stage: '1f' }
    const { container } = render(<ActivityCard job={JOB} relTime={relTime} onViewProgress={() => {}} />)
    expect(railWidth(container)).toBe('30%')
    expect(container.innerHTML).not.toContain('NaN')
  })

  it('still places a numeric stage (control)', () => {
    sse.latestStage = { stage: 2 }
    const { container } = render(<ActivityCard job={JOB} relTime={relTime} onViewProgress={() => {}} />)
    expect(railWidth(container)).toBe('40%')
  })
})

// #1150: a queued or processing run can be stopped; a cancelled report stays on
// the board with its "Run again".  The handlers are the page's gate (a reader
// gets none); the card itself only offers them while they fit the status.
describe('ActivityCard — cancelling and running again (#1150)', () => {
  it('offers Cancel while the job runs, and calls it', () => {
    const onCancel = vi.fn()
    const { rerender } = render(
      <ActivityCard job={JOB} relTime={relTime} onViewProgress={() => {}} onCancel={onCancel} />,
    )
    fireEvent.click(screen.getByRole('button', { name: 'Cancel apt29.pdf' }))
    expect(onCancel).toHaveBeenCalledTimes(1)

    rerender(
      <ActivityCard job={{ ...JOB, status: 'queued' }} relTime={relTime} onViewProgress={() => {}} onCancel={onCancel} />,
    )
    expect(screen.getByRole('button', { name: 'Cancel apt29.pdf' })).toBeInTheDocument()
  })

  it('has no Cancel button without a handler (a reader)', () => {
    render(<ActivityCard job={JOB} relTime={relTime} onViewProgress={() => {}} />)
    expect(screen.queryByRole('button', { name: /Cancel/ })).not.toBeInTheDocument()
  })

  it('offers no Cancel once the run has ended (failed or cancelled)', () => {
    const onCancel = vi.fn()
    const { rerender } = render(
      <ActivityCard job={{ ...JOB, status: 'failed' }} relTime={relTime} onViewProgress={() => {}} onCancel={onCancel} />,
    )
    expect(screen.queryByRole('button', { name: /Cancel/ })).not.toBeInTheDocument()

    rerender(
      <ActivityCard job={{ ...JOB, status: 'cancelled' }} relTime={relTime} onViewProgress={() => {}} onCancel={onCancel} />,
    )
    expect(screen.queryByRole('button', { name: /Cancel/ })).not.toBeInTheDocument()
  })

  it('shows a cancelled job as Cancelled, and offers Run again when one is given', () => {
    const onRerun = vi.fn()
    render(
      <ActivityCard job={{ ...JOB, status: 'cancelled' }} relTime={relTime} onViewProgress={() => {}} onRerun={onRerun} />,
    )
    expect(screen.getByText(/Cancelled ·/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Run apt29.pdf again' }))
    expect(onRerun).toHaveBeenCalledTimes(1)
  })

  it('has no Run again button without a handler', () => {
    render(<ActivityCard job={{ ...JOB, status: 'cancelled' }} relTime={relTime} onViewProgress={() => {}} />)
    expect(screen.queryByRole('button', { name: /Run again/ })).not.toBeInTheDocument()
  })
})

describe('ActivityCard — the priority of a waiting report (#683)', () => {
  const card = (over: Partial<Job>, onPriority?: (p: string) => void) =>
    render(<ActivityCard job={{ ...JOB, ...over }} relTime={relTime} onViewProgress={() => {}} onPriority={onPriority} />)

  it('sends the chosen priority', () => {
    const onPriority = vi.fn()
    card({ status: 'queued' }, onPriority)
    const select = screen.getByRole('combobox', { name: 'Priority of apt29.pdf' })
    expect(select).toHaveValue('normal')
    fireEvent.change(select, { target: { value: 'high' } })
    expect(onPriority).toHaveBeenCalledWith('high')
  })

  it('offers no choice once the report has started, nor to a reader', () => {
    card({ status: 'processing' }, vi.fn())
    card({ status: 'queued', priority: 'high' })
    expect(screen.queryByRole('combobox')).toBeNull()
    expect(screen.getByText('High priority')).toBeInTheDocument()
  })
})
