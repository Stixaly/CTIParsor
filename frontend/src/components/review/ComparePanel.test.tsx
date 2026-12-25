import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, render, screen, fireEvent, waitFor } from '@testing-library/react'
import ComparePanel from './ComparePanel'
import { compareJobs, fetchJobs } from '../../api/client'
import type { Job, JobComparison } from '../../types'

vi.mock('../../api/client', () => ({ compareJobs: vi.fn(), fetchJobs: vi.fn() }))

const compareMock = vi.mocked(compareJobs)
const jobsMock = vi.mocked(fetchJobs)

const JOBS: Job[] = [
  { id: 'job-a', original_filename: 'a.txt', status: 'completed', created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z' },
  { id: 'job-b', original_filename: 'b.txt', status: 'for_review', run_label: 'rerun-1',
    created_at: '2026-01-02T00:00:00Z', updated_at: '2026-01-02T00:00:00Z' },
]

const RESULT: JobComparison = {
  job_a: { id: 'job-a', status: 'completed', run_label: null, bundle_validation: 'validated' },
  job_b: { id: 'job-b', status: 'for_review', run_label: 'rerun-1', bundle_validation: 'validated' },
  direction: 'a_to_b',
  ignored_fields: ['id', 'created', 'modified', 'spec_version'],
  summary: { objects_a: 3, objects_b: 3, matched: 2, added: 0, removed: 0, changed: 1 },
  differences: [
    { kind: 'changed', stix_type: 'malware', match: 'SUNBURST', id_a: 'malware--1', id_b: 'malware--2',
      fields: [{ field: 'confidence', a: 0.9, b: 0.5 }] },
  ],
}

beforeEach(() => {
  compareMock.mockReset()
  jobsMock.mockReset()
  jobsMock.mockResolvedValue(JOBS)
})

describe('ComparePanel (#687)', () => {
  it('lists the differences A → B as text, with the ignored fields named', async () => {
    compareMock.mockResolvedValue(RESULT)
    render(<ComparePanel jobId="job-a" open onClose={() => {}} />)
    // Only the other report is offered as B.
    await waitFor(() => expect(screen.getByRole('option', { name: /b\.txt/ })).toBeInTheDocument())
    expect(screen.queryByRole('option', { name: /a\.txt/ })).not.toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Autre rapport (B)'), { target: { value: 'job-b' } })
    fireEvent.click(screen.getByRole('button', { name: /Comparer/ }))
    await waitFor(() => expect(compareMock).toHaveBeenCalledWith('job-a', 'job-b'))
    expect(await screen.findByText(/1 modifiés/)).toBeInTheDocument()
    expect(screen.getByText(/SUNBURST/)).toBeInTheDocument()
    // The changed field shows a → b as text (React escaping: no HTML is ever set).
    expect(screen.getByText('confidence')).toBeInTheDocument()
    expect(screen.getByText('0.9')).toBeInTheDocument()
    expect(screen.getByText('0.5')).toBeInTheDocument()
    expect(screen.getByText(/id, created, modified/)).toBeInTheDocument()
  })

  it('says when the two bundles have the same semantic content', async () => {
    compareMock.mockResolvedValue({ ...RESULT, summary: { objects_a: 2, objects_b: 2, matched: 2, added: 0, removed: 0, changed: 0 }, differences: [] })
    render(<ComparePanel jobId="job-a" open onClose={() => {}} />)
    fireEvent.change(await screen.findByLabelText('Autre rapport (B)'), { target: { value: 'job-b' } })
    fireEvent.click(screen.getByRole('button', { name: /Comparer/ }))
    expect(await screen.findByText(/Aucune différence/)).toBeInTheDocument()
  })

  it('shows the 409 reason when a bundle is absent or invalid', async () => {
    compareMock.mockRejectedValue(new Error('409: {"detail":{"reason":"job job-b has no bundle yet — run it (or finalize it) first"}}'))
    render(<ComparePanel jobId="job-a" open onClose={() => {}} />)
    fireEvent.change(await screen.findByLabelText('Autre rapport (B)'), { target: { value: 'job-b' } })
    fireEvent.click(screen.getByRole('button', { name: /Comparer/ }))
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(/no bundle yet/))
  })

  it('says so when the list of reports cannot be loaded (#1535)', async () => {
    jobsMock.mockRejectedValue(new Error('500: down'))
    render(<ComparePanel jobId="job-a" open onClose={() => {}} />)
    expect(await screen.findByRole('alert')).toHaveTextContent('Impossible de charger la liste des rapports : 500: down')
  })

  it.each(['resolves', 'rejects'])('ignores a comparison of an earlier opening that %s late (#1537)', async how => {
    let settle = () => {}
    compareMock.mockReturnValueOnce(new Promise<JobComparison>((resolve, reject) => {
      settle = () => (how === 'resolves' ? resolve(RESULT) : reject(new Error('late failure')))
    }))
    const panel = (open: boolean) => <ComparePanel jobId="job-a" open={open} onClose={() => {}} />
    const { rerender } = render(panel(true))
    await screen.findByRole('option', { name: /b\.txt/ })
    fireEvent.change(screen.getByLabelText('Autre rapport (B)'), { target: { value: 'job-b' } })
    fireEvent.click(screen.getByRole('button', { name: /Comparer/ }))
    rerender(panel(false))
    rerender(panel(true))
    await screen.findByRole('option', { name: /b\.txt/ })
    // The new opening is not blocked by the comparison still in flight.
    fireEvent.change(screen.getByLabelText('Autre rapport (B)'), { target: { value: 'job-b' } })
    expect(screen.getByRole('button', { name: /Comparer/ })).toBeEnabled()

    await act(async () => { settle() })
    expect(screen.queryByText(/SUNBURST/)).not.toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('renders nothing when closed', () => {
    const { container } = render(<ComparePanel jobId="job-a" open={false} onClose={() => {}} />)
    expect(container).toBeEmptyDOMElement()
    expect(jobsMock).not.toHaveBeenCalled()
  })
})
