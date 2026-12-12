import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import RerunButton from './RerunButton'
import { ReadOnlyContext } from './readOnly'
import { rerunJob } from '../../api/client'

vi.mock('../../api/client', () => ({ rerunJob: vi.fn() }))

const rerunMock = vi.mocked(rerunJob)

function renderButton(readOnly = false, onRerun = vi.fn()) {
  render(
    <ReadOnlyContext.Provider value={readOnly}>
      <RerunButton jobId="job-a" open onClose={() => {}} onRerun={onRerun} />
    </ReadOnlyContext.Provider>,
  )
  return onRerun
}

beforeEach(() => {
  rerunMock.mockReset()
})

describe('RerunButton (#690)', () => {
  it('sends label, inherit_decisions and overrides, and reports the child job', async () => {
    const onRerun = renderButton()
    rerunMock.mockResolvedValue({
      job_id: 'job-b', parent_job_id: 'job-a', run_label: 'rerun-1',
      status: 'queued', inherit_decisions: true, overrides: ['GLINER_THRESHOLD'],
    })
    fireEvent.change(screen.getByPlaceholderText('rerun-1'), { target: { value: 'rerun-1' } })
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.change(screen.getByPlaceholderText('{"GLINER_THRESHOLD": 0.5}'),
                     { target: { value: '{"GLINER_THRESHOLD": 0.5}' } })
    fireEvent.click(screen.getByRole('button', { name: /Relancer/ }))
    await waitFor(() => expect(onRerun).toHaveBeenCalledWith(expect.objectContaining({ job_id: 'job-b' })))
    expect(rerunMock).toHaveBeenCalledWith('job-a', {
      run_label: 'rerun-1',
      run_config_overrides: { GLINER_THRESHOLD: 0.5 },
      inherit_decisions: true,
    })
  })

  it('sends an empty body by default — inherit_decisions is never silent', async () => {
    renderButton()
    rerunMock.mockResolvedValue({
      job_id: 'job-b', parent_job_id: 'job-a', run_label: null,
      status: 'queued', inherit_decisions: false, overrides: [],
    })
    fireEvent.click(screen.getByRole('button', { name: /Relancer/ }))
    await waitFor(() => expect(rerunMock).toHaveBeenCalledWith('job-a', {}))
  })

  it('refuses an overrides field that is not a JSON object, without calling the API', () => {
    renderButton()
    fireEvent.change(screen.getByPlaceholderText('{"GLINER_THRESHOLD": 0.5}'),
                     { target: { value: '[1,2]' } })
    fireEvent.click(screen.getByRole('button', { name: /Relancer/ }))
    expect(screen.getByRole('alert')).toHaveTextContent(/JSON object/)
    expect(rerunMock).not.toHaveBeenCalled()
  })

  it('shows the server refusal (400 naming the rejected keys) and stays open', async () => {
    renderButton()
    rerunMock.mockRejectedValue(new Error(
      '400: {"detail":{"rejected_keys":["CTIPARSOR_UPLOADS_DIR"],"allowed_keys":["GLINER_THRESHOLD"]}}'))
    fireEvent.click(screen.getByRole('button', { name: /Relancer/ }))
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent(/rejected_keys/))
  })

  it('renders nothing for a reader', () => {
    const { container } = render(
      <ReadOnlyContext.Provider value>
        <RerunButton jobId="job-a" open onClose={() => {}} onRerun={() => {}} />
      </ReadOnlyContext.Provider>,
    )
    expect(container).toBeEmptyDOMElement()
  })
})
