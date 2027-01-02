import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { RerunResult, StageRecord } from '../../types'
import PassagesToCheck from './PassagesToCheck'
import { ReadOnlyContext } from './readOnly'
import type { PassageFilter, PassageToCheck, UnreadPassages } from './unreadPassages'
import { rerunJob } from '../../api/client'

vi.mock('../../api/client', async (orig) => ({ ...(await orig<object>()), rerunJob: vi.fn() }))

const rerunMock = vi.mocked(rerunJob)

const CHILD: RerunResult = {
  job_id: 'job-b', parent_job_id: 'job-a', run_label: null, status: 'queued', inherit_decisions: true, overrides: [],
}

const item = (state: PassageToCheck['state'], reason?: PassageToCheck['reason'], ranges: PassageToCheck['ranges'] = [[0, 1]]) =>
  ({ id: state, state, reason, ranges })

const LIST: UnreadPassages = {
  noneRead: false,
  failed: 1,
  items: [item('not_sent', 'short'), item('not_sent', 'short'), item('failed', 'provider_failed', null),
          item('read_empty')],
}

const stage3: StageRecord = { stage: '3', status: 'ran' }
const doc = (over: Partial<StageRecord>): StageRecord[] => [stage3, { stage: '3doc', status: 'ran', ...over }]

function show(unread: UnreadPassages, { stages = [stage3], filter = 'unread' as PassageFilter,
                                        walk = [] as PassageToCheck[], current = null as number | null,
                                        running = false, readOnly = false } = {}) {
  const onFilter = vi.fn()
  const onStep = vi.fn()
  const onRerun = vi.fn()
  const view = render(
    <ReadOnlyContext.Provider value={readOnly}>
      <PassagesToCheck stages={stages} unread={unread} filter={filter} onFilter={onFilter}
                       walk={walk} current={current} onStep={onStep}
                       jobId="job-a" running={running} onRerun={onRerun} />
    </ReadOnlyContext.Provider>)
  return { ...view, onFilter, onStep, onRerun }
}

beforeEach(() => {
  rerunMock.mockReset()
})

describe('PassagesToCheck', () => {
  it('counts the passages by reason, and those without a position, with no jump for them', () => {
    const { container } = show(LIST)
    expect(container.textContent).toContain('Too short to be sent to the model: 2 passages')
    expect(container.textContent).toContain('The model did not answer: 1 passage')
    expect(container.textContent).toContain('1 passage without a recorded position')
    expect(screen.getByText('Not read (3)').getAttribute('aria-pressed')).toBe('true')
    expect(screen.queryByText('Next')).toBeNull()
  })

  it('walks, announces the current passage and changes the filter', () => {
    const walk = [item('not_sent', 'short'), item('not_sent', 'no_signal')]
    const { onStep, onFilter, container } = show(LIST, { walk, current: 1 })
    expect(container.querySelector('[aria-live="polite"]')!.textContent)
      .toBe('2 of 2: No indicator and no known name in it: not sent to the model')
    fireEvent.click(screen.getByText('Next'))
    fireEvent.click(screen.getByText('Previous'))
    expect(onStep.mock.calls).toEqual([[1], [-1]])
    fireEvent.click(screen.getByText('Read, nothing found (1)'))
    expect(onFilter).toHaveBeenCalledWith('empty')
  })

  it('says one sentence for the document when no passage was read, and offers the failed ones again', () => {
    const { container } = show({ noneRead: true, failed: 1, items: [item('failed', 'provider_failed')] })
    expect(container.textContent).toContain('The model read no passage of this report in full')
    expect(screen.getAllByRole('button')).toHaveLength(1)
    expect(screen.getByRole('button', { name: 'Read the 1 failed passage again' })).toBeTruthy()
  })

  it('offers to read the failed passages again, in the words of the page for one or several', () => {
    show(LIST)
    expect(screen.getByRole('button', { name: 'Read the 1 failed passage again' })).toBeTruthy()
    expect(screen.getByText(/A new report is created; this one does not change/).textContent)
      .toContain('The review decisions of this report are carried over to it.')
  })

  it('has no such button when the failed passages are none, or only not sent', () => {
    show({ noneRead: false, failed: 0, items: [item('not_sent', 'short'), item('read_empty')] })
    expect(screen.queryByRole('button', { name: /again/ })).toBeNull()
  })

  it('counts a failed passage that a neighbour read, and offers it again alone', () => {
    const { container } = show({ noneRead: false, failed: 2, items: [] })
    expect(container.textContent).toContain('Not read (0)')
    expect(screen.getByRole('button', { name: 'Read the 2 failed passages again' })).toBeTruthy()
  })

  it('has no button for a reader, nor while a run of the report is active', () => {
    const reader = show(LIST, { readOnly: true })
    expect(reader.container.querySelector('[role="region"]')).not.toBeNull()
    expect(screen.queryByRole('button', { name: /again/ })).toBeNull()
    reader.unmount()
    show(LIST, { running: true })
    expect(screen.getByRole('region', { name: 'Passages to check' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: /again/ })).toBeNull()
  })

  it('sends nothing before the click, then sends the flag alone and hands the child report to the page', async () => {
    const { onRerun } = show(LIST)
    expect(rerunMock).not.toHaveBeenCalled()
    rerunMock.mockResolvedValue(CHILD)
    fireEvent.click(screen.getByRole('button', { name: 'Read the 1 failed passage again' }))
    await waitFor(() => expect(onRerun).toHaveBeenCalledWith(CHILD))
    expect(rerunMock).toHaveBeenCalledTimes(1)
    expect(rerunMock).toHaveBeenCalledWith('job-a', { only_failed_passages: true })
  })

  it('sends once on a double click, and disables the button while the answer is pending', async () => {
    const { onRerun } = show(LIST)
    rerunMock.mockReturnValue(new Promise<RerunResult>(() => {}))
    const button = screen.getByRole('button', { name: 'Read the 1 failed passage again' })
    fireEvent.click(button)
    fireEvent.click(button)
    expect(rerunMock).toHaveBeenCalledTimes(1)
    expect(screen.getByRole('button', { name: 'Read the 1 failed passage again' })).toBeDisabled()
    expect(onRerun).not.toHaveBeenCalled()
  })

  it('shows the refusal of the server, and enables the button again', async () => {
    const { onRerun } = show(LIST)
    rerunMock.mockRejectedValue(new Error('409: {"detail":"This report kept no answers: re-run the whole report instead"}'))
    fireEvent.click(screen.getByRole('button', { name: 'Read the 1 failed passage again' }))
    expect((await screen.findByRole('alert')).textContent).toBe('This report kept no answers: re-run the whole report instead')
    expect(onRerun).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'Read the 1 failed passage again' })).toBeEnabled()
  })

  it('never says all was read for an old report', () => {
    const { container } = show('unknown')
    expect(container.textContent).toBe('Which passages the model read was not recorded for this report.')
  })

  it('leaves a skipped stage to the "no LLM" banner, and speaks when no stage is recorded', () => {
    expect(show('not_run', { stages: [{ stage: '3', status: 'skipped' }] }).container.textContent).toBe('')
    expect(show('not_run', { stages: [] }).container.textContent)
      .toBe('No reading of this report by the model is recorded.')
  })

  it('tells the whole-document pass apart from the passages', () => {
    const allRead: UnreadPassages = { noneRead: false, failed: 0, items: [] }
    expect(show(allRead, { stages: doc({}) }).container.textContent).toBe('')
    expect(show(allRead, { stages: doc({ status: 'failed' }) }).container.textContent)
      .toContain('distant passages): failed, they were not looked for.')
    expect(show(LIST, { stages: doc({}) }).container.textContent).toContain('distant passages): ran.')
    expect(show(LIST, { stages: doc({ status: 'skipped', reason: 'disabled' }) }).container.textContent)
      .toContain('did not run (disabled).')
    expect(show(LIST, { stages: doc({ outcome: 'none_found', answer_cut: true }) }).container.textContent)
      .toContain('its answer was cut')
  })
})
