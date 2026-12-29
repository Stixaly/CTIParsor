import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import type { StageRecord } from '../../types'
import PassagesToCheck from './PassagesToCheck'
import type { PassageFilter, PassageToCheck, UnreadPassages } from './unreadPassages'

const item = (state: PassageToCheck['state'], reason?: PassageToCheck['reason'], ranges: PassageToCheck['ranges'] = [[0, 1]]) =>
  ({ id: state, state, reason, ranges })

const LIST: UnreadPassages = {
  noneRead: false,
  items: [item('not_sent', 'short'), item('not_sent', 'short'), item('failed', 'provider_failed', null),
          item('read_empty')],
}

const stage3: StageRecord = { stage: '3', status: 'ran' }
const doc = (over: Partial<StageRecord>): StageRecord[] => [stage3, { stage: '3doc', status: 'ran', ...over }]

function show(unread: UnreadPassages, { stages = [stage3], filter = 'unread' as PassageFilter,
                                        walk = [] as PassageToCheck[], current = null as number | null } = {}) {
  const onFilter = vi.fn()
  const onStep = vi.fn()
  const view = render(<PassagesToCheck stages={stages} unread={unread} filter={filter} onFilter={onFilter}
                                       walk={walk} current={current} onStep={onStep} />)
  return { ...view, onFilter, onStep }
}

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

  it('says one sentence for the document when no passage was read', () => {
    const { container } = show({ noneRead: true, items: [item('failed', 'provider_failed')] })
    expect(container.textContent).toContain('The model read no passage of this report in full')
    expect(screen.queryByRole('button')).toBeNull()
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
    const allRead: UnreadPassages = { noneRead: false, items: [] }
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
