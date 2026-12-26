// Issue #1624 — Marginalia "Select all" selected the rows of a group the analyst had
// hidden, so Accept applied to rows nobody could see.

import { describe, it, expect, vi } from 'vitest'
import { fireEvent, render, screen, within } from '@testing-library/react'
import Marginalia from '../components/review/Marginalia'
import type { Entity } from '../types'

const entity = (id: string, over: Partial<Entity> = {}): Entity => ({
  id, job_id: 'job-1', value: id, entity_type: 'malware', context: '', confidence: 0.9,
  mitre_id: null, accepted: null, source: 'llm',
  ...over,
})

function renderMarginalia(entities: Entity[]) {
  const props = {
    entities, focusedId: null, setFocusedId: vi.fn(),
    onAccept: vi.fn(), onReject: vi.fn(), onReset: vi.fn(), onChangeType: vi.fn(),
    sortMode: 'type' as const, setSortMode: vi.fn(),
  }
  render(<Marginalia {...props} />)
  return props
}

describe('#1624 Marginalia — Select all skips hidden groups', () => {
  it('selects and accepts only the rows of the groups still shown', () => {
    const props = renderMarginalia([
      entity('APT29', { entity_type: 'threat_actor' }),
      entity('WellMess'),
    ])
    const malwareGroup = screen.getByText('WellMess').closest('.marg-group') as HTMLElement
    fireEvent.click(within(malwareGroup).getByTitle('Hide group'))

    fireEvent.click(screen.getByTitle('Select all'))
    expect(screen.getByTitle('Accept 1 selected entities')).toBeInTheDocument()
    fireEvent.click(screen.getByTitle('Accept 1 selected entities'))

    expect(props.onAccept).toHaveBeenCalledTimes(1)
    expect(props.onAccept).toHaveBeenCalledWith('APT29', true)
  })
})
