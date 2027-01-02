import { describe, it, expect, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import TypeRail from './TypeRail'
import type { Entity } from '../../types'

const ent = (id: string, over: Partial<Entity> = {}): Entity => ({
  id, job_id: 'job-1', value: id, entity_type: 'ttp', context: '', confidence: 0.9,
  mitre_id: null, accepted: null, source: 'llm', ...over,
})

const noop = () => {}

function renderRail(entities: Entity[]) {
  return render(
    <TypeRail entities={entities} activeTypes={[]} toggleType={noop}
              onAcceptAllOfType={noop} onRejectAllOfType={noop} />,
  )
}

describe('TypeRail — rows held for review (ADR-0082)', () => {
  it("counts a held row out of its type's accept, and says where to accept it", () => {
    renderRail([ent('a'), ent('b', { held_reason: 'selection call failed' })])
    const accept = screen.getByText('✓ 1')
    expect(accept.getAttribute('title')).toBe(
      'Accept all 1 pending TTP (1 held for review: accept those on their own cards)')
    expect(screen.getByTitle('Reject all 2 pending TTP')).toBeTruthy()
  })

  it('offers no accept for a type whose only pending rows are held', () => {
    renderRail([ent('b', { held_reason: 'selection call failed' })])
    expect(screen.queryByText(/^✓/)).toBeNull()
    expect(screen.getByTitle('Reject all 1 pending TTP')).toBeTruthy()
  })
})

describe('TypeRail — malware without a relationship (#1394)', () => {
  const malware = [ent('m1', { entity_type: 'malware' }), ent('m2', { entity_type: 'malware' })]

  it('shows the count and toggles the filter when the box is ticked', () => {
    const toggle = vi.fn()
    render(
      <TypeRail entities={malware} activeTypes={[]} toggleType={noop}
                onAcceptAllOfType={noop} onRejectAllOfType={noop}
                unlinkedCount={1} unlinkedActive={false} onToggleUnlinked={toggle} />,
    )
    const box = screen.getByRole('checkbox', { name: 'Malware without a relationship (1)' })
    expect(box).toBeEnabled()
    expect(box).not.toBeChecked()
    fireEvent.click(box)
    expect(toggle).toHaveBeenCalledTimes(1)
  })

  it('is disabled while the count is unknown', () => {
    render(
      <TypeRail entities={malware} activeTypes={[]} toggleType={noop}
                onAcceptAllOfType={noop} onRejectAllOfType={noop}
                unlinkedCount={null} onToggleUnlinked={noop} />,
    )
    expect(screen.getByRole('checkbox', { name: /Malware without a relationship/ })).toBeDisabled()
  })

  it('is disabled and says why when the answer is suspended', () => {
    render(
      <TypeRail entities={malware} activeTypes={[]} toggleType={noop}
                onAcceptAllOfType={noop} onRejectAllOfType={noop}
                unlinkedCount={null} unlinkedSuspended="relations_disabled" onToggleUnlinked={noop} />,
    )
    expect(screen.getByRole('checkbox', { name: /Malware without a relationship/ })).toBeDisabled()
    expect(screen.getByText('Stage 3 did not run on this report, so its relations are not known.')).toBeInTheDocument()
  })

  it('is absent without a toggle', () => {
    render(<TypeRail entities={malware} activeTypes={[]} toggleType={noop}
                     onAcceptAllOfType={noop} onRejectAllOfType={noop} />)
    expect(screen.queryByRole('checkbox')).toBeNull()
  })

  it('turns the by-type bulk buttons off while the filter is on', () => {
    render(
      <TypeRail entities={malware} activeTypes={[]} toggleType={noop}
                onAcceptAllOfType={noop} onRejectAllOfType={noop}
                unlinkedCount={1} unlinkedActive onToggleUnlinked={noop} bulkDisabled />,
    )
    expect(screen.getByRole('checkbox', { name: /Malware without a relationship/ })).toBeChecked()
    expect(screen.getByText('✓ 2').closest('button')).toBeDisabled()
    const offTitles = screen.getAllByTitle(/Off while the malware filter is on/)
    expect(offTitles).toHaveLength(2)
    for (const el of offTitles) expect(el.closest('button')).toBeDisabled()
  })
})
