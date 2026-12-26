import { describe, it, expect, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import MarginaliaCard from './MarginaliaCard'
import type { Entity } from '../../types'
import type { NoIndicator } from './noIndicator'

const entity = (over: Partial<Entity> = {}): Entity => ({
  id: 'e1', job_id: 'job-1', value: 'APT29', entity_type: 'threat_actor', context: '', confidence: 0.9,
  mitre_id: null, accepted: null, source: 'llm',
  ...over,
})

function renderCard(e: Entity = entity(), noIndicator?: NoIndicator) {
  return render(
    <MarginaliaCard
      entity={e} collapsed={false} focused={false} noIndicator={noIndicator}
      onClick={vi.fn()} onToggleCollapse={vi.fn()}
      onAccept={vi.fn()} onReject={vi.fn()} onReset={vi.fn()} onChangeType={vi.fn()}
    />,
  )
}

describe('MarginaliaCard — why there is no Indicator (#958)', () => {
  it('shows the role and its passage as text', () => {
    renderCard(entity(), { text: 'the report cites this value as the victim or the target', passage: '<img src=x> was hit' })
    expect(screen.getByText(/cites this value as the victim or the target/)).toBeInTheDocument()
    expect(screen.getByText('“<img src=x> was hit”')).toBeInTheDocument()
  })

  it('shows nothing when there is no reason', () => {
    renderCard()
    expect(screen.queryByText(/No Indicator/)).toBeNull()
  })
})

const popupIsOpen = () => document.querySelector('.type-picker-popup') !== null

// #563: the "⋯" type menu closes on Escape, as it does on a click outside, a scroll and a resize.
describe('MarginaliaCard — type menu (#563)', () => {
  it('closes the type menu on Escape', () => {
    renderCard()
    fireEvent.click(screen.getByTitle('Change type'))
    expect(popupIsOpen()).toBe(true)

    fireEvent.keyDown(document, { key: 'Escape' })
    expect(popupIsOpen()).toBe(false)
  })

  it('leaves the type menu open on another key', () => {
    renderCard()
    fireEvent.click(screen.getByTitle('Change type'))

    fireEvent.keyDown(document, { key: 'Enter' })
    expect(popupIsOpen()).toBe(true)
  })

  it('closes the type menu on a click outside it', () => {
    renderCard()
    fireEvent.click(screen.getByTitle('Change type'))

    fireEvent.click(document.body)
    expect(popupIsOpen()).toBe(false)
  })
})
