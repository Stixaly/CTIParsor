// Issue #1629 — RelationshipOverlay recomputed every mark box and set state on each
// scroll event. A burst of scroll events must cost one recompute per frame, not one each.

import { describe, it, expect, vi, beforeAll, afterAll } from 'vitest'
import { render } from '@testing-library/react'
import DocumentReader from '../components/review/DocumentReader'
import type { Entity, Relationship } from '../types'

const ent = (over: Partial<Entity>): Entity => ({
  job_id: 'j1', context: '', confidence: 1, mitre_id: null, accepted: true, source: 'ioc', ...over,
} as Entity)

const evil = ent({ id: 'e1', value: 'evil.com', entity_type: 'domain' })
const ip = ent({ id: 'e2', value: '203.0.113.7', entity_type: 'ipv4' })

const rel = {
  id: 'r1', job_id: 'j1', source_value: 'evil.com', target_value: '203.0.113.7',
  relationship_type: 'communicates_with', confidence: 1, accepted: true, evidence_text: null,
} as Relationship

const TEXT = 'The actor used evil.com to reach 203.0.113.7 during the campaign.'

// jsdom has no layout: give the document and each mark a fixed box.
const rectFor = (el: Element) => {
  let left = 0, top = 0, width = 0, height = 0
  if (el.classList.contains('doc')) { width = 800; height = 600 }
  if (el.tagName === 'MARK') {
    height = 16
    if (el.getAttribute('data-eid') === 'e1') { left = 100; top = 100; width = 80 }
    if (el.getAttribute('data-eid') === 'e2') { left = 300; top = 200; width = 100 }
  }
  return { left, top, width, height, right: left + width, bottom: top + height, x: left, y: top, toJSON() { return this } } as DOMRect
}

describe('#1629 RelationshipOverlay — scroll recomputes once per frame', () => {
  const originalRect = HTMLElement.prototype.getBoundingClientRect
  const originalRO = (globalThis as { ResizeObserver?: unknown }).ResizeObserver
  let docReads = 0

  beforeAll(() => {
    HTMLElement.prototype.getBoundingClientRect = function () {
      if (this.classList.contains('doc')) docReads++
      return rectFor(this)
    }
    Element.prototype.scrollIntoView = vi.fn()
    ;(globalThis as { ResizeObserver?: unknown }).ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    }
  })

  afterAll(() => {
    HTMLElement.prototype.getBoundingClientRect = originalRect
    ;(globalThis as { ResizeObserver?: unknown }).ResizeObserver = originalRO
  })

  it('reads the document box once for a burst of scroll events, after the frame', async () => {
    render(
      <DocumentReader
        text={TEXT}
        entities={[evil, ip]}
        highlightStyle="underline"
        focusedId={null}
        setFocusedId={() => {}}
        setHoverEntity={() => {}}
        onAccept={() => {}}
        onReject={() => {}}
        onReset={() => {}}
        onChangeType={() => {}}
        onCreate={() => {}}
        onMarkShiftClick={() => {}}
        onMarkDragStart={() => {}}
        onSelectionRelate={() => {}}
        relEvidence={[]}
        relsForOverlay={[rel]}
        showRelArrows={true}
        focusedRelId={null}
      />,
    )
    await new Promise(resolve => requestAnimationFrame(() => resolve(null)))

    docReads = 0
    for (let i = 0; i < 20; i++) window.dispatchEvent(new Event('scroll'))
    expect(docReads).toBe(0)

    await new Promise(resolve => requestAnimationFrame(() => resolve(null)))
    expect(docReads).toBe(1)
  })
})
