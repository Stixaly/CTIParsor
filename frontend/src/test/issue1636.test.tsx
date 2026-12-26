// Issue #1636 — TriageTable started a 4 s timer for the copy note and never cleared it
// when the table unmounted, so the timer outlived the component.

import { describe, it, expect, vi, afterEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import TriageTable from '../components/TriageTable'
import type { Entity } from '../types'

const ENTITY = {
  id: 'e-dom', job_id: 'job-1', value: 'evil-c2-domain.ru', entity_type: 'domain',
  context: '', confidence: 0.7, mitre_id: null, accepted: null, source: 'regex',
  decision_origin: null, control_sample: false, mentions: [],
} as Entity

afterEach(() => {
  vi.restoreAllMocks()
})

describe('#1636 TriageTable — the copy note timer is cleared on unmount', () => {
  it('clears the pending copy-note timer when the table unmounts', async () => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: vi.fn().mockResolvedValue(undefined) }, configurable: true,
    })
    const clearSpy = vi.spyOn(globalThis, 'clearTimeout')
    const { unmount } = render(
      <TriageTable
        entities={[ENTITY]}
        rels={[]}
        onAccept={vi.fn()}
        onReject={vi.fn()}
        onReset={vi.fn()}
        onBulkEntities={vi.fn()}
        onBulkRels={vi.fn()}
        entityTypeOf={() => 'domain'}
      />,
    )
    fireEvent.click(screen.getByRole('button', { name: 'Copy defanged value of evil-c2-domain[.]ru' }))
    await waitFor(() => expect(screen.getAllByRole('status').some(s => s.textContent?.includes('Copied the defanged value'))).toBe(true))

    const before = clearSpy.mock.calls.length
    unmount()
    expect(clearSpy.mock.calls.length).toBeGreaterThan(before)
  })
})
