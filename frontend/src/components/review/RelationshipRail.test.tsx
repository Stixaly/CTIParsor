import { describe, it, expect, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import RelationshipRail, { ENDS_BY_NAME_TITLE, type DatePatch } from './RelationshipRail'
import { IMPORTED_TITLE } from './MarginaliaCard'
import { ReadOnlyContext } from './readOnly'
import type { Relationship, TemporalAssertion } from '../../types'

const rel = (over: Partial<Relationship> = {}): Relationship => ({
  id: 'r1',
  job_id: 'job-1',
  source_value: 'APT29',
  relationship_type: 'uses',
  target_value: 'WellMess',
  confidence: 0.9,
  accepted: null,
  evidence_text: null,
  ...over,
} as Relationship)

const noop = () => {}
const noopNum = (_x: number, _y: number) => {}

function renderRail(rels: Relationship[], onChangeDates: (id: string, patch: DatePatch) => void = noop) {
  return render(
    <RelationshipRail
      rels={rels}
      onAccept={noop}
      onReject={noop}
      onReset={noop}
      onJump={noop}
      onChangeType={noop}
      onChangeDates={onChangeDates}
      showInDoc={false}
      setShowInDoc={noop}
      onNewRelationship={noopNum}
    />,
  )
}

describe('RelationshipRail — relationship dates (ADR-0063)', () => {
  it('shows a "+ dates" prompt when no dates are set', () => {
    renderRail([rel()])
    expect(screen.getByText('+ dates')).toBeTruthy()
  })

  it('shows each bound at its own precision, never padded', () => {
    renderRail([rel({ start_time: '2022-11', stop_time: '2023-03-01T10:00:00+00:00' })])
    expect(screen.getByText('2022-11 → 2023-03-01 10:00')).toBeTruthy()
  })

  it('shows a partial range with "?" for the missing bound', () => {
    renderRail([rel({ start_time: '2022', stop_time: null })])
    expect(screen.getByText('2022 → ?')).toBeTruthy()
  })

  it('clicking the dates badge reveals a start and an end field that take any precision', async () => {
    const user = userEvent.setup()
    renderRail([rel()])
    await user.click(screen.getByText('+ dates'))
    expect(screen.getByLabelText('start')).toBeTruthy()
    expect(screen.getByLabelText('end')).toBeTruthy()
    expect(document.querySelectorAll('input[type="date"]').length).toBe(0)
  })

  it('commits on Enter, sends only the bound that changed, never per keystroke', async () => {
    const user = userEvent.setup()
    const onChangeDates = vi.fn()
    renderRail([rel({ id: 'r1', start_time: null, stop_time: '2023-03' })], onChangeDates)
    await user.click(screen.getByText('? → 2023-03'))
    await user.type(screen.getByLabelText('start'), '2022-11')
    expect(onChangeDates).not.toHaveBeenCalled()
    await user.keyboard('{Enter}')
    expect(onChangeDates).toHaveBeenCalledTimes(1)
    expect(onChangeDates).toHaveBeenCalledWith('r1', { start_time: '2022-11' })
  })

  it('clearing a bound sends null for that bound only; leaving it untouched sends nothing', async () => {
    const user = userEvent.setup()
    const onChangeDates = vi.fn()
    renderRail([rel({ id: 'r1', start_time: '2021', stop_time: '2023' })], onChangeDates)
    await user.click(screen.getByText('2021 → 2023'))
    await user.click(screen.getByLabelText('end'))
    await user.tab()                                   // blur without a change
    expect(onChangeDates).not.toHaveBeenCalled()
    await user.clear(screen.getByLabelText('start'))
    await user.tab()
    expect(onChangeDates).toHaveBeenCalledWith('r1', { start_time: null })
  })

  it('lists every date with its status, and says why one is not verified', () => {
    const times: TemporalAssertion[] = [
      { id: 'a', role: 'start', time_text: 'since March 2023', value: '2023-03', precision: 'month',
        status: 'verified', origin: 'llm' },
      { id: 'b', role: 'within', time_text: 'last month', alternatives: ['2026-08'],
        status: 'unresolved', reason: 'weak_anchor', origin: 'llm' },
    ]
    renderRail([rel({ times })])
    expect(screen.getByText('“since March 2023”')).toBeTruthy()
    expect(screen.getByText('verified')).toBeTruthy()
    const unresolved = screen.getByText('unresolved').closest('li') as HTMLElement
    expect(unresolved.title).toContain('only the file timestamp is known')
    expect(unresolved.title).toContain('2026-08')
  })

  it('says that the percentage is a score and not the chance that the link is right (#1364)', () => {
    renderRail([rel({ confidence: 0.9 })])
    expect(screen.getByText('90%').title).toContain('not the chance that the link is right')
  })

  it('clicking Done exits edit mode', async () => {
    const user = userEvent.setup()
    renderRail([rel()])
    await user.click(screen.getByText('+ dates'))
    expect(screen.getByLabelText('start')).toBeTruthy()
    await user.click(screen.getByTitle('Done'))
    expect(screen.queryByLabelText('start')).toBeNull()
    expect(screen.getByText('+ dates')).toBeTruthy()
  })
})

// ── ADR-0065 — what is left to review, grouped by target ─────────────────────

function renderFull(rels: Relationship[], over: Record<string, unknown> = {}) {
  const props = {
    rels,
    onAccept: vi.fn(), onReject: vi.fn(), onReset: vi.fn(), onJump: vi.fn(),
    onChangeType: vi.fn(), onChangeDates: vi.fn(),
    showInDoc: false, setShowInDoc: vi.fn(), onNewRelationship: vi.fn(),
    onBulk: vi.fn(),
    ...over,
  }
  render(<RelationshipRail {...props} />)
  return props
}

describe('RelationshipRail — review groups (ADR-0065)', () => {
  const byDefault = (id: string, src: string, tgt: string) =>
    rel({ id, source_value: src, target_value: tgt, accepted: true, decision_origin: 'default' })

  it('lists rows the pipeline accepted by default under "to review", with a chip', () => {
    renderFull([byDefault('r1', 'APT29', 'WellMess'),
                rel({ id: 'r2', accepted: true, decision_origin: 'human' })])
    expect(screen.getByRole('button', { name: /to review 1/ })).toBeTruthy()
    expect(screen.getByRole('button', { name: /accepted 1/ })).toBeTruthy()
    expect(screen.getByText('default')).toBeTruthy()
  })

  it('groups the rows sharing a target and decides a group in one call', async () => {
    const user = userEvent.setup()
    const props = renderFull([
      byDefault('r1', 'APT29', 'WellMess'),
      byDefault('r2', 'Cozy Bear', 'wellmess'),     // same target, other case
      byDefault('r3', 'APT29', 'Ukraine'),
    ])
    const group = screen.getByRole('group', { name: 'Relationships to WellMess' })
    expect(group.textContent).toContain('2 relationships')
    await user.click(screen.getByTitle('Accept these 2 relationships'))
    expect(props.onBulk).toHaveBeenCalledWith(['r1', 'r2'], 'accept')
    // A row alone under its target gets no group header.
    expect(screen.queryByRole('group', { name: 'Relationships to Ukraine' })).toBeNull()
  })

  it('can be shown flat again', async () => {
    const user = userEvent.setup()
    renderFull([byDefault('r1', 'A', 'X'), byDefault('r2', 'B', 'X')])
    await user.click(screen.getByRole('button', { name: 'by target' }))
    expect(screen.queryByRole('group')).toBeNull()
  })

  it('✓ on a row accepted by default confirms it instead of resetting it', async () => {
    const user = userEvent.setup()
    const props = renderFull([byDefault('r1', 'APT29', 'WellMess')])
    await user.click(screen.getByTitle('Confirm (accepted by default, not reviewed)'))
    expect(props.onAccept).toHaveBeenCalledWith('r1')
    expect(props.onReset).not.toHaveBeenCalled()
  })
})

describe('RelationshipRail — claims held for review (ADR-0082)', () => {
  it('says a held claim waits for this card, and why', () => {
    renderRail([rel({ held_reason: 'quote not found in the text' })])
    const badge = screen.getByText('held')
    expect(badge.getAttribute('title')).toContain('quote not found in the text')
    expect(badge.getAttribute('title')).toContain('Not in the bundle until you accept it')
  })

  it('shows no badge once the claim is decided, nor on a claim nobody held', () => {
    renderRail([rel({ id: 'r1', held_reason: 'verification call failed', accepted: true }),
                rel({ id: 'r2', target_value: 'SUNBURST' })])
    expect(screen.queryByText('held')).toBeNull()
  })
})

// ── ADR-0090 — relationships from the analyst's STIX 2.1 bundle ──────────────

describe('RelationshipRail — the STIX bundle filter (ADR-0090)', () => {
  it('shows the bundle filter only when some row has a bundle status', () => {
    renderFull([rel({ id: 'r1' })])
    expect(screen.queryByRole('group', { name: 'Filter by STIX bundle' })).toBeNull()
  })

  it('combines the bundle filter with the tabs: both apply', async () => {
    const user = userEvent.setup()
    renderFull([
      rel({ id: 'r1', target_value: 'WellMess', enrichment_status: 'new' }),
      rel({ id: 'r2', target_value: 'Ukraine', enrichment_status: 'matched' }),
      rel({ id: 'r3', target_value: 'Emotet', enrichment_status: 'new', accepted: true, decision_origin: 'human' }),
    ])
    // "to review" (the default tab) with "+ New": r1 only.
    await user.click(screen.getByRole('button', { name: /^\+ New/ }))
    expect(screen.getByRole('button', { name: 'WellMess' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Ukraine' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Emotet' })).toBeNull()

    // "accepted" with "+ New": r3 only.
    await user.click(screen.getByRole('button', { name: /^accepted/ }))
    expect(screen.getByRole('button', { name: 'Emotet' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'WellMess' })).toBeNull()

    // "accepted" with "In STIX": nothing, and the rail says so.  The tab has
    // rows; the bundle segment is what empties the list.
    await user.click(screen.getByRole('button', { name: /^In STIX/ }))
    expect(screen.getByText('No relationship matches these filters.')).toBeTruthy()
    expect(screen.queryByText(/All caught up/)).toBeNull()
  })

  it('says all is caught up when the tab alone leaves nothing', async () => {
    const user = userEvent.setup()
    renderFull([rel({ id: 'r1', enrichment_status: 'new', accepted: true, decision_origin: 'human' })])
    // "to review" is empty here, and no row is in it for any segment.
    await user.click(screen.getByRole('button', { name: /^In STIX/ }))
    expect(screen.getByText('All caught up. Nothing in "to review."')).toBeTruthy()
    expect(screen.queryByText('No relationship matches these filters.')).toBeNull()
  })
})

describe('RelationshipRail — a relationship the bundle supplied (ADR-0090)', () => {
  const imported = (over: Partial<Relationship> = {}) =>
    rel({ id: 'r-imp', enrichment_status: 'baseline_in_text', accepted: true,
          decision_origin: 'baseline_stix', ...over })

  it('keeps its verb and dates read-only, and says why', () => {
    renderFull([imported({ start_time: '2021', stop_time: null })])
    fireEvent.click(screen.getByRole('button', { name: /^accepted/ }))
    const verb = screen.getByRole('button', { name: /^uses/ })
    expect(verb).toBeDisabled()
    expect(verb.getAttribute('title')).toBe(IMPORTED_TITLE)
    const dates = screen.getByRole('button', { name: '2021 → ?' })
    expect(dates).toBeDisabled()
    expect(dates.getAttribute('title')).toBe(IMPORTED_TITLE)
    // Accept and reject stay.
    expect(screen.getByTitle('Accept')).toBeEnabled()
    expect(screen.getByTitle('Reject')).toBeEnabled()
  })

  it('shows no dates control on an imported relationship that has none', () => {
    renderFull([imported()])
    fireEvent.click(screen.getByRole('button', { name: /^accepted/ }))
    expect(screen.queryByText('+ dates')).toBeNull()
    expect(screen.queryByRole('button', { name: /→/ })).toBeNull()
  })

  it('leaves the verb and dates of a row that is not imported editable', () => {
    renderFull([rel({ id: 'r1', enrichment_status: 'new' })])
    expect(screen.getByRole('button', { name: /^uses/ })).toBeEnabled()
    expect(screen.getByRole('button', { name: '+ dates' })).toBeEnabled()
  })

  it('says a matched relationship whose two ends came from the bundle names got them so', () => {
    renderFull([rel({ id: 'r1', enrichment_status: 'matched', accepted: null })],
               { getEntityEnrichment: (v: string) => (v === 'APT29' || v === 'WellMess' ? 'baseline_only' : null) })
    expect(screen.getByText('in STIX').getAttribute('title')).toBe(ENDS_BY_NAME_TITLE)
  })

  it('keeps the standard title when only one end came from the bundle names', () => {
    renderFull([rel({ id: 'r1', enrichment_status: 'matched', accepted: null })],
               { getEntityEnrichment: (v: string) => (v === 'APT29' ? 'baseline_only' : 'matched') })
    expect(screen.getByText('in STIX').getAttribute('title')).toBe('Already in the supplied STIX bundle')
  })

  // #561: an IoC → technique pair offers only `indicates`; the current verb (uses) is still selectable
  it('keeps the current verb selectable when the pair does not suggest it (#561)', () => {
    renderFull([rel({ id: 'r1', source_value: '1.2.3.4', target_value: 'T1059', relationship_type: 'uses' })],
               { getEntityType: (v: string) => (v === '1.2.3.4' ? 'ipv4' : 'ttp') })
    fireEvent.click(screen.getByRole('button', { name: /uses/ }))
    const select = screen.getByRole('combobox') as HTMLSelectElement
    expect(select.value).toBe('uses')
    expect(Array.from(select.options).map(o => o.value)).toContain('uses')
  })
})

// #829 — the resize handle: a cancelled pointer ends the drag, and a second drag
// does not leave the first one's listeners behind.
describe('RelationshipRail — the resize handle (#829)', () => {
  const resizeHandle = () => document.querySelector('.rel-resize') as HTMLElement
  const railClass = () => document.querySelector('.rel-rail') as HTMLElement
  const pointerMovesOf = (spy: { mock: { calls: unknown[][] } }) =>
    spy.mock.calls.filter(([t]) => t === 'pointermove').map(([, fn]) => fn)

  it('stops the drag when the browser cancels the pointer', () => {
    renderFull([rel()])
    fireEvent.pointerDown(resizeHandle(), { clientY: 200 })
    expect(railClass()).toHaveClass('rel-dragging')
    fireEvent.pointerCancel(window)
    expect(railClass()).not.toHaveClass('rel-dragging')
  })

  it('removes the first drag listeners when a second drag starts before the first ends', () => {
    const add = vi.spyOn(window, 'addEventListener')
    const remove = vi.spyOn(window, 'removeEventListener')
    renderFull([rel()])
    fireEvent.pointerDown(resizeHandle(), { clientY: 200 })
    fireEvent.pointerDown(resizeHandle(), { clientY: 220 })
    fireEvent.pointerUp(window)
    const removed = pointerMovesOf(remove)
    expect(pointerMovesOf(add).filter(fn => !removed.includes(fn))).toEqual([])
    expect(railClass()).not.toHaveClass('rel-dragging')
  })

  it('removes the drag listeners when the rail unmounts during a drag', () => {
    const add = vi.spyOn(window, 'addEventListener')
    const remove = vi.spyOn(window, 'removeEventListener')
    const { unmount } = render(
      <RelationshipRail
        rels={[rel()]} onAccept={noop} onReject={noop} onReset={noop} onJump={noop}
        onChangeType={noop} onChangeDates={noop} showInDoc={false} setShowInDoc={noop}
        onNewRelationship={noopNum}
      />,
    )
    fireEvent.pointerDown(resizeHandle(), { clientY: 200 })
    fireEvent.pointerDown(resizeHandle(), { clientY: 220 })
    unmount()
    const removed = pointerMovesOf(remove)
    expect(pointerMovesOf(add).filter(fn => !removed.includes(fn))).toEqual([])
  })
})

describe('RelationshipRail — folded while the report has no relationship', () => {
  const rail = (rels: Relationship[]) => (
    <RelationshipRail
      rels={rels} onAccept={noop} onReject={noop} onReset={noop} onJump={noop}
      onChangeType={noop} onChangeDates={noop} showInDoc={false} setShowInDoc={noop}
      onNewRelationship={noopNum}
    />
  )
  const toggle = () => screen.getByRole('button', { name: /^(Expand|Collapse) relationships$/ })

  it('starts folded when empty, keeps its header, and opens on a click', async () => {
    render(rail([]))
    expect(toggle()).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByText(/All caught up/)).toBeNull()
    expect(screen.getByRole('button', { name: 'New' })).toBeInTheDocument()
    await userEvent.setup().click(toggle())
    expect(toggle()).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByText(/All caught up/)).toBeInTheDocument()
  })

  it('starts open when the report has relationships', () => {
    render(rail([rel()]))
    expect(toggle()).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByText('WellMess')).toBeInTheDocument()
  })

  it('opens when a first relationship is added', () => {
    const { rerender } = render(rail([]))
    rerender(rail([rel()]))
    expect(toggle()).toHaveAttribute('aria-expanded', 'true')
  })

  it('keeps the choice of the analyst when the rows change', async () => {
    const { rerender } = render(rail([rel()]))
    await userEvent.setup().click(toggle())
    rerender(rail([rel(), rel({ id: 'r2' })]))
    expect(toggle()).toHaveAttribute('aria-expanded', 'false')
  })
})

describe('RelationshipRail — assertion status badge (ADR-0119, #954)', () => {
  it('shows a "denied" chip when the text denies the relationship', () => {
    renderRail([rel({ assertion: { polarity: 'denied', modality: 'certain', epoch: 'current', source: 'report' } })])
    const chip = screen.getByText('denied')
    expect(chip).toBeTruthy()
    expect(chip.className).toContain('rel-assertion-denied')
    expect(chip.title).toContain('DENIES')
  })

  it('shows the modality with its founding word when it is not certain', () => {
    renderRail([rel({ assertion: { polarity: 'affirmed', modality: 'hypothetical', modality_word: 'may',
                                    epoch: 'current', source: 'report' } })])
    const chip = screen.getByText('hypothetical (“may”)')
    expect(chip).toBeTruthy()
    expect(chip.title).toContain('“may”')
  })

  it('shows a past claim and the third party it comes from', () => {
    renderRail([rel({ assertion: { polarity: 'affirmed', modality: 'certain', epoch: 'past',
                                    source: 'named_third_party', source_name: 'Vendor Z' } })])
    expect(screen.getByText('past · according to Vendor Z')).toBeInTheDocument()
  })

  it('says a third party when the claim does not name it', () => {
    renderRail([rel({ assertion: { polarity: 'affirmed', modality: 'certain', epoch: 'current',
                                    source: 'named_third_party', source_name: null } })])
    expect(screen.getByText('according to a third party')).toBeInTheDocument()
  })

  it('shows no chip for the explicit default status', () => {
    const { container } = renderRail([rel({ assertion: { polarity: 'affirmed', modality: 'certain',
                                                         epoch: 'current', source: 'report' } })])
    expect(container.querySelector('.rel-assertion')).toBeNull()
  })

  it('shows no chip when the row has no status (stored before v0028)', () => {
    const { container } = renderRail([rel({ assertion: null })])
    expect(container.querySelector('.rel-assertion')).toBeNull()
  })

  it('renders the report-sourced word as escaped text, never as markup', () => {
    renderRail([rel({ assertion: { polarity: 'affirmed', modality: 'probable',
                                    modality_word: '<img src=x onerror=alert(1)>' } })])
    expect(screen.queryByRole('img')).toBeNull()
    expect(document.querySelector('.rel-assertion')?.innerHTML).toContain('&lt;img')
  })
})

// ── ADR-0146 — generic links held for want of a precise verb ─────────────────

const GENERIC = 'generic link: the model named no precise relationship'
const genericRel = (over: Partial<Relationship> = {}) =>
  rel({ accepted: null, held_reason: GENERIC, ...over })

// STIX lists delivers and drops for tool > malware; location > tool lists nothing.
const KINDS: Record<string, string> = {
  Mimikatz: 'tool', Cobalt: 'tool', WellMess: 'malware', SUNBURST: 'malware', Ukraine: 'location',
}
const kindOf = (v: string) => KINDS[v]

function railProps(rels: Relationship[], over: Record<string, unknown> = {}) {
  return {
    rels,
    onAccept: vi.fn(), onReject: vi.fn(), onReset: vi.fn(), onJump: vi.fn(),
    onChangeType: vi.fn(), onChangeDates: vi.fn(),
    showInDoc: false, setShowInDoc: vi.fn(), onNewRelationship: vi.fn(),
    onBulk: vi.fn(), getEntityType: kindOf,
    ...over,
  }
}

describe('RelationshipRail — generic links held for want of a verb (ADR-0146)', () => {
  const g1 = () => genericRel({ id: 'g1', source_value: 'Mimikatz', target_value: 'WellMess' })
  const g2 = () => genericRel({ id: 'g2', source_value: 'Cobalt', target_value: 'Ukraine' })
  const other = () => rel({ id: 'h1', source_value: 'APT29', target_value: 'SUNBURST',
    held_reason: 'quote not found in the text' })

  it('names the link with a button per precise verb of the pair, never related-to', () => {
    render(<RelationshipRail {...railProps([g1()])} />)
    expect(screen.getByText('Name the link:')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Accept as delivers' })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Accept as drops' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Accept as related-to' })).toBeNull()
  })

  it('a click on a verb names the link with it', async () => {
    const user = userEvent.setup()
    const props = railProps([g1()])
    render(<RelationshipRail {...props} />)
    await user.click(screen.getByRole('button', { name: 'Accept as drops' }))
    expect(props.onChangeType).toHaveBeenCalledWith('g1', 'drops')
  })

  it('shows no verb buttons when the pair is unknown', () => {
    render(<RelationshipRail {...railProps([g1()], { getEntityType: () => undefined })} />)
    expect(screen.queryByText('Name the link:')).toBeNull()
    expect(screen.getByText('held')).toBeTruthy()
  })

  it('shows no verb buttons when the pair allows no precise verb', () => {
    render(<RelationshipRail {...railProps([genericRel({ source_value: 'Ukraine', target_value: 'Cobalt' })])} />)
    expect(screen.queryByText('Name the link:')).toBeNull()
  })

  it('shows no verb buttons on a row held for another reason', () => {
    render(<RelationshipRail {...railProps([other()], { getEntityType: kindOf })} />)
    expect(screen.queryByText('Name the link:')).toBeNull()
    expect(screen.getByText('held')).toBeTruthy()
  })

  it('shows no verb buttons, and no bulk reject, to a reader', async () => {
    const user = userEvent.setup()
    render(
      <ReadOnlyContext.Provider value={true}>
        <RelationshipRail {...railProps([g1(), other()])} />
      </ReadOnlyContext.Provider>,
    )
    expect(screen.queryByText('Name the link:')).toBeNull()
    await user.click(screen.getByRole('button', { name: 'generic 1' }))
    expect(screen.queryByRole('button', { name: 'Reject all 1' })).toBeNull()
  })

  it('filters to the generic links and counts them', async () => {
    const user = userEvent.setup()
    render(<RelationshipRail {...railProps([g1(), g2(), other()])} />)
    const filter = screen.getByRole('button', { name: 'generic 2' })
    expect(filter.getAttribute('aria-pressed')).toBe('false')
    expect(screen.getByText('SUNBURST')).toBeTruthy()
    await user.click(filter)
    expect(filter.getAttribute('aria-pressed')).toBe('true')
    expect(screen.queryByText('SUNBURST')).toBeNull()
    expect(screen.getByText('Ukraine')).toBeTruthy()
  })

  it('rejects in bulk only the generic links on screen, once confirmed', async () => {
    const user = userEvent.setup()
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
    const props = railProps([g1(), g2(), other()])
    render(<RelationshipRail {...props} />)
    await user.click(screen.getByRole('button', { name: 'generic 2' }))
    await user.click(screen.getByRole('button', { name: 'Reject all 2' }))
    expect(confirm).toHaveBeenCalledTimes(1)
    expect(props.onBulk).toHaveBeenCalledWith(['g1', 'g2'], 'reject')
    confirm.mockRestore()
  })

  it('rejects nothing when the confirmation is refused', async () => {
    const user = userEvent.setup()
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    const props = railProps([g1(), other()])
    render(<RelationshipRail {...props} />)
    await user.click(screen.getByRole('button', { name: 'generic 1' }))
    await user.click(screen.getByRole('button', { name: 'Reject all 1' }))
    expect(props.onBulk).not.toHaveBeenCalled()
    confirm.mockRestore()
  })

  it('switches its filter off when the last generic link is decided', async () => {
    const user = userEvent.setup()
    const props = railProps([g1(), other()])
    const { rerender } = render(<RelationshipRail {...props} />)
    await user.click(screen.getByRole('button', { name: 'generic 1' }))
    expect(screen.queryByText('SUNBURST')).toBeNull()
    rerender(<RelationshipRail {...props}
      rels={[{ ...g1(), accepted: true, decision_origin: 'human_bulk', held_reason: null }, other()]} />)
    expect(screen.queryByRole('button', { name: /^generic/ })).toBeNull()
    expect(screen.getByText('SUNBURST')).toBeTruthy()
    expect(screen.queryByText(/No relationship matches/)).toBeNull()
  })
})
