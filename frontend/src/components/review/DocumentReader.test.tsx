import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { cloneElement } from 'react'
import { render, fireEvent } from '@testing-library/react'
import DocumentReader from './DocumentReader'
import type { Entity } from '../../types'

// A SHA-256 as a narrow PDF table cell wraps it: three fragments separated by
// blank lines.  Every hash in a real extracted report looks like this — the
// stored value is de-wrapped, the document text is not.
const HASH = '2ab684d93c1553fada97188a97e78589deee2a7bacff905564f3a35a1b2c3d4e'
const WRAPPED = `${HASH.slice(0, 26)}\n\n${HASH.slice(26, 52)}\n\n${HASH.slice(52)}`

const entity = (over: Partial<Entity> = {}): Entity => ({
  id: 'e1',
  value: HASH,
  entity_type: 'sha256',
  context: '',
  confidence: 1,
  mitre_id: null,
  accepted: null,
  source: 'ioc',
  ...over,
} as Entity)

const noop = () => {}

type Extra = { focusedId?: string | null; onEntityNotInText?: (id: string) => void; relEvidence?: string[] }

const readerElement = (text: string, entities: Entity[], extra: Extra = {}) => (
  <DocumentReader
    text={text}
    entities={entities}
    highlightStyle="underline"
    focusedId={extra.focusedId ?? null}
    onEntityNotInText={extra.onEntityNotInText}
    setFocusedId={noop}
    setHoverEntity={noop}
    onAccept={noop}
    onReject={noop}
    onReset={noop}
    onChangeType={noop}
    onCreate={noop}
    onMarkShiftClick={noop}
    onMarkDragStart={noop}
    onSelectionRelate={noop}
    relEvidence={extra.relEvidence ?? []}
    relsForOverlay={[]}
    showRelArrows={false}
  />
)

function renderReader(text: string, entities: Entity[], extra: Extra = {}) {
  return render(readerElement(text, entities, extra))
}

describe('DocumentReader — wrapped hash highlighting', () => {
  // jsdom has no layout, so scrollIntoView is not implemented.
  beforeEach(() => {
    Element.prototype.scrollIntoView = vi.fn()
  })

  it('highlights each fragment of a wrapped hash, not the gaps between them', () => {
    const { container } = renderReader(`File Hash\n\n${WRAPPED}\n\nmeshagent.exe`, [entity()])
    const marks = [...container.querySelectorAll('mark')]
    expect(marks).toHaveLength(3)
    // No mark may contain whitespace: a mark spanning the wrap paints the gap
    // between the lines and, in the PDF view, the cells beside the hash.
    for (const mark of marks) {
      expect(mark.textContent).not.toMatch(/\s/)
    }
    expect(marks.map(m => m.textContent).join('')).toBe(HASH)
  })

  it('points every fragment at the same entity', () => {
    const { container } = renderReader(WRAPPED, [entity()])
    const ids = [...container.querySelectorAll('mark')].map(m => m.getAttribute('data-eid'))
    expect(ids).toEqual(['e1', 'e1', 'e1'])
  })

  it('keeps the paragraph breaks a wrapped hash sits on, and highlights inside them', () => {
    // The gaps are blank lines, so they must still break paragraphs — and each
    // fragment must stay highlighted once split.  A single range across the wrap
    // put the blank lines inside the <mark>, and the paragraph splitter (which
    // only understands plain text runs) then dropped the <mark> altogether: the
    // hash rendered as ordinary unhighlighted text with no way to click it.
    const { container } = renderReader(`File Hash\n\n${WRAPPED}\n\nmeshagent.exe`, [entity()])
    const paras = [...container.querySelectorAll('p.doc-para')]
    expect(paras.map(p => p.textContent)).toEqual([
      'File Hash',
      HASH.slice(0, 26),
      HASH.slice(26, 52),
      HASH.slice(52),
      'meshagent.exe',
    ])
    // The three hash paragraphs carry the highlight; the text rows do not.
    expect(paras.map(p => p.querySelector('mark')?.textContent ?? null)).toEqual([
      null,
      HASH.slice(0, 26),
      HASH.slice(26, 52),
      HASH.slice(52),
      null,
    ])
  })

  it('highlights a hash wrapped on blank lines at all', () => {
    // Every hash extracted from a real PDF report wraps on blank lines, so this
    // is the common case, not an edge case.
    const { container } = renderReader(WRAPPED, [entity()])
    expect(container.querySelectorAll('mark').length).toBeGreaterThan(0)
  })

  it('scrolls to the first line of a wrapped hash when the entity is focused', () => {
    // Clicking a SHA-256 in the entity rail sets focusedId; the reader must
    // scroll to the occurrence and NOT fall back to the "not found in text"
    // hint, which is what happened while the wrapped hash had no <mark>.
    const notInText = vi.fn()
    const { container } = renderReader(
      `File Hash\n\n${WRAPPED}\n\nmeshagent.exe`,
      [entity()],
      { focusedId: 'e1', onEntityNotInText: notInText },
    )
    expect(notInText).not.toHaveBeenCalled()
    const scrolled = (Element.prototype.scrollIntoView as ReturnType<typeof vi.fn>).mock
      .instances[0] as HTMLElement
    expect(scrolled.tagName).toBe('MARK')
    // The scroll target is the first fragment, so the view lands on the start
    // of the hash rather than partway through it.
    expect(scrolled.textContent).toBe(HASH.slice(0, 26))
    expect(container.querySelectorAll('mark')).toHaveLength(3)
  })

  it('reports a genuinely absent hash as not-in-text', () => {
    const notInText = vi.fn()
    renderReader('Narrative report with no indicator tables.', [entity()], {
      focusedId: 'e1',
      onEntityNotInText: notInText,
    })
    expect(notInText).toHaveBeenCalledWith('e1')
  })

  // issue #447: a rejected entity has no range (buildRanges drops it), so it
  // looked "not in the text".  It is in the text: no hint for it.
  it('does not report a rejected focused entity as not-in-text (issue 447)', () => {
    const notInText = vi.fn()
    renderReader('Narrative report with no indicator tables.', [entity({ accepted: false })], {
      focusedId: 'e1',
      onEntityNotInText: notInText,
    })
    expect(notInText).not.toHaveBeenCalled()
  })

  // The Review page recreates the callback on each decision.  Rejecting the
  // focused entity must not report it, even though the callback changed.
  it('stays silent when the focused entity is rejected and the callback changes (issue 447)', () => {
    const first = vi.fn()
    const second = vi.fn()
    const { rerender } = renderReader('Narrative report with no indicator tables.', [entity()], {
      focusedId: 'e1',
      onEntityNotInText: first,
    })
    expect(first).toHaveBeenCalledWith('e1')
    rerender(readerElement('Narrative report with no indicator tables.', [entity({ accepted: false })], {
      focusedId: 'e1',
      onEntityNotInText: second,
    }))
    expect(second).not.toHaveBeenCalled()
  })

  // Control: an accepted entity that really is absent from the text still gets the hint.
  it('still reports an accepted entity that is absent from the text (issue 447 control)', () => {
    const notInText = vi.fn()
    renderReader('Narrative report with no indicator tables.', [entity({ accepted: true })], {
      focusedId: 'e1',
      onEntityNotInText: notInText,
    })
    expect(notInText).toHaveBeenCalledWith('e1')
  })

  it('still highlights a contiguous hash as a single mark', () => {
    const { container } = renderReader(`File Hash: ${HASH} (SHA-256)`, [entity()])
    const marks = [...container.querySelectorAll('mark')]
    expect(marks).toHaveLength(1)
    expect(marks[0].textContent).toBe(HASH)
  })

  // issue #455: the paragraph splitter pushed the pieces of a split evidence span
  // into plain <span>s, so a proof that crossed a blank line lost rel-ev-hl.
  it('keeps the evidence highlight on every piece of a span split across paragraphs (issue 455)', () => {
    const text = 'Intro line.\n\nThe loader drops payload.\n\nNext paragraph here.'
    const { container } = renderReader(text, [], {
      relEvidence: ['loader drops payload.\n\nNext paragraph'],
    })
    const hl = [...container.querySelectorAll('.rel-ev-hl')]
    expect(hl.map(h => h.textContent)).toEqual(['loader drops payload.', 'Next paragraph'])
    // The pieces are clones of one element: no id may be repeated in the DOM.
    const ids = [...container.querySelectorAll('[id]')].map(el => el.id)
    expect(new Set(ids).size).toBe(ids.length)
  })

  // Control: evidence on a single paragraph is one highlighted span, unchanged.
  it('keeps a single-paragraph evidence span as one highlight (issue 455 control)', () => {
    const { container } = renderReader('Intro.\n\nThe loader drops payload here.', [], {
      relEvidence: ['loader drops payload here'],
    })
    const hl = [...container.querySelectorAll('.rel-ev-hl')]
    expect(hl).toHaveLength(1)
    expect(hl[0].textContent).toBe('loader drops payload here')
  })

  // issue #455: an entity whose value spans a blank line is split into one <mark> per
  // paragraph.  The scroll target was the last piece (each clone carried the ref).
  it('scrolls to the first piece of an entity split across paragraphs (issue 455)', () => {
    const notInText = vi.fn()
    const { container } = renderReader('Intro line.\n\nAPT29\n\nGroup struck again.',
      [entity({ id: 'e2', value: 'APT29\n\nGroup', entity_type: 'threat-actor' })],
      { focusedId: 'e2', onEntityNotInText: notInText })
    expect(notInText).not.toHaveBeenCalled()
    const marks = [...container.querySelectorAll('mark')]
    expect(marks.map(m => m.textContent)).toEqual(['APT29', 'Group'])
    expect(marks.map(m => m.getAttribute('data-eid'))).toEqual(['e2', 'e2'])
    const scrolled = (Element.prototype.scrollIntoView as ReturnType<typeof vi.fn>).mock
      .instances[0] as HTMLElement
    expect(scrolled).toBe(marks[0])
  })

  it('highlights stacked hashes in a column on their own rows', () => {
    const a = 'd41d8cd98f00b204e9800998ecf8427e'
    const b = '5d41402abc4b2a76b9719d911017c592'
    const { container } = renderReader(`File Hash\n\n${a}\n\n${b}\n`, [
      entity({ id: 'a', value: a, entity_type: 'md5' }),
      entity({ id: 'b', value: b, entity_type: 'md5' }),
    ])
    const marks = [...container.querySelectorAll('mark')]
    expect(marks.map(m => m.textContent)).toEqual([a, b])
    expect(marks.map(m => m.getAttribute('data-eid'))).toEqual(['a', 'b'])
  })
})

describe('DocumentReader — a selection proposes whole, outermost mentions (#884)', () => {
  // jsdom has no selection: fake the one the reader reads on mouse up.
  const select = (selected: string) => {
    vi.spyOn(window, 'getSelection').mockReturnValue({
      toString: () => selected,
      rangeCount: 1,
      getRangeAt: () => ({ getBoundingClientRect: () => ({ left: 0, width: 0, bottom: 0 }) }),
      removeAllRanges: () => {},
    } as unknown as Selection)
  }
  const tool = (id: string, value: string): Entity => ({
    id, value, entity_type: 'tool', context: '', confidence: 1,
    mitre_id: null, accepted: null, source: 'test',
  } as Entity)

  afterEach(() => { vi.restoreAllMocks() })

  it('does not propose a name nested in a longer one it sits in', () => {
    const onCreate = vi.fn()
    const onSelectionRelate = vi.fn()
    const text = 'The loader cmd.exe ran.'
    select('cmd.exe')
    const { container } = render(<DocumentReader
      text={text}
      entities={[tool('e1', 'cmd.exe'), tool('e2', 'cmd')]}
      highlightStyle="underline"
      focusedId={null}
      setFocusedId={noop}
      setHoverEntity={noop}
      onAccept={noop}
      onReject={noop}
      onReset={noop}
      onChangeType={noop}
      onCreate={onCreate}
      onMarkShiftClick={noop}
      onMarkDragStart={noop}
      onSelectionRelate={onSelectionRelate}
      relEvidence={[]}
      relsForOverlay={[]}
      showRelArrows={false}
    />)
    fireEvent.mouseUp(container.querySelector('article.doc')!)
    expect(onSelectionRelate).not.toHaveBeenCalled()
    expect(onCreate).toHaveBeenCalledWith('cmd.exe', expect.any(Number), expect.any(Number))
  })

  it('relates the outermost mentions of a selection, not the nested one', () => {
    const onSelectionRelate = vi.fn()
    const text = 'cmd.exe and APT29 ran.'
    select('cmd.exe and APT29')
    const { container } = render(<DocumentReader
      text={text}
      entities={[tool('e2', 'cmd'), tool('e1', 'cmd.exe'), tool('e3', 'APT29')]}
      highlightStyle="underline"
      focusedId={null}
      setFocusedId={noop}
      setHoverEntity={noop}
      onAccept={noop}
      onReject={noop}
      onReset={noop}
      onChangeType={noop}
      onCreate={noop}
      onMarkShiftClick={noop}
      onMarkDragStart={noop}
      onSelectionRelate={onSelectionRelate}
      relEvidence={[]}
      relsForOverlay={[]}
      showRelArrows={false}
    />)
    fireEvent.mouseUp(container.querySelector('article.doc')!)
    expect(onSelectionRelate).toHaveBeenCalledWith(
      expect.objectContaining({ srcId: 'e1', tgtId: 'e3' }))
  })

  it('does not propose a name found inside a word of the selection', () => {
    const onCreate = vi.fn()
    const onSelectionRelate = vi.fn()
    select('APT29 and Windows')
    const { container } = render(<DocumentReader
      text="APT29 and Windows ran."
      entities={[tool('e3', 'APT29'), tool('e4', 'Win')]}
      highlightStyle="underline"
      focusedId={null}
      setFocusedId={noop}
      setHoverEntity={noop}
      onAccept={noop}
      onReject={noop}
      onReset={noop}
      onChangeType={noop}
      onCreate={onCreate}
      onMarkShiftClick={noop}
      onMarkDragStart={noop}
      onSelectionRelate={onSelectionRelate}
      relEvidence={[]}
      relsForOverlay={[]}
      showRelArrows={false}
    />)
    fireEvent.mouseUp(container.querySelector('article.doc')!)
    expect(onSelectionRelate).not.toHaveBeenCalled()
    expect(onCreate).toHaveBeenCalledWith('APT29 and Windows', expect.any(Number), expect.any(Number))
  })
})

describe('DocumentReader — entity lookup by id (#1412)', () => {
  beforeEach(() => {
    Element.prototype.scrollIntoView = vi.fn()
  })

  const tool = (id: string, value: string, over: Partial<Entity> = {}): Entity => ({
    id, value, entity_type: 'tool', context: '', confidence: 1,
    mitre_id: null, accepted: null, source: 'test', ...over,
  } as Entity)

  it('follows a decision that changes between renders (no stale entity)', () => {
    const text = 'The loader is APT29 here.'
    const notInText = vi.fn()
    const { container, rerender } = renderReader(text, [tool('e1', 'APT29')], {
      focusedId: 'e1',
      onEntityNotInText: notInText,
    })
    expect(container.querySelector('mark')!.classList.contains('tok-pending')).toBe(true)

    rerender(readerElement(text, [tool('e1', 'APT29', { accepted: true })], {
      focusedId: 'e1',
      onEntityNotInText: notInText,
    }))
    expect(container.querySelector('mark')!.classList.contains('tok-accepted')).toBe(true)

    // A rejected entity has no mark (buildRanges drops it) and is not reported absent.
    rerender(readerElement(text, [tool('e1', 'APT29', { accepted: false })], {
      focusedId: 'e1',
      onEntityNotInText: notInText,
    }))
    expect(container.querySelector('mark')).toBeNull()
    expect(container.querySelector('p.doc-para')!.textContent).toBe(text)
    expect(notInText).not.toHaveBeenCalled()
  })

  it('keeps the whole text when an entity is filtered out of the list', () => {
    const text = 'APT29 and Lazarus ran.'
    const entities = [tool('e1', 'APT29'), tool('e2', 'Lazarus')]
    const { container, rerender } = renderReader(text, entities)
    expect(container.querySelectorAll('mark')).toHaveLength(2)

    rerender(readerElement(text, [entities[0]]))
    expect(container.querySelectorAll('mark')).toHaveLength(1)
    expect(container.querySelector('p.doc-para')!.textContent).toBe(text)
  })

  it('takes the first entity of a repeated id', () => {
    const text = 'APT29 and Lazarus ran.'
    const { container } = renderReader(text, [
      tool('dup', 'APT29', { accepted: true }),
      tool('dup', 'Lazarus', { accepted: null }),
    ])
    const marks = [...container.querySelectorAll('mark')]
    expect(marks.map(m => m.textContent)).toEqual(['APT29', 'Lazarus'])
    // The first entity decides: both marks are accepted, neither pending.
    for (const mark of marks) {
      expect(mark.classList.contains('tok-accepted')).toBe(true)
      expect(mark.classList.contains('tok-pending')).toBe(false)
    }
  })

  it('marks every occurrence of a repeated entity and scrolls to the first', () => {
    const { container } = renderReader('APT29 met APT29 and APT29 again.', [tool('e1', 'APT29')], {
      focusedId: 'e1',
    })
    const marks = [...container.querySelectorAll('mark')]
    expect(marks.map(m => m.textContent)).toEqual(['APT29', 'APT29', 'APT29'])
    expect(marks.map(m => m.getAttribute('data-eid'))).toEqual(['e1', 'e1', 'e1'])
    const scrolled = (Element.prototype.scrollIntoView as ReturnType<typeof vi.fn>).mock
      .instances[0] as HTMLElement
    expect(scrolled).toBe(marks[0])
  })

  // Each render reads the `id` of every entity a fixed number of times, so the
  // total grows with the list.  A scan of the list per mention reads it once per
  // earlier mention too: about four times the reads when the list doubles.
  // Four-letter names share one length, so none is a fragment of another.
  const name = (i: number) =>
    [0, 1, 2, 3].map(k => String.fromCharCode(97 + (Math.floor(i / 26 ** k) % 26))).join('')
  const idReads = (n: number) => {
    let reads = 0
    const names = Array.from({ length: n }, (_, i) => name(i))
    const list = names.map((value, i) => ({
      get id() { reads += 1; return `e${i}` },
      value, entity_type: 'tool', context: '', confidence: 1,
      mitre_id: null, accepted: null, source: 'test',
    }) as unknown as Entity)
    render(readerElement(names.join(' '), list))
    return reads
  }

  it('reads entity ids a number of times that grows linearly with the list (#1412)', () => {
    const small = idReads(500)
    const large = idReads(1000)
    expect(large / small).toBeLessThan(3)
  })
})

describe('DocumentReader — passage marks (#1381)', () => {
  beforeEach(() => {
    Element.prototype.scrollIntoView = vi.fn()
  })

  const TEXT = 'Été 😀 Orion was seen.\n\nThen nothing more. The end.'
  const orion = entity({ value: 'Orion', entity_type: 'malware' })
  const mark = (from: string, to: string) =>
    ({ start: TEXT.indexOf(from), end: TEXT.indexOf(to) + to.length, key: 0, kind: 'unread' as const, title: 'Why' })

  const reader = (extra: Partial<React.ComponentProps<typeof DocumentReader>> = {}) =>
    render(cloneElement(readerElement(TEXT, [orion], { relEvidence: ['nothing more. The end.'] }), extra))

  const offsets = (root: HTMLElement) =>
    [...root.querySelectorAll<HTMLElement>('[data-start]')].map(el => {
      const at = Number(el.dataset.start)
      return TEXT.slice(at, at + el.textContent!.length) === el.textContent
    })

  it('cuts the text at the bounds, every piece keeping its exact place', () => {
    const { container } = reader({ passageMarks: [mark('rion', 'Then nothing')] })
    expect(offsets(container).every(Boolean)).toBe(true)
    expect([...container.querySelectorAll('[data-passage]')].map(e => e.textContent).join('|'))
      .toBe(' was seen.|Then |nothing')
    // The entity mark starts before the passage: it keeps the state of its start.
    expect(container.querySelector('mark')!.hasAttribute('data-passage')).toBe(false)
    expect(container.querySelector('span[data-passage]')!.getAttribute('title')).toBe('Why')
    expect(container.querySelectorAll('.doc-para.has-passage')).toHaveLength(2)
  })

  it('tags an entity mark that starts inside a passage', () => {
    const { container } = reader({ passageMarks: [mark('Été', 'Ori')] })
    expect(container.querySelector('mark')!.classList.contains('passage-unread')).toBe(true)
    expect(container.querySelector('mark')!.textContent).toBe('Orion')
  })

  it('scrolls to a passage held entirely inside an entity mark', () => {
    const scrolled: string[] = []
    Element.prototype.scrollIntoView = vi.fn(function (this: Element) { scrolled.push(this.textContent ?? '') })
    const done = vi.fn()
    reader({ passageMarks: [mark('rio', 'rio')], scrollToPassage: 0, onPassageShown: done })
    expect(scrolled).toEqual(['Orion'])
    expect(done).toHaveBeenCalledTimes(1)
  })

  it('renders as before without marks', () => {
    const without = reader().container.innerHTML
    expect(reader({ passageMarks: undefined, currentPassage: null }).container.innerHTML).toBe(without)
    // Written by the reader as it was before the marks existed.
    expect(without).toMatchInlineSnapshot(`"<article class="doc"><p class="doc-para"><span data-start="0">Été 😀 </span><mark data-eid="e1" data-start="7" class="tok  tok-pending" style="border-bottom: 2px solid oklch(0.62 0.18 18); background: oklch(0.97 0.025 18); color: oklch(0.22 0.1 18);">Orion</mark><span data-start="12"> was seen.</span></p><p class="doc-para"><span data-start="24">Then </span><span data-start="29" class="rel-ev-hl">nothing more. The end.</span></p></article>"`)
  })
})
