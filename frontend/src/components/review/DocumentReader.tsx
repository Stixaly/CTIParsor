import { useMemo, useRef, useEffect, cloneElement, type CSSProperties } from 'react'
import type { Entity, TextSelection } from '../../types'
import { typeColor, buildRanges } from './tokens'
import RelationshipOverlay from './RelationshipOverlay'
import type { Relationship } from '../../types'
import { useReadOnly } from './readOnly'
import { selectedPassage } from './textSelection'
import type { PassageMark } from './unreadPassages'

interface HoverTarget { id: string; x: number; y: number; bottom?: number }

interface Props {
  text: string
  title?: string
  byline?: string
  entities: Entity[]
  highlightStyle: 'underline' | 'block'
  focusedId: string | null
  setFocusedId: (id: string | null) => void
  setHoverEntity: (h: HoverTarget | null) => void
  onAccept: (id: string) => void
  onReject: (id: string) => void
  onReset: (id: string) => void
  onChangeType: (id: string, t: string) => void
  /** `selection` is where the text was read; absent when it cannot be told exactly. */
  onCreate: (text: string, x: number, y: number, selection?: TextSelection) => void
  onMarkShiftClick: (eid: string, x: number, y: number) => void
  onMarkDragStart: (eid: string, from: { x: number; y: number }, evt: PointerEvent) => void
  onSelectionRelate: (payload: { srcId: string; tgtId: string; x: number; y: number; evidenceText: string }) => void
  relEvidence: string[]
  relsForOverlay: Relationship[]
  showRelArrows: boolean
  /** Relationship whose arrow is highlighted (#629). */
  focusedRelId?: string | null
  /** Called when the focused entity has no occurrence in the document text. */
  onEntityNotInText?: (entityId: string) => void
  /** The stretches to mark as not read, or read with nothing found (#1381). */
  passageMarks?: PassageMark[]
  /** The `key` of the passage last jumped to: it is set apart. */
  currentPassage?: number | null
  /** A passage to scroll to; `onPassageShown` is called once it is done. */
  scrollToPassage?: number | null
  onPassageShown?: () => void
}

// A mention must not sit inside a word: "Win" is not mentioned in "Windows".
const _isWordChar = (c: string | undefined): boolean => c !== undefined && /[\p{L}\p{N}]/u.test(c)

export default function DocumentReader({
  text, title, byline, entities, highlightStyle,
  focusedId, setFocusedId, setHoverEntity,
  onCreate, onMarkShiftClick, onMarkDragStart, onSelectionRelate,
  relEvidence, relsForOverlay, showRelArrows, focusedRelId,
  onEntityNotInText,
  passageMarks, currentPassage, scrollToPassage, onPassageShown,
}: Props) {
  // A reader cannot create an entity or a relationship from the text (#707).
  const readOnly = useReadOnly()
  // #966 — the Text view's `text` IS the report text, so the mention spans the
  // API serves (document coordinates) are used directly; the client-side match
  // stays as the fallback for entities without spans.  (The PDF view rebuilds
  // per-page text and keeps the fallback only — see pdfGeometry.ts.)
  const ranges = useMemo(() => buildRanges(text, entities, true), [text, entities])
  // #1412 — the render looks up the entity of every range: a scan of the list for
  // each one is quadratic on a long report.  The first entity of a repeated id
  // wins, as the scan it replaces did.
  const entityById = useMemo(() => {
    const byId = new Map<string, Entity>()
    for (const e of entities) if (!byId.has(e.id)) byId.set(e.id, e)
    return byId
  }, [entities])
  const markRefs = useRef<Record<string, HTMLElement>>({})
  const lastSelRef = useRef(false)

  // ── evidence spans ───────────────────────────────────────────────────────
  const evidenceSpans = useMemo(() => {
    if (!relEvidence.length) return []
    const spans: Array<{ start: number; end: number }> = []
    for (const ev of relEvidence) {
      const needle = ev.replace(/^…\s*/, '').replace(/\s*…\s*$/, '')
      if (needle.length < 12) continue
      const idx = text.indexOf(needle)
      if (idx !== -1) {
        spans.push({ start: idx, end: idx + needle.length })
      } else {
        const head = needle.slice(0, 40)
        const idx2 = text.indexOf(head)
        if (idx2 !== -1) {
          const dot = text.indexOf('.', idx2)
          spans.push({ start: idx2, end: dot === -1 ? idx2 + 200 : dot + 1 })
        }
      }
    }
    return spans.sort((a, b) => a.start - b.start)
  }, [relEvidence, text])

  // A rejected entity is in the text, just not highlighted (buildRanges drops it):
  // saying it was "not found in text" was wrong.  Same guard as SourceViewer.
  // A boolean, not the entity list, so the effect does not rerun on every decision.
  const focusedRejected = focusedId !== null && entityById.get(focusedId)?.accepted === false

  // ── scroll focused mark into view ────────────────────────────────────────
  useEffect(() => {
    if (!focusedId) return
    const node = markRefs.current[`${focusedId}__0`]
    if (node) {
      // Always scroll to the entity — removes the old "only scroll if near edge"
      // restriction that caused visible-but-unfocused entities to give no feedback.
      node.scrollIntoView({ behavior: 'smooth', block: 'center' })
    } else if (!focusedRejected) {
      // Entity exists in the list but has no occurrence in the document text.
      // This is normal for LLM-extracted entities (malware names, actor names,
      // campaign names, TTP descriptions) that are paraphrased from context rather
      // than copied verbatim.  Notify the parent so it can show a hint to the user.
      onEntityNotInText?.(focusedId)
    }
  }, [focusedId, focusedRejected, onEntityNotInText])

  // ── passages (#1381) ──────────────────────────────────────────────────────
  const articleRef = useRef<HTMLElement>(null)
  useEffect(() => {
    if (scrollToPassage === null || scrollToPassage === undefined) return
    const root = articleRef.current
    // A passage that starts and ends inside an entity mark has no piece of its
    // own: the piece its start is in is shown instead.
    let node = root?.querySelector(`[data-passage="${scrollToPassage}"]`)
    const start = passageMarks?.find(m => m.key === scrollToPassage)?.start
    if (!node && start !== undefined) {
      node = Array.from(root?.querySelectorAll<HTMLElement>('[data-start]') ?? [])
        .filter(el => Number(el.dataset.start) <= start).pop()
    }
    node?.scrollIntoView({ behavior: 'smooth', block: 'center' })
    onPassageShown?.()
  }, [scrollToPassage, passageMarks, onPassageShown])

  /** The first mark that ends after `index`: a binary search, the marks being sorted (#1412). */
  const markFrom = (index: number): PassageMark | undefined => {
    if (!passageMarks) return undefined
    let lo = 0
    let hi = passageMarks.length
    while (lo < hi) {
      const mid = (lo + hi) >> 1
      if (passageMarks[mid].end <= index) lo = mid + 1
      else hi = mid
    }
    return passageMarks[lo]
  }
  const passageClass = (m: PassageMark) =>
    `passage passage-${m.kind}${m.key === currentPassage ? ' passage-current' : ''}`

  // ── text selection ────────────────────────────────────────────────────────
  const handleMouseUp = (ev: React.MouseEvent<HTMLElement>) => {
    if (readOnly) return
    const sel = window.getSelection()
    const t = sel?.toString().trim() ?? ''
    if (t.length < 2) return
    // Guard: rangeCount can be 0 if the selection was cleared between the
    // toString() call and now (e.g. by a concurrent focus change or React update)
    if (!sel || sel.rangeCount === 0) return
    const range = sel.getRangeAt(0)
    const r = range.getBoundingClientRect()
    lastSelRef.current = true
    setTimeout(() => { lastSelRef.current = false }, 250)

    const lowerSel = t.toLowerCase()
    // Every whole-word occurrence of an entity's value in the selection.
    // A value that starts or ends with punctuation ("evil[.]com") is bounded by nothing.
    const spans: Array<{ en: Entity; start: number; end: number }> = []
    for (const en of entities) {
      const v = en.value.toLowerCase()
      if (en.accepted === false || !v) continue
      for (let idx = lowerSel.indexOf(v); idx !== -1; idx = lowerSel.indexOf(v, idx + 1)) {
        const end = idx + v.length
        const left = _isWordChar(v[0]) && _isWordChar(lowerSel[idx - 1])
        const right = _isWordChar(v[v.length - 1]) && _isWordChar(lowerSel[end])
        if (!left && !right) spans.push({ en, start: idx, end })
      }
    }
    // A mention inside a longer one ("cmd" in "cmd.exe") is not a mention of its
    // own: keep the longest spans, drop any span that a kept one contains.
    const outer = spans
      .sort((a, b) => (b.end - b.start) - (a.end - a.start))
      .filter((s, i, all) => !all.slice(0, i).some(k => s.start >= k.start && s.end <= k.end))
    // Sort by position in the selected text so the entity that appears first
    // in the selection becomes the source.  The entity array is sorted by
    // type/confidence, which does not match text order and would silently
    // flip relationship direction (e.g. "MalwareX targets Server_Y" could
    // create Server_Y → MalwareX if Server_Y has a lower array index).
    const mentioned = outer
      .sort((a, b) => a.start - b.start)
      .map(s => s.en)
      .filter((en, i, all) => all.indexOf(en) === i)
    if (mentioned.length >= 2 && onSelectionRelate) {
      onSelectionRelate({
        srcId: mentioned[0].id,
        tgtId: mentioned[1].id,
        x: r.left + r.width / 2,
        y: r.bottom,
        evidenceText: t,
      })
      sel!.removeAllRanges()
      return
    }
    // Read before the selection is cleared: the range follows it (#1396).
    const passage = selectedPassage(ev.currentTarget, range, text, t)
    if (passage) onCreate(t, r.left + r.width / 2, r.bottom, passage)
    else onCreate(t, r.left + r.width / 2, r.bottom)
    sel!.removeAllRanges()
  }

  // ── render segments ───────────────────────────────────────────────────────
  const occCount: Record<string, number> = {}
  const segments: React.ReactNode[] = []
  let cursor = 0

  // One piece of plain text, wholly inside a passage mark or wholly outside.
  const piece = (start: number, end: number, m: PassageMark | undefined, evidence: boolean) => {
    const className = [evidence && 'rel-ev-hl', m && passageClass(m)].filter(Boolean).join(' ')
    segments.push(
      <span key={`${evidence ? 'ev' : 't'}-${start}`} data-start={start} className={className || undefined}
            data-passage={m?.key} title={m?.title}>
        {text.slice(start, end)}
      </span>,
    )
  }

  const emitEvidence = (start: number, end: number, m: PassageMark | undefined) => {
    if (!evidenceSpans.length) {
      piece(start, end, m, false)
      return
    }
    let c = start
    while (c < end) {
      const span = evidenceSpans.find(s => s.start < end && s.end > c)
      if (!span) {
        piece(c, end, m, false)
        return
      }
      if (span.start > c) piece(c, span.start, m, false)
      const segStart = Math.max(c, span.start)
      const segEnd = Math.min(end, span.end)
      piece(segStart, segEnd, m, true)
      c = segEnd
    }
  }

  // Cut at the bounds of the passage marks first.
  const emitPlain = (start: number, end: number) => {
    let c = start
    while (c < end) {
      const m = markFrom(c)
      const inside = m !== undefined && m.start <= c
      const stop = m === undefined ? end : Math.min(end, inside ? m.end : m.start)
      emitEvidence(c, stop, inside ? m : undefined)
      c = stop
    }
  }

  for (const range of ranges) {
    if (range.start > cursor) emitPlain(cursor, range.start)
    const entity = entityById.get(range.entityId)
    if (!entity) { cursor = range.end; continue }

    const occ = occCount[entity.id] = (occCount[entity.id] ?? -1) + 1
    const isFocused = focusedId === entity.id
    const isAccepted = entity.accepted === true
    const isRejected = entity.accepted === false

    const style: CSSProperties = highlightStyle === 'underline' || isAccepted
      ? typeColor(entity.entity_type, 'underline')
      : typeColor(entity.entity_type, 'block')

    if (isRejected) {
      style.opacity = 0.35
      style.textDecoration = 'line-through'
      style.background = 'transparent'
      style.borderBottom = '1px dashed currentColor'
    }
    if (isFocused) {
      style.boxShadow = '0 0 0 2px var(--accent)'
      style.borderRadius = '3px'
    }

    const key = `${entity.id}__${occ}`
    // A mark across a bound takes the state of its start (#1381).
    const m = markFrom(range.start)
    const passage = m && m.start <= range.start ? m : undefined
    segments.push(
      <mark
        key={`m-${range.start}`}
        ref={node => { if (node) markRefs.current[key] = node; else delete markRefs.current[key] }}
        data-eid={entity.id}
        data-start={range.start}
        data-passage={passage?.key}
        className={`tok ${isAccepted ? 'tok-accepted' : ''} ${entity.accepted === null ? 'tok-pending' : ''}${passage ? ` ${passageClass(passage)}` : ''}`}
        style={style}
        onMouseEnter={ev => {
          const rect = (ev.currentTarget as HTMLElement).getBoundingClientRect()
          setHoverEntity({ id: entity.id, x: rect.left + rect.width / 2, y: rect.top, bottom: rect.bottom })
        }}
        onMouseLeave={() => setHoverEntity(null)}
        onPointerDown={ev => {
          if (readOnly || ev.button !== 0 || ev.shiftKey) return
          const rect = (ev.currentTarget as HTMLElement).getBoundingClientRect()
          onMarkDragStart(entity.id, {
            x: rect.left + rect.width / 2,
            y: rect.top + rect.height / 2,
          }, ev.nativeEvent)
        }}
        onClick={ev => {
          if (lastSelRef.current) return
          ev.stopPropagation()
          if (ev.shiftKey && !readOnly) {
            const rect = (ev.currentTarget as HTMLElement).getBoundingClientRect()
            onMarkShiftClick(entity.id, rect.left + rect.width / 2, rect.bottom)
            return
          }
          setFocusedId(entity.id)
        }}
      >
        {text.slice(range.start, range.end)}
      </mark>,
    )
    cursor = range.end
  }
  if (cursor < text.length) emitPlain(cursor, text.length)

  // ── split into paragraphs ─────────────────────────────────────────────────
  const paragraphs: React.ReactNode[][] = []
  let buf: React.ReactNode[] = []
  segments.forEach((seg, i) => {
    const el = seg as React.ReactElement<{ children?: React.ReactNode; 'data-start': number }>
    const child = el.props?.children
    if (typeof child === 'string' && child.includes('\n\n')) {
      // Each piece is a clone of the segment, so a highlight (rel-ev-hl, tok, focus
      // style) and its data-* attributes survive the split.  Only the text changes.
      // The ref is the one exception: it is kept on the first piece alone, since the
      // scroll-to-entity target is the one that registered it, and a later piece's
      // ref would overwrite it with the last piece.  data-eid stays on every piece,
      // so a drop or a click on any fragment still finds the entity.
      const parts = child.split('\n\n')
      // Each piece carries its own place in the text (#1396).
      let at = el.props['data-start']
      const part = (k: string, text: string, first: boolean) => {
        const props = { key: `p-${i}-${k}`, 'data-start': at }
        at += text.length + 2
        return cloneElement(el, (first ? props : { ...props, ref: null }) as React.Attributes, text)
      }
      buf.push(part('0', parts[0], true))
      paragraphs.push(buf)
      for (let k = 1; k < parts.length - 1; k++) {
        paragraphs.push([part(String(k), parts[k], false)])
      }
      buf = parts.length > 1 ? [part('last', parts[parts.length - 1], false)] : []
    } else {
      buf.push(seg)
    }
  })
  if (buf.length) paragraphs.push(buf)

  // The sign in the margin of a paragraph that holds marked text (#1381).
  const paragraphClass = (p: React.ReactNode[]): string => {
    for (const seg of p) {
      const props = (seg as React.ReactElement<{ children?: React.ReactNode; 'data-passage'?: number; className?: string }>).props
      if (props['data-passage'] !== undefined && props.children !== '') {
        return `doc-para has-passage${props.className?.includes('passage-empty') ? ' has-passage-empty' : ''}`
      }
    }
    return 'doc-para'
  }

  return (
    <article
      ref={articleRef}
      className="doc"
      onMouseUp={handleMouseUp}
      onClick={() => setFocusedId(null)}
    >
      <RelationshipOverlay rels={relsForOverlay} entities={entities} show={showRelArrows} focusedRelId={focusedRelId} />
      {title && <h1 className="doc-title">{title}</h1>}
      {byline && <p className="doc-byline">{byline}</p>}
      {paragraphs.map((p, i) => (
        <p key={`para-${i}`} className={passageMarks ? paragraphClass(p) : 'doc-para'}>{p}</p>
      ))}
    </article>
  )
}
