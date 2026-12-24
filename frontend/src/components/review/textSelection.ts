// Where a selection of the Text view sits in the report (#1396).
//
// The API counts characters (Unicode code points, as Python does); a JavaScript
// string counts UTF-16 units, two for a character beyond U+FFFF.  Everything that
// crosses the API is converted here.

import type { TextSelection } from '../../types'

/** The longest passage the API takes: a longer one is no citation of an entity. */
const MAX_PASSAGE = 10_000

const HIGH_SURROGATE = /[\uD800-\uDBFF]/

/** Converts the API's offsets into `text` to indices of the string.  The table is
 *  only built for a text that needs one; an offset past the end gives the length. */
export function toStringIndex(text: string): (offset: number) => number {
  if (!HIGH_SURROGATE.test(text)) return offset => Math.min(offset, text.length)
  const starts: number[] = []
  for (let i = 0; i < text.length; i += text.codePointAt(i)! > 0xFFFF ? 2 : 1) starts.push(i)
  return offset => starts[offset] ?? text.length
}

/** The number of characters of `text` before the string index `index`. */
export function toApiOffset(text: string, index: number): number {
  let count = 0
  for (let i = 0; i < index; i += text.codePointAt(i)! > 0xFFFF ? 2 : 1) count++
  return count
}

const withoutSpaces = (s: string) => s.replace(/\s+/g, '')

/** The index in the report of one end of `range`, inside an element of the reader. */
function indexIn(el: HTMLElement, node: Node, offset: number): number | null {
  const base = Number(el.dataset.start)
  if (node === el) return base + (offset > 0 ? el.textContent!.length : 0)
  return node.parentNode === el ? base + offset : null
}

/**
 * The passage of `text` that `range` selects in `root`, whose pieces of text carry
 * their index in `data-start`.  Null when it is not exactly `selected` (the title is
 * part of it, say) or is too long: an entity without a citation is better than a wrong one.
 */
export function selectedPassage(root: HTMLElement, range: Range, text: string, selected: string): TextSelection | null {
  if (!range.startContainer) return null
  const pieces = Array.from(root.querySelectorAll<HTMLElement>('[data-start]')).filter(el => range.intersectsNode(el))
  if (!pieces.length) return null
  const [first, last] = [pieces[0], pieces[pieces.length - 1]]
  // An end outside the pieces is on their edge: a paragraph, the article itself.
  let start = indexIn(first, range.startContainer, range.startOffset) ?? Number(first.dataset.start)
  let end = indexIn(last, range.endContainer, range.endOffset)
    ?? Number(last.dataset.start) + last.textContent!.length
  while (start < end && /\s/.test(text[start])) start++
  while (end > start && /\s/.test(text[end - 1])) end--
  const passage = text.slice(start, end)
  // The browser writes the breaks between paragraphs its own way.
  if (!passage || withoutSpaces(passage) !== withoutSpaces(selected)) return null
  const passageStart = toApiOffset(text, start)
  const passageEnd = passageStart + toApiOffset(passage, passage.length)
  if (passageEnd - passageStart > MAX_PASSAGE) return null
  return { start: passageStart, end: passageEnd, text: passage }
}
