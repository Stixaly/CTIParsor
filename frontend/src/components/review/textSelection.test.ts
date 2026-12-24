import { describe, expect, it } from 'vitest'
import { selectedPassage, toApiOffset, toStringIndex } from './textSelection'

describe('offsets of the API and of the string (#1396)', () => {
  const text = 'é𝒜b𝒜c'
  it('converts both ways, past an astral character', () => {
    const at = toStringIndex(text)
    expect([0, 1, 2, 3, 4, 5, 9].map(at)).toEqual([0, 1, 3, 4, 6, 7, 7])
    expect([0, 1, 3, 4, 6, 7].map(i => toApiOffset(text, i))).toEqual([0, 1, 2, 3, 4, 5])
  })
  it('leaves a text without one as it is', () => {
    expect([0, 3, 9].map(toStringIndex('Été.'))).toEqual([0, 3, 4])
  })
})

describe('selectedPassage (#1396)', () => {
  const TEXT = 'One 𝒜 two.\n\nThree two.'
  const page = () => {
    const root = document.createElement('article')
    root.innerHTML = '<h1>Title</h1><p><span data-start="0">One 𝒜 two.</span></p>'
      + '<p><span data-start="13">Three </span><mark data-start="19">two</mark><span data-start="22">.</span></p>'
    return root
  }
  const range = (from: [Node, number], to: [Node, number]) => {
    const r = document.createRange()
    r.setStart(...from)
    r.setEnd(...to)
    return r
  }
  const [root] = [page()]
  const [one, three, two, dot] = Array.from(root.querySelectorAll('[data-start]')).map(e => e.firstChild!)

  it('tells which of two identical occurrences was selected', () => {
    expect(selectedPassage(root, range([two, 0], [two, 3]), TEXT, 'two')).toEqual({ start: 18, end: 21, text: 'two' })
    expect(selectedPassage(root, range([one, 7], [one, 10]), TEXT, 'two')).toEqual({ start: 6, end: 9, text: 'two' })
  })
  it('spans pieces and paragraphs, without the spaces around', () => {
    expect(selectedPassage(root, range([one, 6], [three, 6]), TEXT, 'two.\nThree'))
      .toEqual({ start: 6, end: 17, text: 'two.\n\nThree' })
  })
  it('accepts an end on the element itself', () => {
    expect(selectedPassage(root, range([two.parentNode!, 0], [two.parentNode!, 1]), TEXT, 'two')?.start).toBe(18)
    expect(selectedPassage(root, range([dot.parentNode!.parentNode!, 0], [dot, 1]), TEXT, 'Three two.')?.start).toBe(12)
  })
  it('gives nothing for a passage longer than the API takes', () => {
    const long = page()
    const text = '𝒜'.repeat(10_001)
    long.innerHTML = `<p><span data-start="0">${text}</span></p>`
    const node = long.querySelector('span')!.firstChild!
    expect(selectedPassage(long, range([node, 0], [node, 20_000]), text, text.slice(0, 20_000))?.end).toBe(10_000)
    expect(selectedPassage(long, range([node, 0], [node, 20_002]), text, text)).toBeNull()
  })
  it('gives nothing rather than a passage that is not the selection', () => {
    const title = root.querySelector('h1')!.firstChild!
    expect(selectedPassage(root, range([title, 0], [one, 3]), TEXT, 'Title One')).toBeNull()
    expect(selectedPassage(root, range([title, 0], [title, 5]), TEXT, 'Title')).toBeNull()
    expect(selectedPassage(root, range([one, 0], [one, 3]), 'Another text', 'One')).toBeNull()
  })
})
