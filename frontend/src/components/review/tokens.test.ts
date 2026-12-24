import { describe, it, expect } from 'vitest'
import {
  buildRanges,
  suggestRelType,
  generateDefangedVariants,
  verbsForPair,
  confPct,
  relNeedsReview,
  heldPending,
  heldTitle,
  isGenericHeld,
  typeDot,
  typeSoft,
  typeInk,
  typeColor,
  typeLabel,
} from './tokens'

type E = { id: string; value: string; entity_type: string; accepted: boolean | null }
const ent = (id: string, value: string, entity_type = 'malware', accepted: boolean | null = null): E =>
  ({ id, value, entity_type, accepted })

describe('buildRanges', () => {
  it('highlights a whole-word entity occurrence', () => {
    const text = 'The Emotet loader ran.'
    const ranges = buildRanges(text, [ent('1', 'Emotet')])
    expect(ranges).toHaveLength(1)
    expect(text.slice(ranges[0].start, ranges[0].end)).toBe('Emotet')
  })

  it('skips rejected entities', () => {
    const text = 'Emotet here'
    const ranges = buildRanges(text, [ent('1', 'Emotet', 'malware', false)])
    expect(ranges).toHaveLength(0)
  })

  it('matches all occurrences without overlap', () => {
    const text = 'Emotet and Emotet again'
    const ranges = buildRanges(text, [ent('1', 'Emotet')])
    expect(ranges).toHaveLength(2)
  })

  it('longer entity wins over a shorter overlapping one', () => {
    const text = 'Lazarus Group attacked'
    const ranges = buildRanges(text, [ent('1', 'Lazarus'), ent('2', 'Lazarus Group')])
    // "Lazarus Group" should claim the span, not bare "Lazarus"
    const claimed = ranges.map(r => text.slice(r.start, r.end))
    expect(claimed).toContain('Lazarus Group')
    expect(claimed).not.toContain('Lazarus')
  })

  it('does NOT highlight an entity value that is only a substring of a larger word', () => {
    // "Win" must not match inside "Windows"
    const text = 'Windows host infected'
    const ranges = buildRanges(text, [ent('1', 'Win')])
    expect(ranges).toHaveLength(0)
  })

  it('does NOT match an IP inside a longer dotted number run', () => {
    const text = 'build 11.2.3.40 here'
    const ranges = buildRanges(text, [ent('1', '1.2.3.4', 'ipv4')])
    expect(ranges).toHaveLength(0)
  })

  it('still matches an IoC bordered by punctuation/space', () => {
    const text = 'C2 at 1.2.3.4, port 80'
    const ranges = buildRanges(text, [ent('1', '1.2.3.4', 'ipv4')])
    expect(ranges).toHaveLength(1)
    expect(text.slice(ranges[0].start, ranges[0].end)).toBe('1.2.3.4')
  })

  it('locates a contiguous hash on one line', () => {
    const hash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    const text = `File Hash: ${hash} (SHA-256)`
    const ranges = buildRanges(text, [ent('1', hash, 'sha256')])
    expect(ranges).toHaveLength(1)
    expect(text.slice(ranges[0].start, ranges[0].end)).toBe(hash)
  })

  it('locates a hash wrapped across three lines (de-wrapped stored value)', () => {
    const hash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    const wrapped = `${hash.slice(0, 26)}\n${hash.slice(26, 52)}\n${hash.slice(52)}`
    const text = `IOC table\n${wrapped}\nmeshagent.exe`
    const ranges = buildRanges(text, [ent('1', hash, 'sha256')])
    // One range per wrapped line, all pointing at the same entity.
    expect(ranges).toHaveLength(3)
    expect(new Set(ranges.map(r => r.entityId))).toEqual(new Set(['1']))
    // The ranges together reassemble to the stored hash.
    expect(ranges.map(r => text.slice(r.start, r.end)).join('')).toBe(hash)
  })

  it('does not extend a wrapped-hash highlight over the line breaks', () => {
    // A single range spanning the wrap paints the trailing whitespace of every
    // line — in the reader it runs to the right margin, and in the PDF view it
    // covers the table cells beside the hash.
    const hash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    const wrapped = `${hash.slice(0, 26)}\n${hash.slice(26, 52)}\n${hash.slice(52)}`
    const text = `IOC table\n${wrapped}\nmeshagent.exe`
    const ranges = buildRanges(text, [ent('1', hash, 'sha256')])
    for (const r of ranges) {
      expect(text.slice(r.start, r.end)).not.toMatch(/\s/)
    }
  })

  it('keeps the first range at the start of a wrapped hash (scroll target)', () => {
    const hash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    const text = `IOC table\n${hash.slice(0, 40)}\n${hash.slice(40)}\nmeshagent.exe`
    const ranges = buildRanges(text, [ent('1', hash, 'sha256')])
    expect(text.slice(ranges[0].start, ranges[0].end)).toBe(hash.slice(0, 40))
  })

  it('highlights stacked hashes in a column as separate entities', () => {
    // Two MD5s in one table column: each must light up on its own row, with no
    // highlight bridging the gap between them.
    const a = 'd41d8cd98f00b204e9800998ecf8427e'
    const b = '5d41402abc4b2a76b9719d911017c592'
    const text = `File Hash\n${a}\n${b}\n`
    const ranges = buildRanges(text, [ent('1', a, 'md5'), ent('2', b, 'md5')])
    expect(ranges).toHaveLength(2)
    expect(text.slice(ranges[0].start, ranges[0].end)).toBe(a)
    expect(text.slice(ranges[1].start, ranges[1].end)).toBe(b)
  })

  it('does not match a hash that is not present in the text', () => {
    const hash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    const ranges = buildRanges('No indicators in this narrative report.', [ent('1', hash, 'sha256')])
    expect(ranges).toHaveLength(0)
  })

  it('does not throw on a hash-typed value that is not hex', () => {
    // The analyst retyped a name as a SHA-256: the hash pattern must still build.
    const text = 'compiled with C++ today'
    const ranges = buildRanges(text, [ent('1', 'C++', 'sha256')])
    expect(ranges).toHaveLength(1)
    expect(text.slice(ranges[0].start, ranges[0].end)).toBe('C++')
  })
})

describe('generateDefangedVariants', () => {
  it('produces bracketed-dot forms for a domain', () => {
    const v = generateDefangedVariants('evil.com')
    expect(v).toContain('evil[.]com')
  })

  it('produces hxxp + at-sign forms', () => {
    expect(generateDefangedVariants('http://evil.com')).toContain('hxxp://evil.com')
    expect(generateDefangedVariants('a@b.com')).toContain('a[at]b.com')
  })

  // #553: the scheme defanging and the separator defanging are combined, not only applied apart
  it('combines the scheme and separator defangings (#553)', () => {
    const v = generateDefangedVariants('https://evil.com')
    expect(v).toContain('hxxps[://]evil.com')
    expect(v).toContain('hxxps[:]//evil.com')
    expect(generateDefangedVariants('http://evil.com')).toContain('hxxp[://]evil.com')
    expect(generateDefangedVariants('http://evil.com')).toContain('hxxp[:]//evil.com')
  })

  it('combines the scheme defanging with a dot defanging (#553)', () => {
    expect(generateDefangedVariants('https://evil.com')).toContain('hxxps[://]evil[.]com')
  })

  it('keeps every existing variant when it adds the combined forms (#553)', () => {
    const v = generateDefangedVariants('https://evil.com')
    for (const kept of ['hxxps://evil.com', 'https[://]evil.com', 'https[:]//evil.com', 'https://evil[.]com']) {
      expect(v).toContain(kept)
    }
  })
})

describe('buildRanges — defanged URL forms (#553)', () => {
  it('highlights a URL written with a combined scheme and separator defanging', () => {
    const text = 'C2 seen at hxxps[://]evil[.]com last week.'
    const ranges = buildRanges(text, [{ id: 'u1', value: 'https://evil.com', entity_type: 'url', accepted: null }])
    expect(ranges).toHaveLength(1)
    expect(text.slice(ranges[0].start, ranges[0].end)).toBe('hxxps[://]evil[.]com')
  })
})

describe('suggestRelType', () => {
  it('suggests a spec verb for a known pair (threat-actor → malware)', () => {
    expect(suggestRelType('threat_actor', 'malware')).toBe('uses')
  })

  it('suggests what ships for an unlisted pair', () => {
    expect(suggestRelType('ipv4', 'campaign')).toBe('indicates')   // through the IoC's Indicator
    expect(suggestRelType('threat_actor', 'domain')).toBe('related-to')
  })
})

describe('verbsForPair', () => {
  it('marks a constrained pair and returns its valid verbs', () => {
    const r = verbsForPair('malware', 'vulnerability')
    expect(r.constrained).toBe(true)
    expect(r.valid).toContain('exploits')
  })

  it('offers an unlisted IoC → SDO pair the verbs of the Indicator that ships in its place', () => {
    // Stage 4 routes the observable through its Indicator (ADR-0041/0062).
    expect(verbsForPair('ipv4', 'campaign').valid).toEqual(['indicates', 'related-to'])
    expect(verbsForPair('sha256', 'malware').valid).toEqual(['indicates', 'related-to'])
  })

  it('offers an unlisted SDO pair only the common verbs, the ones that ship', () => {
    expect(verbsForPair('threat_actor', 'domain').valid).toEqual(['related-to'])
    expect(verbsForPair('malware', 'tool').valid).not.toContain('duplicate-of')
  })

  // ADR-0065: Stage 4 ships only `indicates` between an observable and a
  // technique (through the Indicator) and drops every other verb.
  it('offers only "indicates" between an IoC and a technique, either way round', () => {
    for (const [s, t] of [['file', 'ttp'], ['domain', 'ttp'], ['sha256', 'technique'], ['ttp', 'ipv4']]) {
      const r = verbsForPair(s, t)
      expect(r.constrained).toBe(true)
      expect(r.valid).toEqual(['indicates'])
    }
    expect(suggestRelType('domain', 'ttp')).toBe('indicates')
  })
})

describe('relNeedsReview', () => {
  it('counts pending rows and rows the pipeline accepted by default', () => {
    expect(relNeedsReview({ accepted: null, decision_origin: null })).toBe(true)
    expect(relNeedsReview({ accepted: true, decision_origin: 'default' })).toBe(true)
    expect(relNeedsReview({ accepted: true, decision_origin: 'human' })).toBe(false)
    expect(relNeedsReview({ accepted: false, decision_origin: 'human_bulk' })).toBe(false)
  })
})

describe('heldPending (ADR-0082)', () => {
  it('is a held row nobody has decided yet', () => {
    expect(heldPending({ accepted: null, held_reason: 'verification call failed' })).toBe(true)
    expect(heldPending({ accepted: true, held_reason: 'verification call failed' })).toBe(false)
    expect(heldPending({ accepted: false, held_reason: 'verification call failed' })).toBe(false)
    expect(heldPending({ accepted: null, held_reason: null })).toBe(false)
    expect(heldPending({ accepted: null })).toBe(false)
  })
})

describe('isGenericHeld (ADR-0146)', () => {
  const generic = 'generic link: the model named no precise relationship'
  it('is a held row whose reason is a generic link, nobody having decided it', () => {
    expect(isGenericHeld({ accepted: null, held_reason: generic })).toBe(true)
    expect(isGenericHeld({ accepted: null, held_reason: 'quote not found in the text' })).toBe(false)
    expect(isGenericHeld({ accepted: true, held_reason: generic })).toBe(false)
    expect(isGenericHeld({ accepted: null, held_reason: null })).toBe(false)
  })

  it('says the reason and how to accept it, and keeps the other held titles', () => {
    expect(heldTitle(generic)).toContain('Choose a precise verb to accept it, or accept it as related-to.')
    expect(heldTitle('quote not found in the text')).not.toContain('Choose a precise verb')
  })
})

describe('confPct', () => {
  it('handles 0-1 and 0-100 inputs', () => {
    expect(confPct(0.9)).toBe(90)
    expect(confPct(90)).toBe(90)
  })

  it('shows 0 for a confidence that is not a finite number', () => {
    expect(confPct(NaN)).toBe(0)
    expect(confPct(Infinity)).toBe(0)
    expect(confPct(-Infinity)).toBe(0)
  })

  it('keeps the percentage within 0 to 100', () => {
    expect(confPct(-0.5)).toBe(0)
    expect(confPct(150)).toBe(100)
  })
})

describe('buildRanges — offsets past a character whose lowercase is longer (#883)', () => {
  it('locates an entity after "İ" at its real offset in the text', () => {
    // 'İ'.toLowerCase() is two code units: the offsets of the lower-cased text
    // drift by one for everything after it.
    const text = 'İ APT29 ran.'
    const ranges = buildRanges(text, [ent('1', 'APT29', 'threat_actor')])
    expect(ranges).toHaveLength(1)
    expect(text.slice(ranges[0].start, ranges[0].end)).toBe('APT29')
  })

  it('locates an entity whose value holds "İ" at its real offset', () => {
    const text = 'Actor: İstanbul-group ran.'
    const ranges = buildRanges(text, [ent('1', 'İstanbul-group', 'intrusion_set')])
    expect(ranges).toHaveLength(1)
    expect(text.slice(ranges[0].start, ranges[0].end)).toBe('İstanbul-group')
  })
})

describe('buildRanges — server mention spans (#966)', () => {
  const text = 'APT29 hit A. Later, apt29 hit B. Nothing else.'

  it('uses the API-served spans when useMentions is set', () => {
    const e = { ...ent('1', 'APT29', 'threat_actor'), mentions: [
      { start: 0, end: 5, sentence: 'APT29 hit A.', mapped: true },
      { start: 19, end: 24, sentence: 'Later, apt29 hit B.', mapped: true },
    ] }
    const ranges = buildRanges(text, [e], true)
    expect(ranges.map(r => [r.start, r.end])).toEqual([[0, 5], [19, 24]])
    expect(ranges.every(r => r.entityId === '1')).toBe(true)
  })

  it('reads the spans in characters, not in UTF-16 units (#1396)', () => {
    const t = '𝒜𝒜 then APT29 came.'
    const e = { ...ent('1', 'APT29', 'threat_actor'), mentions: [
      { start: 8, end: 13, sentence: t, mapped: true },
    ] }
    const [range] = buildRanges(t, [e], true)
    expect(t.slice(range.start, range.end)).toBe('APT29')
  })

  it('keeps the client-side match when useMentions is not set (PDF pages)', () => {
    const e = { ...ent('1', 'APT29', 'threat_actor'), mentions: [
      { start: 0, end: 5, sentence: 'APT29 hit A.', mapped: true },
    ] }
    const ranges = buildRanges(text, [e])
    expect(ranges).toHaveLength(2)          // both occurrences found client-side
  })

  it('falls back to the client match when every served span is unmapped', () => {
    const e = { ...ent('1', 'APT29', 'threat_actor'), mentions: [
      { start: null, end: null, sentence: 'APT29', mapped: false },
    ] }
    const ranges = buildRanges(text, [e], true)
    expect(ranges).toHaveLength(2)
    expect(text.slice(ranges[0].start, ranges[0].end)).toBe('APT29')
  })

  it('never invents a position: unmapped spans alone highlight nothing', () => {
    const e = { ...ent('1', 'Ghost', 'malware'), mentions: [
      { start: null, end: null, sentence: 'Ghost', mapped: false },
    ] }
    expect(buildRanges(text, [e], true)).toHaveLength(0)
  })
})

describe('tokens — hostile type names (#1094)', () => {
  it('ignores Object.prototype keys in TYPE_STYLE and verbsForPair aliases', () => {
    expect(typeDot('toString')).toBe('#999')
    expect(typeDot('constructor')).toBe('#999')
    expect(typeDot('__proto__')).toBe('#999')
    expect(typeSoft('toString')).toBe('#eee')
    expect(typeInk('toString')).toBe('#333')
    expect(typeColor('toString')).toEqual({})
    expect(typeLabel('toString')).toBe('toString')
    expect(verbsForPair('constructor', 'constructor').valid).toContain('duplicate-of')
  })
})
