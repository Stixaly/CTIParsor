import { describe, expect, it } from 'vitest'
import { noIndicatorKey, noIndicatorReasons } from './noIndicator'

const ledger = (objects: unknown, entities: unknown) => ({ version: 1, objects, entities, relationships: [], removed: [] })
const row = (value: string, stix_id: string, entity_type = 'ipv4') =>
  ({ value, entity_type, outcome: 'emitted', stix_id })
const reasonOf = (raw: unknown, value: string, entity_type = 'ipv4') =>
  noIndicatorReasons(raw).get(noIndicatorKey({ value, entity_type }))

// tests/test_issue_958_card.py checks that Stage 4 writes the keys these ledgers use.
describe('noIndicatorReasons (#958)', () => {
  it('gives the role, the rule and the passage it was read in', () => {
    expect(reasonOf(ledger(
      { 'ipv4-addr--1': { origin: 'entity', no_indicator: 'role:victim', role_reason: 'victim of',
                          role_sentence: 'The victim used 198.51.100.7.' } },
      [row('198.51.100.7', 'ipv4-addr--1')]), '198.51.100.7')).toEqual({
      text: 'the report cites this value as the victim or the target (victim of)',
      passage: 'The victim used 198.51.100.7.',
    })
  })

  it('gives the reason of a benign value', () => {
    expect(reasonOf(ledger(
      { 'ipv4-addr--1': { origin: 'entity', no_indicator: 'benign', benign: 'public_dns_resolver' } },
      [row('8.8.8.8', 'ipv4-addr--1')]), '8.8.8.8')?.text).toContain('a public DNS resolver')
  })

  it('says nothing for an observable that has its Indicator, or one that has no pattern', () => {
    expect(noIndicatorReasons(ledger(
      { a: { origin: 'entity' }, b: { origin: 'entity', no_indicator: 'no_pattern' } },
      [row('1.2.3.4', 'a'), row('1.2.3.5', 'b')])).size).toBe(0)
  })

  it('does not give the reason of a value to the same text under another type', () => {
    const raw = ledger({ a: { origin: 'entity', no_indicator: 'role:reference' } }, [row('x.test', 'a', 'domain')])
    expect(reasonOf(raw, 'x.test', 'domain')).toBeDefined()
    expect(reasonOf(raw, 'x.test', 'file')).toBeUndefined()
  })

  it.each([null, 'x', { objects: 3, entities: 'x' }, ledger({}, [row('1.2.3.4', 'constructor')])])(
    'reads a missing or malformed ledger as no reason', bad => {
      expect(noIndicatorReasons(bad).size).toBe(0)
    })
})
