import { describe, expect, it } from 'vitest'

import { isWebUrl } from './tokens'

describe('isWebUrl', () => {
  it('accepts http and https addresses only', () => {
    expect(isWebUrl('https://example.org/rule.yml')).toBe(true)
    expect(isWebUrl('http://example.org/rule.yml')).toBe(true)
    for (const other of ['httpx://example.org', 'http:alert(1)', 'http-rules/a.yml', 'javascript:alert(1)']) {
      expect(isWebUrl(other)).toBe(false)
    }
  })
})
