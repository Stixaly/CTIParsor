// Issue #1671 — promotions and exclusions live in localStorage, but nothing listened to
// the `storage` event: a change made in another tab was invisible until a remount, and
// the export of this tab ignored it. The hooks must take the other tab's value, and
// must not write it back (that would make two tabs overwrite each other).

import { describe, it, expect, vi, afterEach } from 'vitest'
import { act, renderHook } from '@testing-library/react'
import { usePromotedRules } from '../hooks/usePromotedRules'
import { useRuleSelection, type SelectableRule } from '../hooks/useRuleSelection'

// The other tab writes its value (before this tab's spy is set up) ...
function otherTabWrites(key: string, value: unknown) {
  localStorage.setItem(key, JSON.stringify(value))
}

// ... and the browser tells this tab about it.
function storageEventFor(key: string) {
  act(() => {
    window.dispatchEvent(new StorageEvent('storage', { key }))
  })
}

afterEach(() => {
  vi.restoreAllMocks()
  localStorage.clear()
})

describe('#1671 usePromotedRules — another tab promotes a rule', () => {
  it('shows the promotion in this tab without writing it back', () => {
    const { result } = renderHook(() => usePromotedRules('job-1671-p'))
    expect(result.current.isPromoted('cve-2026-1')).toBe(false)

    otherTabWrites('coverage.promoted.job-1671-p', ['cve-2026-1'])
    const setItem = vi.spyOn(Storage.prototype, 'setItem')
    storageEventFor('coverage.promoted.job-1671-p')

    expect(result.current.isPromoted('cve-2026-1')).toBe(true)
    expect(setItem).not.toHaveBeenCalled()
  })
})

const RULES: SelectableRule[] = [
  { id: 'r1', format: 'sigma', corpus: 'corpus-a', license: 'MIT', severity: 'high', title: 'Rule one', bytes: 10, techniques: ['T1059'] },
]

describe('#1671 useRuleSelection — another tab excludes a rule', () => {
  it('drops the rule from this tab selection without writing it back', () => {
    const { result } = renderHook(() => useRuleSelection('job-1671-s', RULES, true))
    expect(result.current.isSelected('r1')).toBe(true)

    otherTabWrites('coverage.selection.job-1671-s', ['r1'])
    const setItem = vi.spyOn(Storage.prototype, 'setItem')
    storageEventFor('coverage.selection.job-1671-s')

    expect(result.current.isSelected('r1')).toBe(false)
    expect(setItem).not.toHaveBeenCalled()
  })
})
