// Selection of the coverage rules for export, per job. Every rule starts selected;
// the ids the analyst removed are kept in localStorage (coverage.selection.<job id>,
// through ./sets). Also gives the counts and the byte total of the selection.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'

import { loadStringSet, saveStringSet } from './sets'

import type { DetectionFormat } from '../types'

/** One selectable rule, flattened from the per-technique coverage groups.
 *  `techniques` lists every report technique the rule covers — the same rule id
 *  can appear under several techniques, but it is ONE selection entry and ONE
 *  file in the export. */
export interface SelectableRule {
  id: string
  format: DetectionFormat
  corpus: string
  license: string
  severity: string
  title: string
  bytes: number
  techniques: string[]
}

export interface RuleSelection {
  /** Rule ids explicitly removed from the default select-everything state. */
  excluded: ReadonlySet<string>
  isSelected: (id: string) => boolean
  selectedCount: number
  totalCount: number
  selectedBytes: number
  /** How many of these ids are currently selected. */
  selectedOf: (ids: readonly string[]) => number
  /** Selected byte volume among these ids. */
  bytesOf: (ids: readonly string[]) => number
  /** All selected → exclude the whole scope; anything else → include it all. */
  toggleScope: (ids: readonly string[]) => void
  selectAll: () => void
  clearAll: () => void
}

/** Tri-state marker: '✓' all selected · '–' partial · '' none (or empty scope). */
export function markOf(sel: number, total: number): '✓' | '–' | '' {
  if (total === 0 || sel === 0) return ''
  return sel === total ? '✓' : '–'
}

/**
 * Selection over the coverage rule set, modelled as exclusions so "everything
 * that matches the report" stays the default and an empty storage key means
 * select-all — matching the export's existing semantics (ADR-0022). Persists
 * per job under `coverage.selection.{jobId}`.
 */
export function useRuleSelection(
  jobId: string | undefined,
  rules: readonly SelectableRule[],
  /** False while part of the inventory is still loading (or failed to): an
   *  exclusion of a rule not listed YET must not be pruned and persisted (#285). */
  complete = true,
): RuleSelection {
  // Read on the first render: an empty initial set showed every rule selected
  // for one paint before the effect below loaded the stored exclusions (#545).
  const [excluded, setExcluded] = useState<Set<string>>(() =>
    jobId === undefined ? new Set() : loadStringSet(`coverage.selection.${jobId}`))

  // The latest exclusions, for the mutators. A mutator that starts from the
  // render's closure misses a change made earlier in the same act, so two quick
  // toggles of one scope cancelled out (#545). Kept in step by `commit`.
  const excludedRef = useRef(excluded)
  const commit = useCallback((next: Set<string>) => {
    excludedRef.current = next
    setExcluded(next)
  }, [])

  // Load persisted exclusions whenever the job changes.
  useEffect(() => {
    if (jobId === undefined) {
      commit(new Set())
      return
    }
    commit(loadStringSet(`coverage.selection.${jobId}`))
  }, [jobId, commit])

  // Another tab changed this job's exclusions: take them over. Only read here, never
  // written back, so the two tabs cannot keep overwriting each other (#1671).
  useEffect(() => {
    if (jobId === undefined) return
    const key = `coverage.selection.${jobId}`
    const onStorage = (e: StorageEvent) => {
      if (e.key === key || e.key === null) commit(loadStringSet(key))
    }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [jobId, commit])

  // The job the current `rules` were received for. After a job switch the caller
  // still holds the previous job's rules until the new inventory arrives, so the
  // prune below must wait for the rules to change (#823). Effects run in
  // declaration order: the job is recorded before the rules take it.
  const latestJobId = useRef(jobId)
  useEffect(() => { latestJobId.current = jobId }, [jobId])
  const rulesJobId = useRef(jobId)
  useEffect(() => { rulesJobId.current = latestJobId.current }, [rules])

  // Persisted by the MUTATORS, never by an effect on `excluded` — the same rule
  // `usePromotedRules` documents, and for the same reason. An effect with
  // `[excluded, jobId]` deps also fires on the pass where jobId has ALREADY
  // changed but `excluded` still holds the previous job's value, so it wrote
  // job A's exclusions under job B's key; and on the mount pass its closure
  // holds the initial empty set, so it wrote `[]` over the stored selection.
  // Both were reproduced in useRuleSelection.test.ts before this changed.
  const persist = useCallback((next: ReadonlySet<string>) => {
    if (jobId === undefined) return
    saveStringSet(`coverage.selection.${jobId}`, next)
  }, [jobId])

  // Prune stale ids only after rules have loaded.
  // TRAP: never prune while `rules` is empty — rules arrive asynchronously, and
  // purging on the empty array would wipe the persisted selection on first render.
  useEffect(() => {
    if (rules.length === 0 || !complete || rulesJobId.current !== jobId) return
    const validIds = new Set(rules.map(r => r.id))
    const prev = excludedRef.current
    const next = new Set(prev)
    let changed = false
    for (const id of prev) {
      if (!validIds.has(id)) {
        next.delete(id)
        changed = true
      }
    }
    if (!changed) return
    persist(next)
    commit(next)
  }, [rules, complete, jobId, persist, commit])

  const byId = useMemo(() => new Map(rules.map(r => [r.id, r])), [rules])

  const isSelected = useCallback((id: string) => !excluded.has(id), [excluded])

  const { selectedCount, selectedBytes } = useMemo(() => {
    let count = 0
    let bytes = 0
    for (const rule of rules) {
      if (!excluded.has(rule.id)) {
        count++
        bytes += rule.bytes
      }
    }
    return { selectedCount: count, selectedBytes: bytes }
  }, [rules, excluded])

  const selectedOf = useCallback((ids: readonly string[]) => {
    let n = 0
    for (const id of ids) {
      if (!excluded.has(id)) n++
    }
    return n
  }, [excluded])

  const bytesOf = useCallback((ids: readonly string[]) => {
    let sum = 0
    for (const id of ids) {
      if (!excluded.has(id)) {
        const rule = byId.get(id)
        if (rule) sum += rule.bytes
      }
    }
    return sum
  }, [excluded, byId])

  const toggleScope = useCallback((ids: readonly string[]) => {
    if (ids.length === 0) return
    const prev = excludedRef.current
    let sel = 0
    for (const id of ids) {
      if (!prev.has(id)) sel++
    }
    const next = new Set(prev)
    if (sel === ids.length) {
      for (const id of ids) next.add(id)
    } else {
      for (const id of ids) next.delete(id)
    }
    persist(next)
    commit(next)
  }, [persist, commit])

  const selectAll = useCallback(() => {
    const next = new Set<string>()
    persist(next)
    commit(next)
  }, [persist, commit])

  const clearAll = useCallback(() => {
    const next = new Set(rules.map(r => r.id))
    persist(next)
    commit(next)
  }, [rules, persist, commit])

  return useMemo(() => ({
    excluded,
    isSelected,
    selectedCount,
    totalCount: rules.length,
    selectedBytes,
    selectedOf,
    bytesOf,
    toggleScope,
    selectAll,
    clearAll,
  }), [excluded, isSelected, selectedCount, rules.length, selectedBytes,
       selectedOf, bytesOf, toggleScope, selectAll, clearAll])
}
