// Why an entity of the review has no Indicator in the last bundle (#958): what the mapping
// ledger wrote on its observable, for the review card. The ledger is stored JSON: every
// field is checked before it is shown.

import type { Entity } from '../../types'
import { benignReason, roleReason } from '../graph/provenance'
import { isRecord, normalizeLedger } from '../graph/buildGraphData'

export interface NoIndicator {
  /** The sentence of the card. */
  text: string
  /** The passage of the report the role was read in, when there is one. */
  passage?: string
}

const str = (v: unknown): string | undefined => (typeof v === 'string' && v.trim() ? v : undefined)

function explain(info: Record<string, unknown>): NoIndicator | null {
  const code = str(info.no_indicator)
  if (code === 'benign') {
    return { text: `the report names this value without accusing it (${benignReason(info.benign)})` }
  }
  if (!code?.startsWith('role:')) return null
  const rule = str(info.role_reason)
  return {
    text: `the report cites this value as ${roleReason(code)}${rule ? ` (${rule})` : ''}`,
    passage: str(info.role_sentence),
  }
}

/** The key of an entity in the map below: the ledger names a row by its type and its value. */
export const noIndicatorKey = (e: Pick<Entity, 'entity_type' | 'value'>): string => `${e.entity_type}|${e.value}`

/** The reasons the ledger gives, by `noIndicatorKey`. */
export function noIndicatorReasons(rawLedger: unknown): Map<string, NoIndicator> {
  const reasons = new Map<string, NoIndicator>()
  const ledger = normalizeLedger(rawLedger)
  if (!ledger) return reasons
  const objects = new Map(Object.entries(ledger.objects))
  for (const row of ledger.entities) {
    const info = row.stix_id ? objects.get(row.stix_id) : undefined
    const reason = isRecord(info) ? explain(info) : null
    if (reason) reasons.set(noIndicatorKey(row), reason)
  }
  return reasons
}
