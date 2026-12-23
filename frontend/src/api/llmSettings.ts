// The history of the administrable LLM settings (ADR-0150, #1449): the revisions, the
// comparison of two of them, and the restore of an earlier one through its preview.
// The routes are under /api/settings/llm and need the administrator role.

import { apiFetch, req } from './client'

/** A setting's value as the history holds it: null is the deployment's value (no override). */
export type SettingValue = number | boolean | string | null

export type SettingSource = 'revision' | 'deployment' | 'default'

/** One name whose override differs between two revisions (RevisionChange on the server). */
export interface RevisionChange {
  key: string
  old_value: SettingValue
  new_value: SettingValue
  unit: string
  /** False when the registry no longer holds the name: its unit is empty and its values are the stored text. */
  administrable: boolean
}

export interface RevisionItem {
  revision: number
  created_at: string
  /** The username of the author; null when unknown or when the revision has no account. */
  author: string | null
  reason: string
  /** The changes against the revision before it. */
  changes: RevisionChange[]
}

/** One page of the history, the newest revision first. */
export interface RevisionPage {
  active: number | null
  revisions: RevisionItem[]
  /** The `before` of the next page; null on the last one. */
  next_before: number | null
}

export interface RevisionComparison {
  from_revision: number
  to_revision: number
  changes: RevisionChange[]
}

export interface RestoreChange {
  key: string
  old_value: SettingValue
  old_source: SettingSource
  new_value: SettingValue
  new_source: SettingSource
  unit: string
  applies: 'next_analysis'
}

export interface RestoreWarning {
  key: string
  message: string
}

export interface RestorePreview {
  /** The active revision the preview was made against: the `expected_revision` of the restore. */
  revision: number | null
  valid: boolean
  /** Each refused field and why; a value is never shown. */
  errors: Record<string, string>
  changes: RestoreChange[]
  warnings: RestoreWarning[]
  provider: { name: string; state: 'ok' | 'failed' | 'unknown'; detail: string }
}

export interface RestoreBody {
  expected_revision: number | null
  reason: string
  leave_out: string[]
}

/** The settings answer of a restore (GET's shape); only the active revision is read here. */
export interface RestoreAnswer {
  revision: number | null
}

/** A restore the server refused: 422 names the refused fields (`errors`), 409 gives the active revision it found. */
export class RestoreRefusedError extends Error {
  constructor(
    readonly status: number,
    readonly errors: Record<string, string>,
    readonly activeRevision: number | null,
  ) {
    super(`${status}: the restore was refused`)
    this.name = 'RestoreRefusedError'
  }
}

/** One page of the history: `before` is the cursor (the `next_before` of the page before). */
export const fetchRevisions = (before?: number) =>
  req<RevisionPage>(`/settings/llm/revisions?limit=20${before === undefined ? '' : `&before=${before}`}`)

/** What changed between two revisions; 0 is the state before any revision. */
export const fetchComparison = (from: number, to: number) =>
  req<RevisionComparison>(`/settings/llm/compare?from=${from}&to=${to}`)

/** What restoring a revision would do, without `leave_out`'s names: writes nothing. */
export const previewRestore = (revision: number, leaveOut: string[]) =>
  req<RestorePreview>(`/settings/llm/revisions/${revision}/restore/preview`, {
    method: 'POST',
    body: JSON.stringify({ leave_out: leaveOut }),
  })

function jsonObject(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return null
  }
}

function refusedFields(value: unknown): Record<string, string> {
  const fields: Record<string, string> = {}
  if (value !== null && typeof value === 'object') {
    for (const [name, message] of Object.entries(value)) {
      if (typeof message === 'string') fields[name] = message
    }
  }
  return fields
}

/** Appends the values of a revision as the next one.  A refusal is a RestoreRefusedError; other failures are
 *  errors the way `req` throws them. */
export async function restoreRevision(revision: number, body: RestoreBody): Promise<RestoreAnswer> {
  const res = await apiFetch(`/api/settings/llm/revisions/${revision}/restore`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (res.ok) return res.json()
  const text = await res.text().catch(() => res.statusText)
  const detail = jsonObject(text) as { errors?: unknown; active_revision?: unknown } | null
  if (res.status === 422) throw new RestoreRefusedError(422, refusedFields(detail?.errors), null)
  if (res.status === 409) {
    const active = typeof detail?.active_revision === 'number' ? detail.active_revision : null
    throw new RestoreRefusedError(409, {}, active)
  }
  throw new Error(`${res.status}: ${text}`)
}
