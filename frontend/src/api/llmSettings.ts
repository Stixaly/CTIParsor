// The history of the administrable LLM settings (ADR-0150, #1449): the revisions, the
// comparison of two of them, and the restore of an earlier one through its preview.
// The routes are under /api/settings/llm and need the administrator role.

import { apiFetch, req } from './client'
import type { InferenceCandidate } from '../types'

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

/** The provider and the model a new analysis would use, before and after (#1450). */
export interface ChoiceSide {
  provider: string
  model: string
  source: 'revision' | 'deployment'
}

export interface ChoiceChange {
  old: ChoiceSide
  new: ChoiceSide
}

export interface RestorePreview {
  /** The active revision the preview was made against: the `expected_revision` of the restore. */
  revision: number | null
  valid: boolean
  /** Each refused field and why; a value is never shown. */
  errors: Record<string, string>
  changes: RestoreChange[]
  /** The change of provider or model (#1450); null or absent: none. Never in `changes`. */
  choice_change?: ChoiceChange | null
  /** The change of the figures' choice (#1452); null or absent: none. Never in `changes`. */
  vision_choice_change?: VisionChoiceChange | null
  /** The change of OCR_LANG (#1452); null or absent: none. Never in `changes`. */
  ocr_lang_change?: OcrLangChange | null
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

/** One administrable setting as GET /settings/llm answers it: its value now and the registry's description of it. */
export interface LlmSetting {
  key: string
  value: number | boolean | null
  source: SettingSource
  deployment_value: number | boolean | null
  default: number | boolean | null
  bounds: { lo: number; hi: number; integer: boolean } | null
  unit: string
  kind: 'int' | 'float' | 'bool'
  group: string
  description: string
  /** The providers that read the setting; null when every provider does. */
  providers: string[] | null
  /** False when the active provider never reads the setting: changing it has no effect. */
  has_effect: boolean
  applies: 'next_analysis'
}

/** The provider and the model of the text (#1450): the active revision's choice, or the deployment's. */
export interface LlmChoice {
  provider: string
  model: string
  source: 'revision' | 'deployment'
  deployment_provider: string
  deployment_model: string
  /** The providers that may be chosen. */
  allowed: string[]
  /** The setting that names the model of each allowed provider. */
  model_keys: Record<string, string>
  /** True when the active revision names a provider this deployment no longer allows. */
  refused: boolean
}

/** The choice on the form (#1450): whether it is on, and the provider and the model typed in it. */
export interface ChoiceDraft {
  on: boolean
  provider: string
  model: string
}

/** The figures' provider and model (#1452): `auto` takes the text's provider, `none` sends no figure. */
export interface VisionChoice {
  provider: string
  model: string | null
  source: 'revision' | 'deployment'
  deployment_provider: string
  deployment_model: string | null
  /** The vision providers that may be chosen. */
  allowed: string[]
  /** True when the active revision names a vision provider this deployment no longer allows. */
  refused: boolean
}

/** The figure choice before or after a saved set: where the figures go, in the pair the server computed (#1452). */
export interface VisionSide {
  provider: string
  model: string | null
  source: 'revision' | 'deployment'
  figures_provider: string | null
  figures_model: string | null
}

export interface VisionChoiceChange {
  old: VisionSide
  new: VisionSide
}

/** The OCR language (#1452): `auto`, or Tesseract's language codes joined by `+`. */
export interface OcrLangSetting {
  value: string
  source: SettingSource
  deployment_value: string
}

export interface OcrLangChange {
  old: string
  new: string
}

/** The settings now: the active revision's overrides over the deployment's values. `choice`, `vision_choice` and
 *  `ocr_lang` are absent on an older server. */
export interface LlmSettingsAnswer {
  revision: number | null
  provider: string
  choice?: LlmChoice
  vision_choice?: VisionChoice
  ocr_lang?: OcrLangSetting
  max_attempts: number
  settings: LlmSetting[]
}

/** The overrides to save: the complete set; a name left out takes the deployment's value. */
export type LlmValues = Record<string, number | boolean | string>

/** The choice on the form: the draft's when the administrator has touched it, else the active revision's. A refused
 *  provider is not sent back: the deployment's values apply, so the save can go through. */
export function choiceOf(choice: LlmChoice, draft: ChoiceDraft | null): ChoiceDraft {
  if (draft) return draft
  return choice.source === 'revision' && !choice.refused
    ? { on: true, provider: choice.provider, model: choice.model }
    : { on: false, provider: '', model: '' }
}

/** The values of a choice: LLM_PROVIDER and the model's setting, together or not at all (the server refuses one without the other). */
export function choiceValues(draft: ChoiceDraft, modelKeys: Record<string, string>): LlmValues {
  const modelKey = modelKeys[draft.provider]
  if (!draft.on || modelKey === undefined) return {}
  return { LLM_PROVIDER: draft.provider, [modelKey]: draft.model }
}

/** The problem with a chosen provider: its model must be named. The server checks the rest. */
export function choiceError(draft: ChoiceDraft): string | null {
  return draft.on && draft.model.trim() === '' ? 'Enter a model.' : null
}

/** The names of the settings the registry does not hold (#1452), as the history and the preview show them. */
export const KEY_LABELS: Record<string, string> = {
  VISION_PROVIDER: 'Figures provider',
  VISION_MODEL: 'Figures model',
  OCR_LANG: 'OCR language',
}

/** The figures on the form (#1452): the same draft rule as the text's choice (`choiceOf`). `auto`, `none` or a vision
 *  provider, with its model. */
export type VisionDraft = ChoiceDraft

export function visionOf(vision: VisionChoice, draft: VisionDraft | null): VisionDraft {
  if (draft) return draft
  return vision.source === 'revision' && !vision.refused
    ? { on: true, provider: vision.provider, model: vision.model ?? '' }
    : { on: false, provider: '', model: '' }
}

/** The provider and the model the figures are read with now: the form's when it is on, else the active ones. */
export function shownVision(vision: VisionChoice, form: VisionDraft): { provider: string; model: string } {
  return form.on ? { provider: form.provider, model: form.model } : { provider: vision.provider, model: vision.model ?? '' }
}

/** The values of the figures: VISION_PROVIDER, and VISION_MODEL when a model is named (the server refuses a model
 *  with `none`).  Nothing when the form is off: the deployment's values apply. */
export function visionValues(draft: VisionDraft): LlmValues {
  if (!draft.on) return {}
  const values: LlmValues = { VISION_PROVIDER: draft.provider }
  if (draft.provider !== 'none' && draft.model.trim() !== '') values.VISION_MODEL = draft.model
  return values
}

/** The problem with the figures on the form: a named provider needs its model; `auto` and `none` take none. */
export function visionError(draft: VisionDraft): string | null {
  if (!draft.on) return null
  if (draft.provider === '') return 'Choose a provider.'
  return draft.provider !== 'auto' && draft.provider !== 'none' && draft.model.trim() === '' ? 'Enter a model.' : null
}

/** The provider and the model the figures are read with, as a pair to test: `auto` takes the text's provider.
 *  Null when no figure is sent (`none`) or no model is named: there is then nothing to prove. */
export function figuresPair(shown: { provider: string; model: string }, textProvider: string): InferenceCandidate | null {
  if (shown.provider === 'none' || shown.provider === '' || shown.model.trim() === '') return null
  return { provider: shown.provider === 'auto' ? textProvider : shown.provider, model: shown.model }
}

/** The OCR language on the form (#1452): the draft's when touched, else the active revision's. */
export interface OcrDraft {
  on: boolean
  value: string
}

export function ocrOf(ocr: OcrLangSetting, draft: OcrDraft | null): OcrDraft {
  if (draft) return draft
  return ocr.source === 'revision' ? { on: true, value: ocr.value } : { on: false, value: '' }
}

/** OCR_LANG when the form is on; nothing otherwise, and the deployment's language applies. */
export function ocrValues(draft: OcrDraft): LlmValues {
  return draft.on ? { OCR_LANG: draft.value } : {}
}

export function ocrError(draft: OcrDraft): string | null {
  return draft.on && draft.value.trim() === '' ? 'Enter auto, or language codes such as eng or eng+fra.' : null
}

/** One line of a preview or a history table: the name, and the value before and after (#1452). */
export interface ChangeRow {
  name: string
  old: string
  new: string
}

/** The rows of a figure choice change: the choice with its source, then where the figures go. */
export function visionChangeRows(change: VisionChoiceChange): ChangeRow[] {
  const choice = (side: VisionSide) => `${side.provider}${side.model ? ` / ${side.model}` : ''} (${side.source})`
  const sentTo = (side: VisionSide) => (side.figures_provider === null
    ? 'no figure is sent'
    : `${side.figures_provider}${side.figures_model ? ` / ${side.figures_model}` : ''}`)
  return [
    { name: KEY_LABELS.VISION_PROVIDER, old: choice(change.old), new: choice(change.new) },
    { name: 'Figures are sent to', old: sentTo(change.old), new: sentTo(change.new) },
  ]
}

export function ocrChangeRows(change: OcrLangChange): ChangeRow[] {
  return [{ name: KEY_LABELS.OCR_LANG, old: change.old, new: change.new }]
}

export interface SettingsSaveBody {
  values: LlmValues
  expected_revision: number | null
  reason: string
}

/** A save the server refused: 422 names the refused fields (`errors`), 409 gives the active revision it found. */
export class SettingsRefusedError extends Error {
  constructor(
    readonly status: number,
    readonly errors: Record<string, string>,
    readonly activeRevision: number | null,
  ) {
    super(`${status}: the settings were refused`)
    this.name = 'SettingsRefusedError'
  }
}

/** The settings now, with the registry's description of each. */
export const fetchSettings = () => req<LlmSettingsAnswer>('/settings/llm')

/** What saving these values would do, without writing anything. The answer has the shape of a restore preview. */
export const previewSettings = (values: LlmValues) =>
  req<RestorePreview>('/settings/llm/preview', {
    method: 'POST',
    body: JSON.stringify({ values }),
  })

/** Saves the values as a new revision. A refusal is a SettingsRefusedError; other failures are errors as `req` throws them. */
export async function saveSettings(body: SettingsSaveBody): Promise<LlmSettingsAnswer> {
  const res = await apiFetch('/api/settings/llm', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  if (res.ok) return res.json()
  throw await refusal(res, SettingsRefusedError)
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

/** The error of a write that failed: 422 and 409 become `Refused`, any other status an error the way `req` throws it. */
async function refusal(
  res: Response,
  Refused: new (status: number, errors: Record<string, string>, activeRevision: number | null) => Error,
): Promise<Error> {
  const text = await res.text().catch(() => res.statusText)
  const detail = jsonObject(text) as { errors?: unknown; active_revision?: unknown } | null
  if (res.status === 422) return new Refused(422, refusedFields(detail?.errors), null)
  if (res.status === 409) {
    return new Refused(409, {}, typeof detail?.active_revision === 'number' ? detail.active_revision : null)
  }
  return new Error(`${res.status}: ${text}`)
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
  throw await refusal(res, RestoreRefusedError)
}
