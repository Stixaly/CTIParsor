// The LLM settings on the Administration page (ADR-0149, #1451): each setting is either
// overridden here or left to the deployment's value. A change is previewed first; saving it
// writes a new revision of exactly the values the preview showed. Every call goes through
// src/api/llmSettings.ts.

import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { errorDetail } from '../../api/client'
import {
  choiceError, choiceOf, choiceValues, fetchSettings, figuresPair, ocrChangeRows, ocrOf, ocrError,
  ocrValues, previewSettings, saveSettings, SettingsRefusedError, shownVision, visionChangeRows, visionError, visionOf,
  visionValues, type ChoiceDraft, type LlmSetting, type LlmSettingsAnswer, type LlmValues, type OcrDraft, type RestorePreview,
  type SettingsSaveBody, type SettingValue, type VisionDraft,
} from '../../api/llmSettings'
import type { InferenceCandidate } from '../../types'
import { buttonStyle, cell, inputStyle } from '../TokenPanel'
import FiguresChoice from './FiguresChoice'
import OcrChoice from './OcrChoice'
import ProviderChoice from './ProviderChoice'

const CURRENT = ['settings', 'llm', 'current'] as const
const REASON_MAX = 500

const GROUP_TITLES: Record<string, string> = {
  'llm.sampling': 'Sampling',
  'llm.limits': 'Time limits',
  'llm.concurrency': 'Parallel calls',
  'llm.budgets': 'Budgets',
  'llm.output': 'Output',
}
const GROUP_ORDER = Object.keys(GROUP_TITLES)
// The limits of the figures and of the OCR are on their own blocks, not in the list (#1452).
const FIGURE_GROUP = 'vision.limits'
const OCR_GROUP = 'ocr.limits'

/** What a setting's field holds: whether it is overridden, and the text typed in it (true or false for a bool). */
interface Field {
  on: boolean
  text: string
}
/** The fields the administrator changed, and only them: a setting another administrator saved meanwhile is not undone. */
type Draft = Record<string, Field>

/** The preview on screen, with the values it was made for: Save sends exactly these. */
interface Review {
  preview: RestorePreview
  values: LlmValues
}

interface PreviewVars {
  values: LlmValues
  /** The draft's version when the preview was asked for: an answer for an older draft is dropped. */
  version: number
  /** The revision the values were completed from: a preview made against another one would undo what it saved. */
  revision: number | null
}

function textOf(value: SettingValue): string {
  return value === null ? '' : String(value)
}

/** A value as it reads in a sentence: null is not set, and a number carries its unit. */
function shown(value: SettingValue, unit: string): string {
  if (value === null) return 'not set'
  return typeof value === 'number' && unit ? `${value} ${unit}` : String(value)
}

/** The field of a setting: the draft's when there is one, else the one the active revision gives. */
function fieldOf(s: LlmSetting, draft: Draft | null): Field {
  return draft?.[s.key] ?? { on: s.source === 'revision', text: textOf(s.value) }
}

/** The problem with an overridden number: it must be a number. The bounds are the server's to check. */
function fieldError(s: LlmSetting, field: Field): string | null {
  if (!field.on || s.kind === 'bool') return null
  return field.text.trim() === '' || !Number.isFinite(Number(field.text)) ? 'Enter a number.' : null
}

/** The complete set of overrides: the settings whose field is on, with the values typed in them. */
function valuesOf(settings: LlmSetting[], draft: Draft | null): LlmValues {
  const values: LlmValues = {}
  for (const s of settings) {
    const field = fieldOf(s, draft)
    if (field.on) values[s.key] = s.kind === 'bool' ? field.text === 'true' : Number(field.text)
  }
  return values
}

/** The settings by group, in the order of the titles; a group without a title keeps the order it came in. */
function groupsOf(settings: LlmSetting[]): [string, LlmSetting[]][] {
  const groups = new Map<string, LlmSetting[]>()
  for (const s of settings) groups.set(s.group, [...(groups.get(s.group) ?? []), s])
  const rank = (g: string) => {
    const i = GROUP_ORDER.indexOf(g)
    return i === -1 ? GROUP_ORDER.length : i
  }
  return [...groups.entries()].sort(([a], [b]) => rank(a) - rank(b))
}

function refusalText(errors: Record<string, string>): string {
  const parts = Object.entries(errors).map(([name, message]) => `${name}: ${message}`)
  return parts.length > 0 ? `Nothing was saved. ${parts.join(' ')}` : 'Nothing was saved.'
}

/** One setting: its override, its field, what it is now, and why it may have no effect. */
function SettingRow({ s, field, problem, provider, onChange }: {
  s: LlmSetting
  field: Field
  problem: string | null
  provider: string
  onChange: (field: Field) => void
}) {
  // A setting the provider never reads can be turned off, not on; its field is only editable when it is on.
  const editable = field.on && s.has_effect
  // Off, the field shows the value without the override; a default that follows another setting is already in `value`.
  const shownText = field.on ? field.text : textOf(s.source === 'revision' ? s.deployment_value : s.value)
  const problemId = `${s.key}-problem`
  const helpId = `${s.key}-help`
  const effectId = `${s.key}-effect`
  const describedBy = [helpId, !s.has_effect && effectId, problem && problemId].filter(Boolean).join(' ')

  return (
    <div style={{ padding: '8px 0', borderBottom: '1px solid var(--rule-soft)' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
        <input type="checkbox" aria-label={`Override ${s.key}`} checked={field.on} aria-describedby={describedBy}
          disabled={!s.has_effect && !field.on}
          onChange={e => onChange(e.target.checked ? { on: true, text: textOf(s.value) } : { on: false, text: '' })} />
        <code style={{ fontSize: 12 }}>{s.key}</code>
        <span style={{ fontSize: 12, color: 'var(--ink-3)' }}>Now: {shown(s.value, s.unit)} ({s.source})</span>
      </div>
      <p id={helpId} style={{ fontSize: 12, color: 'var(--ink-3)', margin: '4px 0' }}>{s.description}</p>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
        {s.kind === 'bool' ? (
          <select aria-label={s.key} style={inputStyle} value={shownText} disabled={!editable}
            aria-describedby={describedBy}
            onChange={e => onChange({ on: true, text: e.target.value })}>
            {shownText === '' && <option value="" disabled>not set</option>}
            <option value="true">true</option>
            <option value="false">false</option>
          </select>
        ) : (
          <input type="number" aria-label={s.key} style={{ ...inputStyle, width: 120 }} value={shownText}
            min={s.bounds?.lo} max={s.bounds?.hi} step={s.kind === 'int' ? 1 : 'any'} disabled={!editable}
            aria-invalid={problem ? true : undefined}
            aria-describedby={describedBy}
            onChange={e => onChange({ on: true, text: e.target.value })} />
        )}
        {s.unit && <span style={{ fontSize: 12, color: 'var(--ink-3)' }}>{s.unit}</span>}
        {s.bounds && <span style={{ fontSize: 12, color: 'var(--ink-3)' }}>Bounds: {s.bounds.lo} to {s.bounds.hi}</span>}
      </div>
      {problem && <p id={problemId} style={{ fontSize: 12, color: 'var(--no)', margin: '4px 0' }}>{problem}</p>}
      {!s.has_effect && (
        <p id={effectId} style={{ fontSize: 12, color: 'var(--warn)', margin: '4px 0' }}>
          No effect with the {provider} provider.{s.providers && ` Used by: ${s.providers.join(', ')}.`}
        </p>
      )}
    </div>
  )
}

/** The LLM settings, for an administrator: the overrides, the preview of a change, and its save. */
export default function SettingsEditor() {
  const qc = useQueryClient()
  const query = useQuery({ queryKey: CURRENT, queryFn: fetchSettings })
  const data: LlmSettingsAnswer | undefined = query.data
  const settings = data?.settings ?? []
  // The provider and the model (#1450): absent on an older server, and then the section is not shown.
  const choice = data?.choice

  // The draft is null until the administrator changes a field, so a background reload never overwrites it.
  const [draft, setDraft] = useState<Draft | null>(null)
  // The choice is null until the administrator changes it, for the same reason.
  const [choiceDraft, setChoiceDraft] = useState<ChoiceDraft | null>(null)
  const formChoice = choice ? choiceOf(choice, choiceDraft) : null
  // The figures and the OCR language (#1452): absent on an older server, and then their blocks are not shown.
  const vision = data?.vision_choice
  const ocr = data?.ocr_lang
  const [visionDraft, setVisionDraft] = useState<VisionDraft | null>(null)
  const [ocrDraft, setOcrDraft] = useState<OcrDraft | null>(null)
  const formVision = vision ? visionOf(vision, visionDraft) : null
  const formOcr = ocr ? ocrOf(ocr, ocrDraft) : null
  const [reason, setReason] = useState('')
  // The preview on screen. A change to the draft closes it; `version` drops an answer that comes back after one.
  const [review, setReview] = useState<Review | null>(null)
  const version = useRef(0)
  // The preview opens below the form: the focus brings it into view, and tells a screen reader.
  const panel = useRef<HTMLDivElement>(null)
  const open = review !== null
  useEffect(() => { if (open) panel.current?.focus() }, [open])
  const [status, setStatus] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  const replaceDraft = (next: Draft) => {
    version.current += 1
    setReview(null)
    setDraft(next)
  }
  const edit = (key: string, field: Field) => {
    replaceDraft({ ...draft, [key]: field })
  }
  // A change of the provider or the model closes the preview too, as a change of a field does.
  const changeChoice = (next: ChoiceDraft) => {
    version.current += 1
    setReview(null)
    setChoiceDraft(next)
  }
  const changeVision = (next: VisionDraft) => {
    version.current += 1
    setReview(null)
    setVisionDraft(next)
  }
  const changeOcr = (next: OcrDraft) => {
    version.current += 1
    setReview(null)
    setOcrDraft(next)
  }
  const resetAll = () => {
    setChoiceDraft({ on: false, provider: '', model: '' })
    setVisionDraft({ on: false, provider: '', model: '' })
    setOcrDraft({ on: false, value: '' })
    replaceDraft(Object.fromEntries(settings.map(s => [s.key, { on: false, text: '' }])))
  }

  // The problems of the fields that are on: they block the preview and show beside their fields.
  const problems: Record<string, string> = {}
  for (const s of settings) {
    const message = fieldError(s, fieldOf(s, draft))
    if (message) problems[s.key] = message
  }
  const choiceBlocked = formChoice !== null && choiceError(formChoice) !== null
  const figuresBlocked = formVision !== null && visionError(formVision) !== null
  const ocrBlocked = formOcr !== null && ocrError(formOcr) !== null
  // The text's provider in use, and the deployment's: `auto` names the figures' provider after them (#1452).
  const textProvider = choice?.provider ?? data?.provider ?? ''
  const deploymentTextProvider = choice?.deployment_provider ?? data?.provider ?? ''
  // The pair the text test shows: the form's when on, else the pair a new analysis uses now (#1452).
  const textPair: InferenceCandidate = formChoice?.on
    ? { provider: formChoice.provider, model: formChoice.model }
    : { provider: textProvider, model: choice?.model ?? '' }
  // The pair the figures' test asks for: the figures as shown, with `auto` on the text's provider; null when none.
  const figures = vision && formVision ? figuresPair(shownVision(vision, formVision), textPair.provider) : null
  // The provider the figure limits are read with, for their "no effect" note: under auto, the text's.
  const figuresName = vision && formVision
    ? (shownVision(vision, formVision).provider === 'auto' ? textPair.provider : shownVision(vision, formVision).provider)
    : ''

  const preview = useMutation({
    mutationFn: (v: PreviewVars) => previewSettings(v.values),
    onMutate: () => {
      setStatus(null)
      setError(null)
    },
    onSuccess: (answer, v) => {
      if (v.version !== version.current) return
      if (answer.revision !== v.revision) {
        // Another administrator saved since the page read the settings: their overrides are not in these values.
        setError(`The active revision changed to ${answer.revision ?? 'none'} since this page was loaded. Your changes are kept: preview them again.`)
        void qc.invalidateQueries({ queryKey: ['settings', 'llm'] })
        return
      }
      setReview({ preview: answer, values: v.values })
    },
    onError: err => setError(`Could not preview the changes: ${errorDetail(err)}`),
  })

  const save = useMutation({
    mutationFn: (body: SettingsSaveBody) => saveSettings(body),
    onMutate: () => {
      setStatus(null)
      setError(null)
    },
    onSuccess: answer => {
      setReview(null)
      setDraft(null)
      setChoiceDraft(null)
      setVisionDraft(null)
      setOcrDraft(null)
      setReason('')
      qc.setQueryData(CURRENT, answer)
      setStatus(`Revision ${answer.revision} saved. It applies to the next analysis.`)
      void qc.invalidateQueries({ queryKey: ['settings', 'llm'] })
      // The provider and the model are what the installation page diagnoses (#1450).
      void qc.invalidateQueries({ queryKey: ['llmDiagnostic'] })
    },
    onError: err => {
      if (err instanceof SettingsRefusedError && err.status === 409) {
        // The active revision moved on: the preview is stale and closes. The draft stays as the administrator left it.
        setReview(null)
        setError(`The active revision changed to ${err.activeRevision ?? 'none'} since the preview was made. Nothing was saved.`)
        void qc.invalidateQueries({ queryKey: ['settings', 'llm'] })
        return
      }
      if (err instanceof SettingsRefusedError) {
        // The refused fields show on the preview and beside their fields; Save stays off until a change.
        setReview(r => r && { ...r, preview: { ...r.preview, valid: false, errors: err.errors } })
        setError(refusalText(err.errors))
        return
      }
      setError(`The save failed: ${errorDetail(err)}`)
    },
  })

  const busy = preview.isPending || save.isPending
  // The choice, the figures and the OCR language count as a change: the server keeps them out of `changes`.
  const choiceChange = review?.preview.choice_change ?? null
  const visionChange = review?.preview.vision_choice_change ?? null
  const ocrChange = review?.preview.ocr_lang_change ?? null
  const anyChange = review !== null && (review.preview.changes.length > 0 || choiceChange !== null || visionChange !== null || ocrChange !== null)
  const canSave = review !== null && review.preview.valid && anyChange && !busy

  // The values of the form: the overrides, and the choice, the figures and the OCR language as their pairs (the server
  // refuses one without the other).
  const formValues = (): LlmValues => ({
    ...valuesOf(settings, draft),
    ...(choice && formChoice ? choiceValues(formChoice, choice.model_keys) : {}),
    ...(formVision ? visionValues(formVision) : {}),
    ...(formOcr ? ocrValues(formOcr) : {}),
  })
  const requestPreview = () => preview.mutate({
    values: formValues(), version: version.current, revision: data?.revision ?? null,
  })
  // Save sends the values the preview showed, and the revision it was made against.
  const requestSave = () => {
    if (review === null) return
    save.mutate({ values: review.values, expected_revision: review.preview.revision, reason: reason.trim() })
  }

  // One setting's row; `provider` is the one its "no effect" note names.
  const rowOf = (s: LlmSetting, provider: string) => (
    <SettingRow key={s.key} s={s} field={fieldOf(s, draft)}
      problem={problems[s.key] ?? review?.preview.errors[s.key] ?? null}
      provider={provider}
      onChange={field => edit(s.key, field)} />
  )

  const notice = (
    <>
      {status && <p role="status" style={{ margin: '8px 0', fontSize: 12, color: 'var(--ink-3)' }}>{status}</p>}
      {error && <p role="alert" style={{ margin: '8px 0', fontSize: 12, color: 'var(--no)', overflowWrap: 'anywhere' }}>{error}</p>}
    </>
  )

  return (
    <section aria-labelledby="settings-llm" style={{ marginTop: 32 }}>
      <h2 id="settings-llm" style={{ fontSize: 15, margin: '0 0 4px' }}>LLM settings</h2>

      {query.isError && (
        <p role="alert" style={{ fontSize: 12, color: 'var(--no)' }}>
          Could not load the LLM settings: {errorDetail(query.error)}
        </p>
      )}
      {query.isPending && !query.isError && <p style={{ fontSize: 12, color: 'var(--ink-3)' }}>Loading the LLM settings…</p>}

      {data && (
        <>
          <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: '0 0 4px' }}>
            Active provider: {data.provider}. Changes apply to the next analysis. Analyses already submitted keep their settings.
          </p>
          <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: '0 0 12px' }}>
            A failed call is tried {data.max_attempts} times in all.
          </p>

          {notice}

          {/* Off during a save: what is typed then would be lost with the draft. */}
          <fieldset disabled={save.isPending} style={{ border: 0, margin: 0, padding: 0, minWidth: 0 }}>
            {choice && formChoice && (
              <ProviderChoice choice={choice} value={formChoice} errors={review?.preview.errors ?? {}}
                figures={figures} onChange={changeChoice} />
            )}
            {vision && formVision && (
              <FiguresChoice vision={vision} value={formVision} textProvider={textProvider} deploymentTextProvider={deploymentTextProvider}
                textPair={textPair} figures={figures} errors={review?.preview.errors ?? {}} onChange={changeVision}>
                {settings.filter(s => s.group === FIGURE_GROUP).map(s => rowOf(s, figuresName))}
              </FiguresChoice>
            )}
            {ocr && formOcr && (
              <OcrChoice ocr={ocr} value={formOcr} errors={review?.preview.errors ?? {}} onChange={changeOcr}>
                {settings.filter(s => s.group === OCR_GROUP).map(s => rowOf(s, data.provider))}
              </OcrChoice>
            )}
            {groupsOf(settings.filter(s => s.group !== FIGURE_GROUP && s.group !== OCR_GROUP)).map(([group, items]) => (
              <div key={group} style={{ marginTop: 16 }}>
                <h3 style={{ fontSize: 13, margin: '0 0 4px' }}>{GROUP_TITLES[group] ?? group}</h3>
                {items.map(s => rowOf(s, data.provider))}
              </div>
            ))}
          </fieldset>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center', marginTop: 16 }}>
            <button type="button" className="btn-primary"
              disabled={Object.keys(problems).length > 0 || choiceBlocked || figuresBlocked || ocrBlocked || busy}
              onClick={requestPreview}>
              Preview changes
            </button>
            <button type="button" style={buttonStyle} disabled={save.isPending} onClick={resetAll}>
              Reset all to the deployment&apos;s values
            </button>
          </div>
        </>
      )}

      {review && (
        <div role="region" ref={panel} tabIndex={-1} aria-label="Preview of the LLM settings changes"
          style={{ marginTop: 20, padding: 16, border: '1px solid var(--rule)', borderRadius: 6, background: 'var(--bg-elev)' }}>
          <h3 style={{ fontSize: 13, margin: '0 0 8px' }}>Preview of the changes</h3>
          {/* A refused value is left out of the changes the server computes: they would mislead. */}
          {review.preview.valid && anyChange && (
            <table style={{ width: '100%', borderCollapse: 'collapse', marginBottom: 8 }}>
              <caption style={{ position: 'absolute', left: -9999 }}>Changes to save</caption>
              <thead>
                <tr>
                  {['Setting', 'Now', 'New'].map(h => <th key={h} scope="col" style={cell}>{h}</th>)}
                </tr>
              </thead>
              <tbody>
                {choiceChange && (
                  <>
                    <tr>
                      <td style={cell}>Provider</td>
                      <td style={cell}>{choiceChange.old.provider} <span style={{ color: 'var(--ink-3)' }}>({choiceChange.old.source})</span></td>
                      <td style={cell}>{choiceChange.new.provider} <span style={{ color: 'var(--ink-3)' }}>({choiceChange.new.source})</span></td>
                    </tr>
                    <tr>
                      <td style={cell}>Model</td>
                      <td style={cell}>{choiceChange.old.model} <span style={{ color: 'var(--ink-3)' }}>({choiceChange.old.source})</span></td>
                      <td style={cell}>{choiceChange.new.model} <span style={{ color: 'var(--ink-3)' }}>({choiceChange.new.source})</span></td>
                    </tr>
                  </>
                )}
                {visionChange && visionChangeRows(visionChange).map(row => (
                  <tr key={row.name}>
                    <td style={cell}>{row.name}</td>
                    <td style={cell}>{row.old}</td>
                    <td style={cell}>{row.new}</td>
                  </tr>
                ))}
                {ocrChange && ocrChangeRows(ocrChange).map(row => (
                  <tr key={row.name}>
                    <td style={cell}>{row.name}</td>
                    <td style={cell}>{row.old}</td>
                    <td style={cell}>{row.new}</td>
                  </tr>
                ))}
                {review.preview.changes.map(c => (
                  <tr key={c.key}>
                    <td style={cell}><code style={{ fontSize: 12 }}>{c.key}</code></td>
                    <td style={cell}>{shown(c.old_value, c.unit)} <span style={{ color: 'var(--ink-3)' }}>({c.old_source})</span></td>
                    <td style={cell}>{shown(c.new_value, c.unit)} <span style={{ color: 'var(--ink-3)' }}>({c.new_source})</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {review.preview.valid && !anyChange && (
            <p style={{ fontSize: 13, color: 'var(--ink-3)' }}>Nothing would change: the active revision already holds these values.</p>
          )}
          {/* A warning key may come twice (#1450): the position keeps the React keys unique. */}
          {review.preview.warnings.map((w, i) => (
            <p key={`${w.key}-${i}`} style={{ fontSize: 12, color: 'var(--warn)', margin: '4px 0' }}>
              <code style={{ fontSize: 12 }}>{w.key}</code>: {w.message}
            </p>
          ))}
          <p style={{ fontSize: 12, color: review.preview.provider.state === 'failed' ? 'var(--warn)' : 'var(--ink-3)', margin: '4px 0' }}>
            Provider {review.preview.provider.name}: {review.preview.provider.state}. {review.preview.provider.detail}
          </p>
          {Object.entries(review.preview.errors).map(([name, message]) => (
            <p key={name} style={{ fontSize: 12, color: 'var(--no)', margin: '4px 0' }}>
              <code style={{ fontSize: 12 }}>{name}</code>: {message}
            </p>
          ))}

          <label style={{ display: 'flex', flexDirection: 'column', gap: 4, margin: '12px 0 8px' }}>
            <span style={{ fontSize: 12, color: 'var(--ink-3)' }}>Reason (optional, {REASON_MAX} characters at most)</span>
            <textarea rows={2} maxLength={REASON_MAX} value={reason} onChange={e => setReason(e.target.value)}
              style={{ ...inputStyle, resize: 'vertical' }} />
          </label>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <button type="button" className="btn-primary" disabled={!canSave} onClick={requestSave}>Save</button>
            <button type="button" style={buttonStyle} disabled={save.isPending} onClick={() => setReview(null)}>Cancel</button>
          </div>
        </div>
      )}
    </section>
  )
}
