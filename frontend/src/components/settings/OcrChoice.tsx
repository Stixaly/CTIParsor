// The OCR of the scanned pages on the LLM settings page (#1452): the language they are read in, the pages a report may
// have read, and the state of the OCR engine on the worker. Its own block: an OCR failure is not a figures problem,
// and the reverse. Nothing is read or downloaded here: the languages are the ones the worker already has.

import type { ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { fetchLlmDiagnostic } from '../../api/client'
import { ocrError, type OcrDraft, type OcrLangSetting } from '../../api/llmSettings'
import type { OcrState } from '../../types'
import { inputStyle } from '../TokenPanel'

/** The engine's state in words, and how it reads (ok, warn, or a problem). Its own words: never about the figures. */
function engineText(s: OcrState): { text: string; tone: 'ok' | 'warn' | 'no' | 'ink' } {
  switch (s.status) {
    case 'ok':
      return { text: 'The OCR engine of the worker is ready.', tone: 'ok' }
    case 'engine_missing':
      return { text: `The OCR engine is missing: ${s.missing.join(', ')}. Scanned pages cannot be read.`, tone: 'no' }
    case 'languages_unknown':
      return { text: `The worker cannot list the languages Tesseract has${s.reason ? `: ${s.reason}` : ''}.`, tone: 'warn' }
    case 'language_missing':
      return {
        text: `Tesseract on the worker has no data for the deployment's ${s.missing_languages.join(', ')}. Install its tesseract-ocr package.`,
        tone: 'no',
      }
    case 'not_probed':
      return { text: 'The worker has not checked its OCR engine yet.', tone: 'ink' }
    default:
      return { text: s.reason || `The OCR state is ${s.status}.`, tone: 'warn' }
  }
}

const TONE_COLOR = { ok: 'var(--ok)', warn: 'var(--warn)', no: 'var(--no)', ink: 'var(--ink-3)' }

/** The OCR block: the language on the form, the worker's engine, and the page limit given as `children`. */
export default function OcrChoice({ ocr, value, errors, onChange, children }: {
  ocr: OcrLangSetting
  value: OcrDraft
  errors: Record<string, string>
  onChange: (next: OcrDraft) => void
  children: ReactNode
}) {
  // The worker's OCR state: absent on a worker of an earlier version, and then the page says so.
  const diagnostic = useQuery({ queryKey: ['llmDiagnostic'], queryFn: fetchLlmDiagnostic, retry: false })
  const state = diagnostic.data?.ocr
  const installed = state?.installed_languages ?? []
  const problem = ocrError(value)

  // Checked, the form starts from the active language; the deployment's applies when it is off.
  const toggle = (on: boolean) => onChange(on ? { on: true, value: ocr.value } : { on: false, value: '' })
  const engine = state ? engineText(state) : null
  // The worker judges the deployment's language: with a revision's language in use, a missing one is not a problem.
  const tone = state?.status === 'language_missing' && ocr.source === 'revision' ? 'ink' : engine?.tone ?? 'ink'

  return (
    <section style={{ marginTop: 16 }}>
      <h3 style={{ fontSize: 13, margin: '0 0 4px' }}>OCR</h3>
      <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: '0 0 4px' }}>
        Scanned pages are read with OCR before the analysis. Its language and its page limit are set here.
      </p>
      <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: '0 0 4px' }}>
        Now: {ocr.value} ({ocr.source})
      </p>
      {diagnostic.data && !state && (
        <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: '0 0 4px' }}>
          The worker is of an earlier version: it does not report its OCR state.
        </p>
      )}
      {diagnostic.isError && (
        <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: '0 0 4px' }}>
          The OCR state is not known: the diagnostic cannot be read.
        </p>
      )}
      {engine && (
        <p style={{ fontSize: 12, color: TONE_COLOR[tone], margin: '0 0 4px' }}>{engine.text}</p>
      )}

      <label style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 12, margin: '4px 0' }}>
        <input type="checkbox" checked={value.on} onChange={e => toggle(e.target.checked)} />
        Override the deployment&apos;s OCR language
      </label>
      {value.on && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, padding: '4px 0 0' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center' }}>
            <input type="text" aria-label="OCR language" list="ocr-languages" maxLength={200} style={{ ...inputStyle, width: 220 }}
              value={value.value} aria-invalid={errors.OCR_LANG || problem ? true : undefined}
              onChange={e => onChange({ on: true, value: e.target.value })} />
            <datalist id="ocr-languages">
              <option value="auto" />
              {installed.map(lang => <option key={lang} value={lang} />)}
            </datalist>
          </div>
          <p style={{ fontSize: 12, color: 'var(--ink-3)', margin: 0 }}>
            auto reads each page in the languages of its script. A language must already be installed on the worker:
            nothing is downloaded here.
          </p>
          {errors.OCR_LANG && (
            <p style={{ fontSize: 12, color: 'var(--no)', margin: 0 }}>
              <code style={{ fontSize: 12 }}>OCR_LANG</code>: {errors.OCR_LANG}
            </p>
          )}
          {problem && <p style={{ fontSize: 12, color: 'var(--no)', margin: 0 }}>{problem}</p>}
        </div>
      )}
      <div style={{ marginTop: 12 }}>{children}</div>
    </section>
  )
}
