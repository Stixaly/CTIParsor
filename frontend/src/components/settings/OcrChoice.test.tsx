import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import OcrChoice from './OcrChoice'
import type { OcrDraft, OcrLangSetting } from '../../api/llmSettings'
import type { LlmDiagnostic, OcrState } from '../../types'

const api = vi.hoisted(() => ({ fetchLlmDiagnostic: vi.fn() }))
vi.mock('../../api/client', async (orig) => ({ ...(await orig<object>()), ...api }))

const OCR: OcrLangSetting = { value: 'eng', source: 'revision', deployment_value: 'auto' }
const ON: OcrDraft = { on: true, value: 'eng' }
const OFF: OcrDraft = { on: false, value: '' }

const READY: OcrState = {
  status: 'ok', missing: [], language: 'auto', used: 'eng', missing_languages: [],
  installed_languages: ['eng', 'fra'], max_pages: 500, reason: '',
}

/** A diagnostic with the given OCR state; no `ocr` at all is a worker of an earlier version. */
const withOcr = (ocr: Partial<OcrState>) => ({ ocr: { ...READY, ...ocr } })
const EARLIER: Partial<LlmDiagnostic> = {}

function renderOcr(over: Partial<{ ocr: OcrLangSetting; value: OcrDraft; errors: Record<string, string> }> = {}) {
  const onChange = vi.fn()
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const utils = render(
    <QueryClientProvider client={qc}>
      <OcrChoice ocr={over.ocr ?? OCR} value={over.value ?? ON} errors={over.errors ?? {}} onChange={onChange}>
        <p>the page limit row</p>
      </OcrChoice>
    </QueryClientProvider>,
  )
  return { ...utils, onChange }
}

const language = () => screen.findByRole('combobox', { name: 'OCR language' })

beforeEach(() => {
  api.fetchLlmDiagnostic.mockReset().mockResolvedValue(withOcr({}))
})

describe('OcrChoice — the language (#1452)', () => {
  it('shows the language now, with its source', async () => {
    renderOcr({ value: OFF })
    expect(screen.getByText('Now: eng (revision)')).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'OCR' })).toBeTruthy()
  })

  it('offers the languages the worker has installed, and never a download', async () => {
    renderOcr()
    await screen.findByText('The OCR engine of the worker is ready.')
    const options = Array.from(document.querySelectorAll('#ocr-languages option')).map(o => o.getAttribute('value'))
    expect(options).toEqual(['auto', 'eng', 'fra'])
    expect(screen.getByText(/nothing is downloaded here/)).toBeTruthy()
  })

  it('sends the typed language, and the off state to the deployment\'s', async () => {
    const { onChange } = renderOcr()
    fireEvent.change(await language(), { target: { value: 'eng+fra' } })
    expect(onChange).toHaveBeenLastCalledWith({ on: true, value: 'eng+fra' })
    fireEvent.click(screen.getByRole('checkbox', { name: 'Override the deployment\'s OCR language' }))
    expect(onChange).toHaveBeenLastCalledWith(OFF)
  })

  it('blocks an empty language, beside the field', async () => {
    renderOcr({ value: { on: true, value: '' } })
    expect(await screen.findByText(/Enter auto, or language codes/)).toBeTruthy()
    expect((await language()).getAttribute('aria-invalid')).toBe('true')
  })

  it('shows the server\'s refusal of the language beside the field', async () => {
    renderOcr({ errors: { OCR_LANG: 'Tesseract on a worker has no data for deu' } })
    expect(await screen.findByText(/Tesseract on a worker has no data for deu/)).toBeTruthy()
    expect((await language()).getAttribute('aria-invalid')).toBe('true')
  })

  it('renders the page limit it is given, inside the block', async () => {
    renderOcr({ value: OFF })
    expect(await screen.findByText('the page limit row')).toBeTruthy()
  })
})

describe('OcrChoice — the engine of the worker (#1452)', () => {
  it.each([
    [{ status: 'ok' }, 'The OCR engine of the worker is ready.'],
    [{ status: 'engine_missing', missing: ['tesseract', 'pdftoppm'] },
      'The OCR engine is missing: tesseract, pdftoppm. Scanned pages cannot be read.'],
    [{ status: 'languages_unknown', reason: 'no tessdata directory' },
      'The worker cannot list the languages Tesseract has: no tessdata directory.'],
    [{ status: 'language_missing', missing_languages: ['deu'] },
      'Tesseract on the worker has no data for the deployment\'s deu. Install its tesseract-ocr package.'],
    [{ status: 'not_probed' }, 'The worker has not checked its OCR engine yet.'],
  ])('says the %o state in words', async (over, text) => {
    api.fetchLlmDiagnostic.mockResolvedValue(withOcr(over as Partial<OcrState>))
    renderOcr()
    expect(await screen.findByText(text)).toBeTruthy()
  })

  it.each([['deployment', 'var(--no)'], ['revision', 'var(--ink-3)']] as const)(
    'shows a language the deployment lacks as a problem only while it is the one in use (%s)', async (source, color) => {
      api.fetchLlmDiagnostic.mockResolvedValue(withOcr({ status: 'language_missing', missing_languages: ['deu'] }))
      renderOcr({ ocr: { value: 'eng', source, deployment_value: 'deu' } })
      expect((await screen.findByText(/no data for the deployment's deu/)).style.color).toBe(color)
    })

  it('says a worker of an earlier version publishes no OCR state', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(EARLIER)
    renderOcr()
    expect(await screen.findByText('The worker is of an earlier version: it does not report its OCR state.')).toBeTruthy()
  })

  it('says the OCR state is not known when the diagnostic cannot be read, and keeps the form', async () => {
    api.fetchLlmDiagnostic.mockRejectedValue(new Error('500: boom'))
    renderOcr()
    expect(await screen.findByText('The OCR state is not known: the diagnostic cannot be read.')).toBeTruthy()
    expect(await language()).toBeTruthy()
  })

  it('speaks of OCR only, never of the figures', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(withOcr({ status: 'engine_missing', missing: ['tesseract'] }))
    renderOcr()
    await screen.findByText(/The OCR engine is missing/)
    expect(screen.queryByText(/figure/i)).toBeNull()
  })
})
