// #1142 lot 2: the analyst chooses a destination, previews, then exports.
// The dialog is tested in isolation: the page wires it to the real client,
// here the mock client stands in for the server.
// jsdom does not implement HTMLDialogElement.showModal()/close(); polyfill them so
// the native <dialog> used by OpenCtiExportDialog (calibrated on DuplicateImportDialog)
// works under vitest.
if (typeof HTMLDialogElement.prototype.showModal !== 'function') {
  HTMLDialogElement.prototype.showModal = function (this: HTMLDialogElement) {
    this.style.display = 'block'
    this.hidden = false
  }
}
if (typeof HTMLDialogElement.prototype.close !== 'function') {
  HTMLDialogElement.prototype.close = function (this: HTMLDialogElement) {
    this.style.display = 'none'
    this.hidden = true
  }
}

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, fireEvent, render, screen } from '@testing-library/react'
import { useState } from 'react'
import { ThemeProvider } from '../../context/ThemeContext'
import OpenCtiExportDialog from './OpenCtiExportDialog'
import { previewOpenCtiExport, exportToOpenCti, errorDetail } from '../../api/client'
import type { DestinationChoice, ExportPreview, ExportResult } from '../../types'

const DESTINATIONS: DestinationChoice[] = [
  { name: 'opencti', max_tlp: 'RED', max_pap: 'AMBER' },
  { name: 'other', max_tlp: 'AMBER', max_pap: 'AMBER' },
]

const PREVIEW: ExportPreview = {
  destination: 'opencti',
  bundle_sha256: 'sha',
  checked_at: '2026-01-01T00:00:00Z',
  objects: [],
  counts: { new: 0, joins: 0, ambiguous: 0, unverified: 0 },
}

const _RESULT: ExportResult = {
  job_id: 'job-1', destination: 'opencti', status: 'delivered',
  idempotency_key: 'key', attempts: 1, result: null, error: null,
}

// hoisted so vi.mock can reference it without TDZ
const api = vi.hoisted(() => ({
  previewOpenCtiExport: vi.fn(),
  exportToOpenCti: vi.fn(),
}))

vi.mock('../../api/client', async () => ({
  ...(await vi.importActual<typeof import('../../api/client')>('../../api/client')),
  previewOpenCtiExport: api.previewOpenCtiExport,
  exportToOpenCti: api.exportToOpenCti,
  errorDetail: (e: unknown) => String(e),
}))

const mockPreview = vi.mocked(api.previewOpenCtiExport)
const mockExport = vi.mocked(api.exportToOpenCti)

// A small harness that owns the dialog state so hooks can be called in a
// component context.
function DialogHarness({
  destinations,
  initialSelected,
  onClose,
  result = null,
  listError = null,
  listLoading = false,
}: {
  destinations: DestinationChoice[]
  initialSelected?: DestinationChoice | null
  onClose: () => void
  result?: ExportResult | null
  listError?: string | null
  listLoading?: boolean
}) {
  const [selected, setSelected] = useState<DestinationChoice | null>(initialSelected ?? null)
  const [preview, setPreview] = useState<ExportPreview | null>(null)
  const [exporting, setExporting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [dialogResult, setDialogResult] = useState<ExportResult | null>(result)

  const onSelect = (dest: DestinationChoice | null) => {
    setSelected(dest)
    setPreview(null)
    setError(null)
  }
  const onPreview = async (dest: DestinationChoice) => {
    setSelected(dest)
    setPreview(null)
    setError(null)
    try {
      const p = await previewOpenCtiExport('job-1', dest.name)
      setPreview(p)
    } catch (e) {
      setError(errorDetail(e))
    }
  }
  const onExport = async () => {
    if (!preview || !selected) return
    setExporting(true)
    setError(null)
    try {
      const r = await exportToOpenCti('job-1', selected.name, preview.bundle_sha256)
      setExporting(false)
      setDialogResult(r)
    } catch (e) {
      setExporting(false)
      setError(errorDetail(e))
    }
  }

  return (
    <ThemeProvider>
      <OpenCtiExportDialog
        jobId="job-1"
        destinations={destinations}
        selected={selected}
        preview={preview}
        exporting={exporting}
        error={error}
        result={dialogResult}
        listError={listError}
        listLoading={listLoading}
        restoreFocus={null}
        onClose={onClose}
        onSelect={onSelect}
        onPreview={onPreview}
        onExport={onExport}
      />
    </ThemeProvider>
  )
}

beforeEach(() => {
  mockPreview.mockReset()
  mockExport.mockReset()
})
afterEach(() => {
  vi.restoreAllMocks()
})

describe('OpenCtiExportDialog', () => {
  it('shows a message and no export button when there is no destination', () => {
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={[]} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    expect(screen.getByText('No OpenCTI destination is configured; ask an administrator.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Export$/ })).not.toBeInTheDocument()
    unmount()
  })

  it('previews the stored bundle for the chosen destination', async () => {
    mockPreview.mockResolvedValue(PREVIEW)
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    const select = screen.getByRole('combobox')
    fireEvent.change(select, { target: { value: 'opencti' } })
    await screen.findByRole('button', { name: /^Preview$/ })
    fireEvent.click(screen.getByRole('button', { name: /^Preview$/ }))
    await screen.findByText('New 0 · joins 0 · ambiguous 0 · unverified 0')
    expect(mockPreview).toHaveBeenCalledWith('job-1', 'opencti')
    expect(screen.getByText('New 0 · joins 0 · ambiguous 0 · unverified 0')).toBeInTheDocument()
    unmount()
  })

  it('clears the preview when the destination changes', async () => {
    mockPreview.mockResolvedValue(PREVIEW)
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    const select = screen.getByRole('combobox')
    fireEvent.change(select, { target: { value: 'opencti' } })
    await screen.findByRole('button', { name: /^Preview$/ })
    fireEvent.click(screen.getByRole('button', { name: /^Preview$/ }))
    await screen.findByText('New 0 · joins 0 · ambiguous 0 · unverified 0')
    expect(screen.getByText('New 0 · joins 0 · ambiguous 0 · unverified 0')).toBeInTheDocument()
    fireEvent.change(select, { target: { value: 'other' } })
    await screen.findByRole('button', { name: /^Preview$/ })
    expect(screen.queryByText('New 0 · joins 0 · ambiguous 0 · unverified 0')).not.toBeInTheDocument()
    unmount()
  })

  // ── Tour 4 (bug hunt 2, T1/T2): these two tests used to announce more than
  //    they proved — the "double click" clicked once, and "while in flight" never
  //    looked at the in-flight state.  Both now hold the promise open and check
  //    the protection DURING the call. ─────────────────────────────────────────

  it('exports with the preview bundle_sha256 and disables the button while in flight', async () => {
    mockPreview.mockResolvedValue(PREVIEW)
    const held: Array<(r: ExportResult) => void> = []
    mockExport.mockImplementation(() => new Promise<ExportResult>(resolve => { held.push(resolve) }))
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    await previewOpenCti()
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    // IN FLIGHT (promise held): the button is still there, disabled, "Exporting…".
    const inFlight = await screen.findByRole('button', { name: /^Exporting…$/ })
    expect(inFlight).toBeDisabled()
    expect(mockExport).toHaveBeenCalledTimes(1)
    // Answered (success): the result takes the block's place as a status line.
    await act(async () => { held.forEach(resolve => resolve(_RESULT)) })
    expect(await screen.findByRole('status')).toHaveTextContent('Export to opencti — delivered (1 attempt).')
    expect(mockExport).toHaveBeenCalledWith('job-1', 'opencti', 'sha')
    unmount()
  })

  it('only calls export once on a double click', async () => {
    mockPreview.mockResolvedValue(PREVIEW)
    const held: Array<(r: ExportResult) => void> = []
    mockExport.mockImplementation(() => new Promise<ExportResult>(resolve => { held.push(resolve) }))
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    await previewOpenCti()
    const button = screen.getByRole('button', { name: /^Export$/ })
    fireEvent.click(button)
    fireEvent.click(button)                 // second click WHILE the call is in flight
    expect(mockExport).toHaveBeenCalledTimes(1)
    await act(async () => { held.forEach(resolve => resolve(_RESULT)) })
    unmount()
  })

  // ── Tour 4, point 3 (B3): while the push runs the analyst keeps seeing WHAT
  //    is being exported — the button stays mounted, disabled, "Exporting…". ───

  it('keeps the export feedback visible while the push is in flight', async () => {
    mockPreview.mockResolvedValue(PREVIEW)
    let finish: ((r: ExportResult) => void) | null = null
    mockExport.mockImplementation(() => new Promise<ExportResult>(resolve => { finish = resolve }))
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    await previewOpenCti()
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    // In flight: the button did NOT disappear — it reads "Exporting…" disabled.
    const button = await screen.findByRole('button', { name: /^Exporting…$/ })
    expect(button).toBeDisabled()
    // The counters stay on screen: the analyst sees what is being exported.
    expect(screen.getByText('New 0 · joins 0 · ambiguous 0 · unverified 0')).toBeInTheDocument()
    await act(async () => { finish?.(_RESULT) })
    // Answered: the result replaces the block as a status line; the dialog stays open.
    expect(await screen.findByRole('status')).toHaveTextContent('Export to opencti — delivered (1 attempt).')
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    unmount()
  })

  it('shows a 409 bundle-changed message as an alert', async () => {
    mockPreview.mockResolvedValue(PREVIEW)
    mockExport.mockImplementation(() => new Promise((resolve, reject) =>
      setTimeout(() => reject(new Error('409: the bundle changed since the preview; preview again')), 50)))
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    const select = screen.getByRole('combobox')
    fireEvent.change(select, { target: { value: 'opencti' } })
    await screen.findByRole('button', { name: /^Preview$/ })
    fireEvent.click(screen.getByRole('button', { name: /^Preview$/ }))
    await screen.findByText('New 0 · joins 0 · ambiguous 0 · unverified 0')
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    await screen.findByRole('alert')
    expect(screen.getByRole('alert')).toHaveTextContent('the bundle changed since the preview; preview again')
    // The dialog is controlled: it renders whatever `preview` it is given and shows
    // the error.  Clearing the preview on this 409 is the parent's job and is proven
    // end-to-end in TopChrome.test.tsx ("clears the preview when the push answers 409").
    unmount()
  })

  it('renders server text as text, never as HTML (no <img> element)', async () => {
    mockPreview.mockResolvedValue({
      ...PREVIEW,
      objects: [{ stix_id: 'x', type: 'indicator', name: '<img src=x onerror=alert(1)>',
        state: 'new', opencti_id: null, opencti_name: null, reason: null }],
    })
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    const select = screen.getByRole('combobox')
    fireEvent.change(select, { target: { value: 'opencti' } })
    await screen.findByRole('button', { name: /^Preview$/ })
    fireEvent.click(screen.getByRole('button', { name: /^Preview$/ }))
    await screen.findByText('<img src=x onerror=alert(1)>')
    // the name is rendered as text
    expect(screen.getByText('<img src=x onerror=alert(1)>')).toBeInTheDocument()
    // but no <img> element is created
    expect(screen.queryByRole('img')).not.toBeInTheDocument()
    unmount()
  })

  it('closes on Escape (onCancel → onClose)', async () => {
    const onClose = vi.fn()
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={onClose} />
      </ThemeProvider>,
    )
    const dialog = screen.getByRole('dialog')
    dialog.dispatchEvent(new Event('cancel'))
    await act(async () => {})
    expect(onClose).toHaveBeenCalled()
    unmount()
  })

  it('shows a list error alert and no export button when the destination list failed', () => {
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} listError="Network error" />
      </ThemeProvider>,
    )
    expect(screen.getByRole('alert')).toHaveTextContent('Network error')
    expect(screen.queryByRole('button', { name: /^Export$/ })).not.toBeInTheDocument()
    unmount()
  })

  it('shows the export result in a status section and keeps the dialog open on success', async () => {
    mockPreview.mockResolvedValue(PREVIEW)
    mockExport.mockResolvedValue(_RESULT)
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    const select = screen.getByRole('combobox')
    fireEvent.change(select, { target: { value: 'opencti' } })
    await screen.findByRole('button', { name: /^Preview$/ })
    fireEvent.click(screen.getByRole('button', { name: /^Preview$/ }))
    await screen.findByText('New 0 · joins 0 · ambiguous 0 · unverified 0')
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    await screen.findByRole('status')
    expect(screen.getByRole('status')).toHaveTextContent('Export to opencti — delivered (1 attempt).')
    // The dialog stays open so the analyst can see the result and close it.
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    unmount()
  })

  it('ignores a preview for a non-selected destination (race)', async () => {
    mockPreview.mockResolvedValue({ ...PREVIEW, destination: 'other' })
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    const select = screen.getByRole('combobox')
    fireEvent.change(select, { target: { value: 'opencti' } })
    await screen.findByRole('button', { name: /^Preview$/ })
    fireEvent.click(screen.getByRole('button', { name: /^Preview$/ }))
    // The preview is for 'other' but 'opencti' is selected, so it is ignored.
    expect(screen.queryByText('New 0 · joins 0 · ambiguous 0 · unverified 0')).not.toBeInTheDocument()
    // The Export button must not appear either.
    expect(screen.queryByRole('button', { name: /^Export$/ })).not.toBeInTheDocument()
    unmount()
  })

  it('renders the Export button as plain text (icon lives on the page button)', async () => {
    mockPreview.mockResolvedValue(PREVIEW)
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    const select = screen.getByRole('combobox')
    fireEvent.change(select, { target: { value: 'opencti' } })
    await screen.findByRole('button', { name: /^Preview$/ })
    fireEvent.click(screen.getByRole('button', { name: /^Preview$/ }))
    await screen.findByText('New 0 · joins 0 · ambiguous 0 · unverified 0')
    const exportButton = screen.getByRole('button', { name: /^Export$/ })
    // The dialog's Export button is plain text; the lucide icon is on the
    // TopChrome button that opens the dialog.
    expect(exportButton.querySelector('svg')).not.toBeInTheDocument()
    unmount()
  })

  // ── Tour 3 (security review): the preview table shows what a joins/unverified
  //    object resolved to, in React text only. ────────────────────────────────

  /** Chooses 'opencti', previews, and returns once the counter line is shown. */
  async function previewOpenCti(counter = 'New 0 · joins 0 · ambiguous 0 · unverified 0') {
    const select = screen.getByRole('combobox')
    fireEvent.change(select, { target: { value: 'opencti' } })
    await screen.findByRole('button', { name: /^Preview$/ })
    fireEvent.click(screen.getByRole('button', { name: /^Preview$/ }))
    await screen.findByText(counter)
  }

  it('shows the OpenCTI name of a joining object', async () => {
    mockPreview.mockResolvedValue({
      ...PREVIEW,
      objects: [{ stix_id: 'a', type: 'indicator', name: 'indicator a', state: 'joins',
        opencti_id: 'oid-1', opencti_name: 'Existing indicator A', reason: null }],
      counts: { new: 0, joins: 1, ambiguous: 0, unverified: 0 },
    })
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    await previewOpenCti('New 0 · joins 1 · ambiguous 0 · unverified 0')
    expect(await screen.findByText(/joins Existing indicator A/)).toBeInTheDocument()
    unmount()
  })

  it('shows the reason of an unverified object', async () => {
    mockPreview.mockResolvedValue({
      ...PREVIEW,
      objects: [{ stix_id: 'b', type: 'relationship', name: 'relationship b', state: 'unverified',
        opencti_id: null, opencti_name: null, reason: 'the platform did not confirm this join' }],
      counts: { new: 0, joins: 0, ambiguous: 0, unverified: 1 },
    })
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    await previewOpenCti('New 0 · joins 0 · ambiguous 0 · unverified 1')
    const line = await screen.findByText(/the platform did not confirm this join/)
    expect(line).toHaveTextContent('relationship b (Unverified) — the platform did not confirm this join')
    expect(line).not.toHaveTextContent(/new/i)
    unmount()
  })

  it('shows what to know of a new object', async () => {
    mockPreview.mockResolvedValue({
      ...PREVIEW,
      objects: [{ stix_id: 'c', type: 'tool', name: 'CAFE', state: 'new',
        opencti_id: null, opencti_name: null, reason: 'OpenCTI holds this name with other accents' }],
      counts: { new: 1, joins: 0, ambiguous: 0, unverified: 0 },
    })
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    await previewOpenCti('New 1 · joins 0 · ambiguous 0 · unverified 0')
    expect(await screen.findByText(/^CAFE — OpenCTI holds this name with other accents$/)).toBeInTheDocument()
    unmount()
  })

  it('renders a hostile opencti_name as text, never creating an <img> element', async () => {
    mockPreview.mockResolvedValue({
      ...PREVIEW,
      objects: [{ stix_id: 'x', type: 'indicator', name: 'indicator x', state: 'joins',
        opencti_id: null, opencti_name: '<img src=x onerror=alert(1)>', reason: null }],
      counts: { new: 0, joins: 1, ambiguous: 0, unverified: 0 },
    })
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={() => {}} />
      </ThemeProvider>,
    )
    await previewOpenCti('New 0 · joins 1 · ambiguous 0 · unverified 0')
    expect(await screen.findByText(/joins <img src=x onerror=alert\(1\)>/)).toBeInTheDocument()
    // As text only: no img element anywhere, by role nor by tag.
    expect(screen.queryByRole('img')).not.toBeInTheDocument()
    expect(document.querySelector('img')).toBeNull()
    unmount()
  })

  it('does not close on Escape while the export is in flight, closes once it answered', async () => {
    mockPreview.mockResolvedValue(PREVIEW)
    let finish: ((r: ExportResult) => void) | null = null
    mockExport.mockImplementation(() => new Promise<ExportResult>(resolve => { finish = resolve }))
    const onClose = vi.fn()
    const { unmount } = render(
      <ThemeProvider>
        <DialogHarness destinations={DESTINATIONS} initialSelected={null} onClose={onClose} />
      </ThemeProvider>,
    )
    await previewOpenCti()
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    // The push is held: Échap must do nothing, like the disabled Close button.
    const dialog = screen.getByRole('dialog')
    await act(async () => { dialog.dispatchEvent(new Event('cancel', { cancelable: true })) })
    expect(onClose).not.toHaveBeenCalled()
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    // Proof the export is really in flight: one call made, its promise held, and
    // the Close button disabled (the preview block hides while exporting).
    expect(mockExport).toHaveBeenCalledTimes(1)
    expect(screen.getByRole('button', { name: /^Close$/ })).toBeDisabled()
    // The answer arrives (a success keeps the dialog open, showing the result)…
    await act(async () => { finish?.(_RESULT) })
    await screen.findByRole('status')
    expect(onClose).not.toHaveBeenCalled()
    // …and now Échap closes, once.
    await act(async () => { dialog.dispatchEvent(new Event('cancel', { cancelable: true })) })
    expect(onClose).toHaveBeenCalledTimes(1)
    unmount()
  })
})
