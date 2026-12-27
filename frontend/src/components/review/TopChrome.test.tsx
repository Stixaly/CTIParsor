// #1142 lot 2 (tour 2): the corrections live in TopChrome.tsx — the wiring of
// the dialog to the client — so these tests render TopChrome itself (router,
// read-only context, theme) with the client module mocked, like Review.writes.test.tsx.
// Each test drives the real handlers: list failure, result kept open, the two
// 409 shapes, the destination race, the focus return, and the button gating.
// jsdom does not implement HTMLDialogElement.showModal()/close(); polyfill them
// as OpenCtiExportDialog.test.tsx does.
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

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { ThemeProvider } from '../../context/ThemeContext'
import { ReadOnlyContext } from './readOnly'
import TopChrome from './TopChrome'
import type { BundleValidation, DestinationChoice, ExportPreview, ExportResult } from '../../types'

const DESTINATIONS: DestinationChoice[] = [
  { name: 'opencti', max_tlp: 'RED', max_pap: 'AMBER' },
  { name: 'other', max_tlp: 'AMBER', max_pap: 'AMBER' },
]

const previewFor = (destination: string, fresh: number): ExportPreview => ({
  destination,
  bundle_sha256: 'a'.repeat(64),
  checked_at: '2026-01-01T00:00:00Z',
  objects: [],
  counts: { new: fresh, joins: 0, ambiguous: 0, unverified: 0 },
})

/** The counter line the dialog shows for a preview, as a function of `new`. */
const COUNTER = (fresh: number) => `New ${fresh} · joins 0 · ambiguous 0 · unverified 0`

const RESULT: ExportResult = {
  job_id: 'job-1', destination: 'opencti', status: 'delivered',
  idempotency_key: 'key', attempts: 1,
  result: { imported: [{}, {}], refused: [] }, error: null,
}

// hoisted so vi.mock can reference it without TDZ
const api = vi.hoisted(() => ({
  listOpenCtiDestinations: vi.fn(),
  previewOpenCtiExport: vi.fn(),
  exportToOpenCti: vi.fn(),
}))

// The rest of the client stays real: `errorDetail` is the production unwrap,
// so these tests exercise the real error shapes `req` throws.
vi.mock('../../api/client', async () => ({
  ...(await vi.importActual<typeof import('../../api/client')>('../../api/client')),
  listOpenCtiDestinations: api.listOpenCtiDestinations,
  previewOpenCtiExport: api.previewOpenCtiExport,
  exportToOpenCti: api.exportToOpenCti,
}))

function renderTopChrome(opts: { readOnly?: boolean; bundleValidation?: BundleValidation | null; onDownloadSigned?: () => void } = {}) {
  const { readOnly = false, bundleValidation = 'validated' } = opts
  return render(
    <ThemeProvider>
      <ReadOnlyContext.Provider value={readOnly}>
        <MemoryRouter initialEntries={['/review/job-1']}>
          <Routes>
            <Route path="/review/:jobId" element={
              <TopChrome
                title="r.txt"
                pendingCount={0}
                finalizing={false}
                onBack={() => {}}
                onGraph={() => {}}
                onCoverage={() => {}}
                onFinalize={() => {}}
                onDownload={() => {}}
                onDownloadSigned={opts.onDownloadSigned}
                onDownloadSummary={() => {}}
                onPrintSummary={() => {}}
                onDownloadSigma={() => {}}
                sigmaRuleCount={0}
                sigmaDownloading={false}
                reviewCompleted
                bundleStale={false}
                autoFinalizing={false}
                bundleValidation={bundleValidation}
              />
            } />
          </Routes>
        </MemoryRouter>
      </ReadOnlyContext.Provider>
    </ThemeProvider>,
  )
}

/** Focus then click the header button, as a browser click does, and wait for the dialog. */
async function openDialog() {
  const button = screen.getByRole('button', { name: /Export to OpenCTI/ })
  button.focus()
  fireEvent.click(button)
  await screen.findByRole('dialog')
}

/** Close via the dialog's Close button and wait until it is gone. */
async function closeDialog() {
  fireEvent.click(screen.getByRole('button', { name: /^Close$/ }))
  await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
}

async function chooseDestination(name: string) {
  // The selector only exists once the destination list has loaded (#1142 tour 4:
  // while it loads the dialog shows its status line instead).
  await screen.findByRole('combobox')
  fireEvent.change(screen.getByRole('combobox'), { target: { value: name } })
}

async function clickPreview() {
  fireEvent.click(await screen.findByRole('button', { name: /^Preview$/ }))
}

async function previewChosen(name: string) {
  await chooseDestination(name)
  await clickPreview()
}

beforeEach(() => {
  api.listOpenCtiDestinations.mockReset().mockResolvedValue(DESTINATIONS)
  api.previewOpenCtiExport.mockReset()
  api.exportToOpenCti.mockReset()
})

describe('TopChrome — the OpenCTI export wiring (#1142)', () => {

  it('shows an alert and no export button when the destination list fails — not the "none configured" message', async () => {
    api.listOpenCtiDestinations.mockRejectedValue(
      new Error('503: {"detail":"the OpenCTI token is not usable"}'))
    renderTopChrome()
    await openDialog()
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('the OpenCTI token is not usable')
    // A failed load is NOT an empty list: the "none configured" text would be a lie.
    expect(screen.queryByText('No OpenCTI destination is configured; ask an administrator.')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Export$/ })).not.toBeInTheDocument()
  })

  it('keeps the dialog open after a successful export and shows the result as a status', async () => {
    api.previewOpenCtiExport.mockResolvedValue(previewFor('opencti', 1))
    api.exportToOpenCti.mockResolvedValue(RESULT)
    renderTopChrome()
    await openDialog()
    await previewChosen('opencti')
    await screen.findByText(COUNTER(1))
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    const status = await screen.findByRole('status')
    expect(status).toHaveTextContent('Export to opencti — delivered (1 attempt).')
    expect(screen.getByText('Imported: 2 · Refused: 0')).toBeInTheDocument()
    // The dialog stays open so the analyst can see the result and close it.
    expect(screen.getByRole('dialog')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /^Close$/ })).toBeInTheDocument()
    expect(api.exportToOpenCti).toHaveBeenCalledWith('job-1', 'opencti', 'a'.repeat(64))
  })

  it('clears the preview when the push answers 409 "the bundle changed since the preview"', async () => {
    api.previewOpenCtiExport.mockResolvedValue(previewFor('opencti', 1))
    api.exportToOpenCti.mockRejectedValue(
      new Error('409: {"detail":"the bundle changed since the preview; preview again"}'))
    const { container } = renderTopChrome()
    await openDialog()
    await previewChosen('opencti')
    await screen.findByText(COUNTER(1))
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    const alert = await screen.findByRole('alert')
    // A 409 whose API detail is a STRING is shown as it stands — and nothing
    // around it: no JSON wrapping, no raw body (#1142 security review).
    expect(alert).toHaveTextContent('the bundle changed since the preview; preview again')
    expect(container.textContent).not.toContain('{')
    // This 409 clears the preview: the export goes back to inactive, the analyst previews again.
    expect(screen.queryByText(COUNTER(1))).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Export$/ })).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: /^Preview$/ })).toBeInTheDocument()
  })

  it('keeps the preview for another 409 (TLP above the destination max) and shows a fixed message, never the raw detail', async () => {
    api.previewOpenCtiExport.mockResolvedValue(previewFor('opencti', 1))
    api.exportToOpenCti.mockRejectedValue(new Error(
      '409: {"detail":{"error":"tlp_too_high","job_tlp_level":"RED","destination_max_tlp":"AMBER",' +
      '"detail":"job TLP:RED is above the TLP:AMBER this destination accepts"}}'))
    const { container } = renderTopChrome()
    await openDialog()
    await previewChosen('opencti')
    await screen.findByText(COUNTER(1))
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    const alert = await screen.findByRole('alert')
    // A 409 whose detail is an OBJECT gets the fixed message: the object detail
    // is never shown raw (#1142 security review).
    expect(alert).toHaveTextContent('The export was refused (HTTP 409).')
    expect(container.textContent).not.toContain('tlp_too_high')
    expect(container.textContent).not.toContain('{')
    // Not the bundle-changed 409: the preview stays, the export stays available.
    expect(screen.getByText(COUNTER(1))).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /^Export$/ })).toBeInTheDocument()
  })

  it.each([
    ['RED', 'Refused: the report is PAP:RED, above the PAP:AMBER this destination accepts.'],
    ['<b>x</b>', 'The export was refused (HTTP 409).'],
  ])('says why a PAP above the ceiling is refused (%s)', async (level, message) => {
    api.previewOpenCtiExport.mockResolvedValue(previewFor('opencti', 1))
    api.exportToOpenCti.mockRejectedValue(new Error('409: ' + JSON.stringify({
      detail: { error: 'pap_too_high', job_pap_level: level, destination_max_pap: 'AMBER', detail: 'server text' } })))
    const { container } = renderTopChrome()
    await openDialog()
    await previewChosen('opencti')
    await screen.findByText(COUNTER(1))
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    expect(await screen.findByRole('alert')).toHaveTextContent(message)
    expect(container.textContent).not.toContain('server text')
  })

  // ── Tour 3 (security review): push/preview errors show fixed messages, never
  //    a raw body nor OpenCTI's text (the 502's detail IS the ledger row). ────

  it('shows a fixed message for a 502 whose detail is the ledger row — no OpenCTI error text, no JSON', async () => {
    api.previewOpenCtiExport.mockResolvedValue(previewFor('opencti', 1))
    api.exportToOpenCti.mockRejectedValue(new Error('502: ' + JSON.stringify({
      detail: {
        job_id: 'job-1', destination: 'opencti', status: 'failed', attempts: 3,
        idempotency_key: 'abc', result_json: null,
        error: '<script>x</script> secret — connection reset by the platform',
        created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:01Z',
      },
    })))
    const { container } = renderTopChrome()
    await openDialog()
    await previewChosen('opencti')
    await screen.findByText(COUNTER(1))
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('OpenCTI could not be reached or refused the export; the attempt is recorded in the export history.')
    // The ledger's short status travels with the fixed message; nothing else does.
    expect(alert).toHaveTextContent('failed')
    expect(container.textContent).not.toContain('<script>')
    expect(container.textContent).not.toContain('secret')
    expect(container.textContent).not.toContain('{')
    expect(container.querySelector('script')).toBeNull()
  })

  it('a draft that could not be opened is not announced as recorded in the history (#1550)', async () => {
    api.previewOpenCtiExport.mockResolvedValue(previewFor('opencti', 1))
    api.exportToOpenCti.mockRejectedValue(new Error('502: ' + JSON.stringify({
      detail: { error: 'draft_unavailable', destination: 'opencti', detail: 'ConnectError: secret' },
    })))
    const { container } = renderTopChrome()
    await openDialog()
    await previewChosen('opencti')
    await screen.findByText(COUNTER(1))
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('nothing was sent. You can export again.')
    expect(alert).not.toHaveTextContent('export history')
    expect(container.textContent).not.toContain('secret')
  })

  it('omits a 502 ledger status longer than 40 characters', async () => {
    const long = 'x'.repeat(41)
    api.previewOpenCtiExport.mockResolvedValue(previewFor('opencti', 1))
    api.exportToOpenCti.mockRejectedValue(new Error('502: ' + JSON.stringify({
      detail: { status: long, error: 'boom', result_json: null },
    })))
    const { container } = renderTopChrome()
    await openDialog()
    await previewChosen('opencti')
    await screen.findByText(COUNTER(1))
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('OpenCTI could not be reached or refused the export')
    expect(alert).not.toHaveTextContent(long)
    expect(container.textContent).not.toContain('boom')
    expect(container.textContent).not.toContain('{')
  })

  it('shows the fixed token message for a 503, never the server detail', async () => {
    api.previewOpenCtiExport.mockResolvedValue(previewFor('opencti', 1))
    api.exportToOpenCti.mockRejectedValue(new Error(
      '503: {"detail":"the OpenCTI token is not usable (OPENCTI_TOKEN_FILE missing, unreadable, or too permissive)"}'))
    const { container } = renderTopChrome()
    await openDialog()
    await previewChosen('opencti')
    await screen.findByText(COUNTER(1))
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The OpenCTI token is not available; ask an administrator.')
    expect(container.textContent).not.toContain('OPENCTI_TOKEN_FILE')
  })

  it('answers any other status with "Export failed (HTTP <code>."', async () => {
    api.previewOpenCtiExport.mockResolvedValue(previewFor('opencti', 1))
    api.exportToOpenCti.mockRejectedValue(new Error('500: Internal Server Error'))
    const { container } = renderTopChrome()
    await openDialog()
    await previewChosen('opencti')
    await screen.findByText(COUNTER(1))
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Export failed (HTTP 500).')
    expect(container.textContent).not.toContain('Internal Server Error')
  })

  it('maps a failing preview the same way: fixed message for an object detail', async () => {
    api.previewOpenCtiExport.mockRejectedValue(new Error(
      '409: {"detail":{"error":"tlp_too_high","job_tlp_level":"RED","destination_max_tlp":"AMBER"}}'))
    const { container } = renderTopChrome()
    await openDialog()
    await chooseDestination('opencti')
    await clickPreview()
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The export was refused (HTTP 409).')
    expect(container.textContent).not.toContain('tlp_too_high')
    expect(container.textContent).not.toContain('{')
  })

  it('ignores a preview answer for a destination the analyst left', async () => {
    // Every preview of 'opencti' is held; every preview of 'other' answers at once.
    const held: Array<(p: ExportPreview) => void> = []
    api.previewOpenCtiExport.mockImplementation((_job: string, dest: string) =>
      dest === 'opencti'
        ? new Promise<ExportPreview>(resolve => { held.push(resolve) })
        : Promise.resolve(previewFor(dest, 2)))
    renderTopChrome()
    await openDialog()

    // A's preview is held; B is chosen and previews fine.
    await chooseDestination('opencti')
    await clickPreview()
    await chooseDestination('other')
    await clickPreview()
    await screen.findByText(COUNTER(2))

    // A's late answer arrives while B's preview is on screen: it must not land.
    await act(async () => { held[0](previewFor('opencti', 1)) })
    expect(screen.getByText(COUNTER(2))).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /^Export$/ })).toBeInTheDocument()

    // The fiche's literal scenario: held A, choose B, resolve A → nothing shown,
    // export inactive.
    await chooseDestination('opencti')
    await clickPreview()                          // held[1], pending
    await chooseDestination('other')              // clears any preview
    await act(async () => { held[1](previewFor('opencti', 1)) })
    expect(screen.queryByText(COUNTER(1))).not.toBeInTheDocument()
    expect(screen.queryByText(COUNTER(2))).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Export$/ })).not.toBeInTheDocument()
  })

  it('returns focus to the Export to OpenCTI button when the dialog closes', async () => {
    renderTopChrome()
    const button = screen.getByRole('button', { name: /Export to OpenCTI/ })
    button.focus()
    fireEvent.click(button)
    await screen.findByRole('dialog')
    // Escape: the native cancel event, prevented by the dialog, closes it.
    const dialog = screen.getByRole('dialog')
    await act(async () => { dialog.dispatchEvent(new Event('cancel')) })
    expect(document.activeElement).toBe(screen.getByRole('button', { name: /Export to OpenCTI/ }))
  })

  it('hides the export button for a reader', () => {
    renderTopChrome({ readOnly: true })
    expect(screen.queryByRole('button', { name: /Export to OpenCTI/ })).not.toBeInTheDocument()
  })

  it('disables the export button with an accessible explanation while the bundle is not validated', () => {
    renderTopChrome({ bundleValidation: 'unknown' })
    const button = screen.getByRole('button', { name: /Export to OpenCTI/ })
    expect(button).toBeDisabled()
    // The explanation travels in the accessible name: it reaches assistive
    // technology whatever the visual treatment (#1142, corrections-2 option 2).
    const label = button.getAttribute('aria-label') ?? ''
    expect(label).toMatch(/^Export to OpenCTI/)
    expect(label).toContain('Revalidate before exporting')
    expect(screen.queryByText(/Revalidate before exporting/)).not.toBeInTheDocument()
  })

  // ── Tour 4 (bug hunt 2): one dialog INSTANCE at a time — a slow answer from a
  //    former opening writes nothing into the new one (B2/B4) — and a visible
  //    loading state instead of the "none configured" lie (B1).  The probes are
  //    P1/P2/P2b/P6 of `_coord/vague5/status/1142-lot2-bugs-2.md`. ────────────

  it('shows a loading status while the destination list is fetched — not "none configured", no selector', async () => {
    api.listOpenCtiDestinations.mockImplementation(() => new Promise(() => {})) // never resolves
    renderTopChrome()
    await openDialog()
    expect(await screen.findByRole('status')).toHaveTextContent('Loading destinations…')
    expect(screen.queryByText('No OpenCTI destination is configured; ask an administrator.')).not.toBeInTheDocument()
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument()
  })

  it('drops a late list failure from a previous opening — no alert lands on the new one', async () => {
    const lateRejects: Array<(e: unknown) => void> = []
    let calls = 0
    api.listOpenCtiDestinations.mockImplementation(() => {
      calls += 1
      if (calls === 1) return new Promise((_resolve, reject) => { lateRejects.push(reject) })
      return Promise.resolve(DESTINATIONS)
    })
    renderTopChrome()
    await openDialog()                     // opening 1: its fetch stays held
    await closeDialog()
    await openDialog()                     // opening 2: the good list loads
    await screen.findByRole('combobox')
    await act(async () => { lateRejects[0](new Error('500: proxy answer')) })
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('drops a late empty list from a previous opening — the new selector stays', async () => {
    const lateResolves: Array<(v: DestinationChoice[]) => void> = []
    let calls = 0
    api.listOpenCtiDestinations.mockImplementation(() => {
      calls += 1
      if (calls === 1) return new Promise<DestinationChoice[]>(resolve => { lateResolves.push(resolve) })
      return Promise.resolve(DESTINATIONS)
    })
    renderTopChrome()
    await openDialog()
    await closeDialog()
    await openDialog()
    await screen.findByRole('combobox')
    expect(screen.getAllByRole('option')).toHaveLength(3)  // placeholder + 2 destinations
    await act(async () => { lateResolves[0]([]) })
    expect(screen.getAllByRole('option')).toHaveLength(3)
  })

  it('drops a preview held across close and reopen, even for the same destination', async () => {
    const held: Array<(p: ExportPreview) => void> = []
    api.previewOpenCtiExport.mockImplementation(() => new Promise<ExportPreview>(resolve => { held.push(resolve) }))
    renderTopChrome()
    await openDialog()
    await chooseDestination('opencti')
    await clickPreview()                   // held[0], in flight when the analyst closes
    await closeDialog()
    await openDialog()
    await chooseDestination('opencti')     // the SAME destination re-chosen
    await act(async () => { held[0](previewFor('opencti', 1)) })
    expect(screen.queryByText(COUNTER(1))).not.toBeInTheDocument()
  })

  // ── Tour 4, point 5 (H-a/H-b): the 409 string detail is bounded — only OUR
  //    API's JSON string, at most 200 characters, ever reaches the screen. ─────

  it('bounds a 409 string detail longer than 200 characters to the fixed message', async () => {
    const long = 'y'.repeat(201)
    api.previewOpenCtiExport.mockResolvedValue(previewFor('opencti', 1))
    api.exportToOpenCti.mockRejectedValue(new Error(`409: {"detail":"${long}"}`))
    const { container } = renderTopChrome()
    await openDialog()
    await previewChosen('opencti')
    await screen.findByText(COUNTER(1))
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The export was refused (HTTP 409).')
    expect(container.textContent).not.toContain(long)
  })

  it('answers a non-JSON 409 body with the fixed message, never the raw text', async () => {
    api.previewOpenCtiExport.mockResolvedValue(previewFor('opencti', 1))
    api.exportToOpenCti.mockRejectedValue(new Error('409: gateway timeout from the intermediary'))
    const { container } = renderTopChrome()
    await openDialog()
    await previewChosen('opencti')
    await screen.findByText(COUNTER(1))
    fireEvent.click(screen.getByRole('button', { name: /^Export$/ }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The export was refused (HTTP 409).')
    expect(container.textContent).not.toContain('gateway')
  })

  it('offers the signed export only when the server can sign (#692)', () => {
    const onDownloadSigned = vi.fn()
    const { unmount } = renderTopChrome()
    expect(screen.queryByRole('button', { name: 'Signed' })).toBeNull()
    unmount()
    renderTopChrome({ onDownloadSigned })
    fireEvent.click(screen.getByRole('button', { name: 'Signed' }))
    expect(onDownloadSigned).toHaveBeenCalledOnce()
  })
})
