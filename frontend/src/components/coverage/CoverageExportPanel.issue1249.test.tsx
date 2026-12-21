import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import CoverageExportPanel from './CoverageExportPanel'
import type { RuleSelection, SelectableRule } from '../../hooks/useRuleSelection'

// #1249 — the export panel must surface the server's own error message (the
// client already throws `413: {"detail": "..."}` and errorDetail unwraps it),
// and the plain-GET download link must be guarded while a download runs.
const api = vi.hoisted(() => ({
  downloadExportSelection: vi.fn(),
}))
vi.mock('../../api/client', async (orig) => ({ ...(await orig<object>()), ...api }))

const RULE: SelectableRule = {
  id: 'r1', format: 'sigma', corpus: 'corpus-a', license: 'MIT', severity: 'high',
  title: 'Suspicious PowerShell', bytes: 120, techniques: ['T1059'],
}

const FULL_SELECTION: RuleSelection = {
  excluded: new Set<string>(),
  isSelected: () => true,
  selectedCount: 1,
  totalCount: 1,
  selectedBytes: 120,
  selectedOf: (ids) => ids.length,
  bytesOf: () => 120,
  toggleScope: () => {},
  selectAll: () => {},
  clearAll: () => {},
}

const panel = (hasPromoted: boolean) => (
  <CoverageExportPanel
    jobId="job-1"
    reportName="report.pdf"
    columns={[]}
    rules={[RULE]}
    rulesById={new Map([[RULE.id, RULE]])}
    selection={FULL_SELECTION}
    hasPromoted={hasPromoted}
  />
)

beforeEach(() => {
  api.downloadExportSelection.mockReset().mockResolvedValue({
    blob: new Blob(['zip'], { type: 'application/zip' }),
    filename: 'report_detection_rules.zip',
  })
  URL.createObjectURL = vi.fn(() => 'blob:zip')
  URL.revokeObjectURL = vi.fn()
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('CoverageExportPanel — #1249 server error message', () => {
  it('shows the server message of a 413 instead of a generic "try again"', async () => {
    api.downloadExportSelection.mockRejectedValue(
      new Error('413: {"detail":"at most 500 promoted rule ids outside this report per export"}'),
    )
    render(panel(true)) // hasPromoted -> the POST button branch
    fireEvent.click(screen.getByRole('button', { name: /Download ZIP/ }))
    await waitFor(() =>
      expect(screen.getByText(/at most 500 promoted rule ids outside this report/)).toBeInTheDocument(),
    )
  })

  it('clears the server message on the next attempt', async () => {
    api.downloadExportSelection
      .mockRejectedValueOnce(new Error('413: {"detail":"body over the 8 MB budget"}'))
      .mockResolvedValueOnce({
        blob: new Blob(['zip'], { type: 'application/zip' }),
        filename: 'report_detection_rules.zip',
      })
    render(panel(true))
    fireEvent.click(screen.getByRole('button', { name: /Download ZIP/ }))
    await waitFor(() => expect(screen.getByText(/body over the 8 MB budget/)).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: /Download ZIP/ }))
    await waitFor(() =>
      expect(screen.queryByText(/body over the 8 MB budget/)).not.toBeInTheDocument(),
    )
  })
})

describe('CoverageExportPanel — #1249 GET link guard', () => {
  it('disables the GET download link once clicked, until the download has had time to start', () => {
    render(panel(false)) // full selection, nothing promoted -> the <a download> branch
    const link = screen.getByRole('link', { name: /Download ZIP/ })
    expect(link).toHaveAttribute('href')
    fireEvent.click(link)
    // While the (browser-native, unobservable) GET download runs, the link must
    // not be clickable again: no href, aria-disabled, inert pointer events.
    expect(link).toHaveAttribute('aria-disabled', 'true')
    expect(link).not.toHaveAttribute('href')
  })
})
