import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import CoverageExportPanel from './CoverageExportPanel'
import type { RuleSelection, SelectableRule } from '../../hooks/useRuleSelection'

// #1098.3 — the export ZIP's object URL must be revoked in a finally, so a save
// click that throws does not leak it.
const api = vi.hoisted(() => ({
  downloadExportSelection: vi.fn(),
}))
vi.mock('../../api/client', async (orig) => ({ ...(await orig<object>()), ...api }))

const RULE: SelectableRule = {
  id: 'r1', format: 'sigma', corpus: 'corpus-a', license: 'MIT', severity: 'high',
  title: 'Suspicious PowerShell', bytes: 120, techniques: ['T1059'],
}

const SELECTION: RuleSelection = {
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

describe('CoverageExportPanel — the ZIP URL is revoked even when the click throws (#1098.3)', () => {
  it('revokes the object URL in a finally when a.click() throws', async () => {
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => { throw new Error('save failed') })
    render(
      <CoverageExportPanel
        jobId="job-1"
        reportName="report.pdf"
        columns={[]}
        rules={[RULE]}
        rulesById={new Map([[RULE.id, RULE]])}
        selection={SELECTION}
        hasPromoted
        inventoryComplete
      />,
    )
    try { fireEvent.click(await screen.findByRole('button', { name: /Download ZIP/ })) } catch { /* the mocked click throws */ }
    await new Promise(r => setTimeout(r, 200))          // the deferred revocation
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:zip')
    expect(document.querySelectorAll('a[download]')).toHaveLength(0)
  })

  it('revokes the object URL after a normal click too', async () => {
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    render(
      <CoverageExportPanel
        jobId="job-1"
        reportName="report.pdf"
        columns={[]}
        rules={[RULE]}
        rulesById={new Map([[RULE.id, RULE]])}
        selection={SELECTION}
        hasPromoted
        inventoryComplete
      />,
    )
    try { fireEvent.click(await screen.findByRole('button', { name: /Download ZIP/ })) } catch { /* the mocked click throws */ }
    await waitFor(() => expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:zip'))
  })
})
