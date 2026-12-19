import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { AuthContext, type AuthState } from '../../context/AuthContext'
import CoverageExportPanel from './CoverageExportPanel'
import type { RuleSelection, SelectableRule } from '../../hooks/useRuleSelection'
import type { TechEntry } from './model'
import type { DetectionFormat } from '../../types'

// The ZIP is built from a blob, so the export goes through a temporary <a>.
// Firefox ignores click() on an <a> that is not in the document (#546).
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

describe('CoverageExportPanel — ZIP download', () => {
  it('attaches the export link to document.body while clicking it (#546)', async () => {
    const clicked: Array<{ attached: boolean; download: string }> = []
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      clicked.push({ attached: document.body.contains(this), download: this.download })
    })
    render(
      <CoverageExportPanel
        jobId="job-1"
        reportName="report.pdf"
        columns={[]}
        rules={[RULE]}
        rulesById={new Map([[RULE.id, RULE]])}
        selection={SELECTION}
        hasPromoted
      />,
    )
    fireEvent.click(screen.getByRole('button', { name: /Download ZIP/ }))
    await waitFor(() => expect(clicked).toHaveLength(1))
    expect(clicked[0]).toEqual({ attached: true, download: 'report_detection_rules.zip' })
    expect(document.querySelectorAll('a[download]')).toHaveLength(0)           // removed again
    await waitFor(() => expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:zip'))
  })

  // #486 — while a promoted rule's metadata is pending, the ZIP cannot be built yet:
  // the plain GET would drop the promotion, so the download waits instead.
  it('disables the download and offers no GET link until the inventory is complete (#486)', () => {
    render(
      <CoverageExportPanel
        jobId="job-1"
        reportName="report.pdf"
        columns={[]}
        rules={[RULE]}
        rulesById={new Map([[RULE.id, RULE]])}
        selection={SELECTION}
        hasPromoted
        inventoryComplete={false}
      />,
    )
    expect(document.querySelector('a[download]')).toBeNull()
    expect(screen.getByRole('button', { name: 'Loading promoted rules…' })).toBeDisabled()
  })

  it('says so when the promoted rules could not be fetched, instead of loading forever (#486)', () => {
    render(
      <CoverageExportPanel
        jobId="job-1"
        reportName="report.pdf"
        columns={[]}
        rules={[RULE]}
        rulesById={new Map([[RULE.id, RULE]])}
        selection={SELECTION}
        hasPromoted
        inventoryComplete={false}
        inventoryFailed
      />,
    )
    expect(screen.queryByRole('button', { name: 'Loading promoted rules…' })).toBeNull()
    expect(screen.getByRole('button', { name: /Promoted rules did not load/ })).toBeDisabled()
  })
})

const RULE_B: SelectableRule = {
  id: 'r2', format: 'sigma', corpus: 'corpus-b', license: 'MIT', severity: 'low',
  title: 'Odd service', bytes: 80, techniques: ['T1059'],
}

const NONE_SELECTED: RuleSelection = {
  ...SELECTION,
  excluded: new Set(['r1', 'r2']),
  isSelected: () => false,
  selectedCount: 0,
  selectedBytes: 0,
  selectedOf: () => 0,
  bytesOf: () => 0,
}

// #566 — a format header with no rule shows its own format's badge, never another's.
describe('CoverageExportPanel — format header badges (#566)', () => {
  it('gives the empty Suricata and YARA headers their own letter, not Sigma', () => {
    render(
      <CoverageExportPanel
        jobId="job-1"
        reportName="report.pdf"
        columns={[]}
        rules={[RULE]}
        rulesById={new Map([[RULE.id, RULE]])}
        selection={SELECTION}
        hasPromoted
      />,
    )
    fireEvent.click(screen.getByRole('button', { name: 'By format · corpus' }))
    expect(screen.queryByTitle('Sigma: 0 of 0 selected')).toBeNull()
    expect(screen.getByTitle('Suricata: 0 of 0 selected')).toHaveTextContent('N —')
    expect(screen.getByTitle('YARA: 0 of 0 selected')).toHaveTextContent('Y —')
  })
})

// #567 — the tactic header counts the corpora of the whole tactic, selected or not.
describe('CoverageExportPanel — tactic header corpora (#567)', () => {
  it('counts the tactic corpora when nothing is selected, as its technique row does', () => {
    const tech: TechEntry = {
      id: 'T1059', name: 'Command and Scripting Interpreter', tactics: ['execution'], score: 2,
      ruleIds: ['r1', 'r2'], byFormat: { sigma: ['r1', 'r2'], suricata: [], yara: [] },
    }
    render(
      <CoverageExportPanel
        jobId="job-1"
        reportName="report.pdf"
        columns={[{ tactic: 'execution', label: 'Execution', techs: [tech] }]}
        rules={[RULE, RULE_B]}
        rulesById={new Map([[RULE.id, RULE], [RULE_B.id, RULE_B]])}
        selection={NONE_SELECTED}
        hasPromoted
      />,
    )
    // The tactic row and its one technique row both say 2 corpora.
    expect(screen.getAllByText('2 corpora')).toHaveLength(2)
    expect(screen.queryByText('0 corpora')).toBeNull()
  })
})

// Only RULE_B is selected: checking it is the change a re-render brings.
const ONLY_RULE_B: RuleSelection = {
  ...NONE_SELECTED,
  excluded: new Set(['r1']),
  isSelected: (id) => id === 'r2',
  selectedCount: 1,
  selectedBytes: 80,
  selectedOf: (ids) => ids.filter((id) => id === 'r2').length,
  bytesOf: (ids) => (ids.includes('r2') ? 80 : 0),
}

// The tri-state checkbox of a row, found from the row's label.
const checkboxOf = (label: string) => screen.getByText(label).parentElement?.parentElement?.firstElementChild

// #833 — rows are declared at module level: a row keeps its checkbox node when another row changes.
describe('CoverageExportPanel — rows keep their checkbox (#833)', () => {
  it('keeps the checkbox node of a row when another row is checked', () => {
    const panel = (selection: RuleSelection) => (
      <CoverageExportPanel
        jobId="job-1"
        reportName="report.pdf"
        columns={[]}
        rules={[RULE, RULE_B]}
        rulesById={new Map([[RULE.id, RULE], [RULE_B.id, RULE_B]])}
        selection={selection}
        hasPromoted
      />
    )
    const { rerender } = render(panel(NONE_SELECTED))
    fireEvent.click(screen.getByRole('button', { name: 'By format · corpus' }))
    const before = checkboxOf('corpus-a')
    expect(before).not.toBeNull()

    rerender(panel(ONLY_RULE_B))

    expect(checkboxOf('corpus-a')).toBe(before)
  })
})

// #834 — a rule of a format the panel does not know is in no group, and does not break the panel.
describe('CoverageExportPanel — unknown rule format (#834)', () => {
  it('renders a rule of an unexpected format in no group, without an exception', () => {
    const ODD = { ...RULE_B, id: 'r3', format: 'nmap' as DetectionFormat, corpus: 'corpus-odd' } as SelectableRule
    render(
      <CoverageExportPanel
        jobId="job-1"
        reportName="report.pdf"
        columns={[]}
        rules={[RULE, ODD]}
        rulesById={new Map([[RULE.id, RULE], [ODD.id, ODD]])}
        selection={SELECTION}
        hasPromoted
      />,
    )
    fireEvent.click(screen.getByRole('button', { name: 'By format · corpus' }))
    expect(screen.getByText('corpus-a')).toBeInTheDocument()
    expect(screen.queryByText('corpus-odd')).toBeNull()
  })
})

// #1273 — the ZIP export is an analyst operation (GET/POST detections/export answer
// 403 to a reader): a reader must not see any Download ZIP control at all.
const READER: AuthState = {
  status: 'signed-in',
  me: { auth_mode: 'local', username: 'reader', display_name: 'Reader', role: 'reader', auth_source: 'local', csrf_token: 'c' },
  can: minimum => minimum === 'reader',
  setMe: () => undefined, signOut: () => Promise.resolve(), refresh: () => Promise.resolve(),
}

describe('CoverageExportPanel — a reader gets no ZIP export control (#1273)', () => {
  const panelForReader = (hasPromoted: boolean) => (
    <AuthContext.Provider value={READER}>
      <CoverageExportPanel
        jobId="job-1"
        reportName="report.pdf"
        columns={[]}
        rules={[RULE]}
        rulesById={new Map([[RULE.id, RULE]])}
        selection={SELECTION}
        hasPromoted={hasPromoted}
      />
    </AuthContext.Provider>
  )

  it('hides the streaming GET link when nothing was promoted', () => {
    render(panelForReader(false))
    expect(document.querySelector('a[download]')).toBeNull()
    expect(screen.queryByRole('button', { name: /Download ZIP/ })).not.toBeInTheDocument()
  })

  it('hides the blob POST button when a rule was promoted', () => {
    render(panelForReader(true))
    expect(screen.queryByRole('button', { name: /Download ZIP/ })).not.toBeInTheDocument()
    expect(document.querySelector('a[download]')).toBeNull()
  })

  it('still lets the reader pick rules — the selection itself is not a write', () => {
    render(panelForReader(false))
    expect(screen.getByRole('button', { name: 'Reset' })).toBeInTheDocument()
  })

  it('an analyst still sees the export (control case)', () => {
    // No provider = authentication off = useCanWrite() true, as in the tests above.
    render(
      <CoverageExportPanel
        jobId="job-1"
        reportName="report.pdf"
        columns={[]}
        rules={[RULE]}
        rulesById={new Map([[RULE.id, RULE]])}
        selection={SELECTION}
        hasPromoted={false}
      />,
    )
    expect(screen.getByRole('link', { name: /Download ZIP/ })).toBeInTheDocument()
  })
})
