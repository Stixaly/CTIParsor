// Issue #1276 (P3) — responsive layout:
//  · the Review top bar overflows horizontally at 1280x800 (Complete Review /
//    Export to OpenCTI pushed past the right edge) ;
//  · the Dashboard sidebar stays 210px at 390x844 and the 3 Kanban columns are
//    crushed.
//
// Expected e2e (Playwright browsers are NOT installed in this environment, so no
// real-viewport spec can run here — noted per the issue): at 1280x800 every CTA
// is visible with no horizontal scroll; at 390x844 the sidebar is collapsed
// behind a toggle and the Kanban reads as one column.
//
// jsdom does not evaluate media queries, so what is asserted here is:
//  1. the stylesheet itself (static CSS assertions on index.css): flex-wrap on
//     .top-actions, a <1400px breakpoint folding the secondary actions, a
//     <720px breakpoint turning the sidebar into a drawer and the Kanban into
//     one minmax(0,1fr) column;
//  2. the component wiring: the secondary buttons carry `top-action-secondary`,
//     the Layout renders a sidebar toggle that opens/closes the drawer class,
//     the Dashboard Kanban grid uses the `dash-kanban` class (no fixed inline
//     `repeat(3, 1fr)`).

import { describe, expect, it, vi, beforeEach } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ThemeProvider } from '../context/ThemeContext'
import { AuthContext, type AuthState } from '../context/AuthContext'
import { roleAtLeast, type Me, type Role } from '../api/auth'
import type { Job, LlmDiagnostic } from '../types'
import Layout from '../components/Layout'
import TopChrome from '../components/review/TopChrome'
import Dashboard from '../pages/Dashboard'

// vitest runs with the frontend root as cwd.
const CSS_RAW = readFileSync(join(process.cwd(), 'src/index.css'), 'utf-8')
const DASH_SRC = readFileSync(join(process.cwd(), 'src/pages/Dashboard.tsx'), 'utf-8')
/** CSS with all whitespace stripped, so assertions do not depend on formatting. */
const CSS = CSS_RAW.replace(/\s+/g, '')

/** Body of the first `selector { … }` rule (whitespace-stripped CSS). */
function ruleBody(selector: string): string {
  const key = selector.replace(/\s+/g, '')
  const start = CSS.indexOf(key + '{')
  if (start === -1) return ''
  const open = start + key.length
  const close = CSS.indexOf('}', open)
  return close === -1 ? '' : CSS.slice(open + 1, close)
}

/** Bodies of every `@media <query> { … }` block, concatenated (brace-matched,
 *  whitespace-stripped) — there may be several blocks with the same query. */
function mediaBody(query: string): string {
  const q = '@media' + query.replace(/\s+/g, '')
  let out = ''
  let idx = CSS.indexOf(q)
  while (idx !== -1) {
    const open = CSS.indexOf('{', idx)
    let depth = 0
    for (let i = open; i < CSS.length; i++) {
      if (CSS[i] === '{') depth++
      else if (CSS[i] === '}') {
        depth--
        if (depth === 0) { out += CSS.slice(open + 1, i); break }
      }
    }
    idx = CSS.indexOf(q, idx + q.length)
  }
  return out
}

// ── 1. Static CSS assertions (the media-query behaviour itself) ─────────────

describe('#1276 index.css — top bar cannot overflow horizontally', () => {
  it('.top-actions wraps instead of overflowing', () => {
    expect(ruleBody('.top-actions')).toContain('flex-wrap:wrap')
  })

  it('below 1400px the secondary actions fold away, keeping the primary CTAs on one row', () => {
    const block = mediaBody('(max-width:1400px)')
    expect(block).toBeTruthy()
    expect(block).toContain('.top-action-secondary{display:none')
  })

  it('below 720px the top chrome itself may wrap (breadcrumb above actions)', () => {
    const block = mediaBody('(max-width:720px)')
    expect(block).toContain('.top-chrome{flex-wrap:wrap')
  })
})

describe('#1276 index.css — sidebar drawer + Kanban columns', () => {
  it('.t-sidebar is a flex column by default (so the media query can hide it)', () => {
    expect(ruleBody('.t-sidebar')).toContain('display:flex')
  })

  it('below 720px the sidebar is hidden unless the drawer is open', () => {
    const block = mediaBody('(max-width:720px)')
    expect(block).toBeTruthy()
    expect(block).toContain('.t-sidebar{display:none')
    expect(block).toContain('t-sidebar-open{display:flex')
  })

  it('below 720px a sidebar toggle and a backdrop exist', () => {
    const block = mediaBody('(max-width:720px)')
    expect(block).toContain('.sidebar-toggle{display:inline-flex')
    expect(block).toContain('.sidebar-backdrop{display:block')
  })

  it('the Kanban grid is 3 shrinkable columns by default, 1 column below 720px', () => {
    expect(ruleBody('.dash-kanban')).toContain('grid-template-columns:repeat(3,minmax(0,1fr))')
    const block = mediaBody('(max-width:720px)')
    expect(block).toContain('.dash-kanban{grid-template-columns:minmax(0,1fr)')
  })
})

// ── 2. Component wiring ──────────────────────────────────────────────────────

function authState(role: Role | null, mode: Me['auth_mode'] = 'local'): AuthState {
  const me: Me | null = role
    ? { auth_mode: mode, username: 'alice', display_name: 'Alice Martin', role, auth_source: 'local', csrf_token: 'c' }
    : null
  return {
    status: mode === 'off' ? 'off' : 'signed-in', me,
    can: minimum => roleAtLeast(role, minimum, mode),
    setMe: () => undefined, signOut: vi.fn(() => Promise.resolve()), refresh: () => Promise.resolve(),
  }
}

function renderLayout(auth: AuthState) {
  const qc = new QueryClient()
  render(
    <ThemeProvider>
      <QueryClientProvider client={qc}>
        <AuthContext.Provider value={auth}>
          <MemoryRouter initialEntries={['/dashboard']}>
            <Routes>
              <Route element={<Layout />}>
                <Route path="/dashboard" element={<p>dashboard page</p>} />
              </Route>
            </Routes>
          </MemoryRouter>
        </AuthContext.Provider>
      </QueryClientProvider>
    </ThemeProvider>,
  )
}

describe('#1276 Layout — sidebar collapses into a drawer below 720px', () => {
  it('renders a menu toggle; clicking it opens the sidebar drawer, navigating closes it', () => {
    renderLayout(authState(null, 'off'))
    const aside = document.querySelector('aside.t-sidebar')
    expect(aside).toBeTruthy()
    expect(aside).not.toHaveClass('t-sidebar-open')

    const toggle = screen.getByRole('button', { name: /navigation menu/i })
    expect(toggle).toHaveClass('sidebar-toggle')
    fireEvent.click(toggle)
    expect(aside).toHaveClass('t-sidebar-open')
    expect(screen.getByRole('button', { name: /navigation menu/i })).toHaveAttribute('aria-expanded', 'true')

    fireEvent.click(screen.getByRole('link', { name: 'Search' }))
    expect(aside).not.toHaveClass('t-sidebar-open')
  })
})

const topChromeProps = {
  title: 'apt29.pdf',
  status: 'reviewing' as const,
  pendingCount: 2,
  finalizing: false,
  onBack: vi.fn(),
  onGraph: vi.fn(),
  onCoverage: vi.fn(),
  onFinalize: vi.fn(),
  onDownload: vi.fn(),
  bundleValidation: 'validated' as 'validated' | 'unknown',
  unreviewed: null,
  onDownloadSummary: vi.fn(),
  onPrintSummary: vi.fn(),
  onDownloadNavigator: vi.fn(),
  onDownloadSigma: vi.fn(),
  sigmaRuleCount: 3,
  sigmaDownloading: false,
  reviewCompleted: false,
  bundleStale: false,
  autoFinalizing: false,
}

function renderTopChrome(overrides: Partial<typeof topChromeProps> = {}) {
  render(
    <ThemeProvider>
      <MemoryRouter initialEntries={['/review/job-1']}>
        <Routes>
          <Route path="/review/:jobId" element={<TopChrome {...topChromeProps} {...overrides} />} />
        </Routes>
      </MemoryRouter>
    </ThemeProvider>,
  )
}

describe('#1276 TopChrome — secondary actions are foldable, primary CTAs are not', () => {
  it('the secondary actions carry .top-action-secondary (hidden <1400px by CSS)', () => {
    renderTopChrome()
    const secondaryNames = [
      'Graph', 'Coverage', 'Related reports', 'Summary · MD', 'Summary · HTML',
      'Navigator layer', 'Detection rules · 3',
    ] as const
    for (const name of secondaryNames) {
      const el = screen.getByRole(name === 'Related reports' ? 'link' : 'button', { name })
      expect(el.className, `« ${name} » should be foldable`).toContain('top-action-secondary')
    }
  })

  it('the primary CTA (Complete Review) stays in .top-actions without the fold class', () => {
    renderTopChrome()
    const cta = screen.getByRole('button', { name: /Complete Review/ })
    expect(cta.closest('.top-actions')).toBeTruthy()
    expect(cta.className).not.toContain('top-action-secondary')
  })

  it('once completed, Download STIX / Export to OpenCTI / Accepted only are primary too', () => {
    renderTopChrome({ reviewCompleted: true })
    for (const name of ['Download STIX', 'Export to OpenCTI', 'Accepted only']) {
      const el = screen.getByRole('button', { name: new RegExp(name) })
      expect(el.className, `« ${name} » should stay visible`).not.toContain('top-action-secondary')
    }
  })
})

describe('#1276 index.css — "More actions" replaces the folded actions', () => {
  it('is hidden by default and shown below 1400px', () => {
    expect(ruleBody('.top-actions .top-action-more')).toContain('display:none')
    expect(mediaBody('(max-width:1400px)')).toContain('.top-action-more{display:inline-flex')
  })

  it('the panel cannot be wider or taller than the screen', () => {
    const body = ruleBody('.top-more-panel')
    expect(body).toContain('max-width:calc(100vw-44px)')
    expect(body).toContain('overflow-y:auto')
  })
})

describe('#1276 TopChrome — "More actions" holds every folded action', () => {
  const handlers = () => ({
    onGraph: vi.fn(), onCoverage: vi.fn(), onRerun: vi.fn(), onCompare: vi.fn(),
    onDownloadSummary: vi.fn(), onPrintSummary: vi.fn(), onDownloadSigma: vi.fn(),
    onRevalidate: vi.fn(), onDownloadNavigator: vi.fn(), bundleValidation: 'unknown' as const,
  })
  const toggle = () => screen.getByRole('button', { name: 'More actions' })
  const panel = () => screen.getByRole('dialog', { name: 'More actions' })
  const open = () => { fireEvent.click(toggle()); return panel() }

  it('the button announces the panel and its state', () => {
    renderTopChrome()
    expect(toggle().closest('.top-action-more')).toBeTruthy()
    expect(toggle()).toHaveAttribute('aria-haspopup', 'dialog')
    expect(toggle()).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    open()
    expect(toggle()).toHaveAttribute('aria-expanded', 'true')
  })

  it.each([
    ['Graph', 'onGraph', []],
    ['Coverage', 'onCoverage', []],
    ['Relancer', 'onRerun', []],
    ['Comparer', 'onCompare', []],
    ['Summary · MD', 'onDownloadSummary', []],
    ['Summary · HTML', 'onPrintSummary', []],
    ['Navigator layer · Enterprise', 'onDownloadNavigator', ['enterprise-attack']],
    ['Navigator layer · Mobile', 'onDownloadNavigator', ['mobile-attack']],
    ['Navigator layer · ICS', 'onDownloadNavigator', ['ics-attack']],
    ['Detection rules · 3', 'onDownloadSigma', []],
    ['Revalidate', 'onRevalidate', []],
  ] as const)('« %s » runs %s, then closes the panel and returns the focus', (name, handler, args) => {
    const h = handlers()
    renderTopChrome(h)
    fireEvent.click(within(open()).getByRole('button', { name }))
    expect(h[handler]).toHaveBeenCalledTimes(1)
    if (args.length) expect(h[handler]).toHaveBeenCalledWith(...args)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(toggle()).toHaveFocus()
  })

  it('links to the related reports', () => {
    renderTopChrome()
    expect(within(open()).getByRole('link', { name: 'Related reports' })).toHaveAttribute('href', '/related/job-1')
  })

  it('keeps the same disabled states and display conditions', () => {
    renderTopChrome({ sigmaRuleCount: 0, onDownloadNavigator: undefined })
    const inPanel = within(open())
    expect(inPanel.getByRole('button', { name: 'Detection rules' })).toBeDisabled()
    for (const name of ['Relancer', 'Comparer', 'Revalidate', /Navigator layer/]) {
      expect(inPanel.queryByRole('button', { name })).not.toBeInTheDocument()
    }
  })

  it('Escape closes it and returns the focus to the button', () => {
    renderTopChrome()
    const link = within(open()).getByRole('link', { name: 'Related reports' })
    link.focus()
    fireEvent.keyDown(link, { key: 'Escape' })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(toggle()).toHaveFocus()
  })

  it('closes when the focus leaves it, and on a click outside, but not on one inside', () => {
    renderTopChrome()
    const inside = within(open()).getByRole('button', { name: 'Graph' })
    inside.focus()
    fireEvent.pointerDown(inside)
    expect(panel()).toBeInTheDocument()
    fireEvent.blur(inside, { relatedTarget: screen.getByRole('button', { name: /Complete Review/ }) })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    open()
    fireEvent.pointerDown(document.body)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })
})

// ── Dashboard Kanban ─────────────────────────────────────────────────────────

const sse = vi.hoisted(() => ({ latestStage: undefined as { stage?: number | string } | undefined }))
vi.mock('../hooks/useSSE', () => ({
  useSSE: () => ({ latestStage: sse.latestStage, events: [], done: false, lost: false, partialGraphEvents: [] }),
}))

const JOB: Job = {
  id: 'job-1', original_filename: 'apt29.pdf', status: 'for_review',
  created_at: '2026-09-28T08:00:00Z', updated_at: '2026-09-28T08:00:00Z',
  entity_count: 12, relationship_count: 3,
}

const api = vi.hoisted(() => ({
  fetchJobs: vi.fn(),
  updateJobStatus: vi.fn(),
  deleteJob: vi.fn(),
  cancelJob: vi.fn(),
  rerunJob: vi.fn(),
  fetchLlmDiagnostic: vi.fn(),
}))

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchJobs: api.fetchJobs,
  updateJobStatus: api.updateJobStatus,
  deleteJob: api.deleteJob,
  cancelJob: api.cancelJob,
  rerunJob: api.rerunJob,
  fetchLlmDiagnostic: api.fetchLlmDiagnostic,
}))

const DIAG: LlmDiagnostic = {
  provider: 'anthropic', model: 'claude-sonnet-5-5', provider_configured: true,
  missing: [],
  model_probe: { probed: true, reachable: true, detail: '' },
  vision: { provider: 'anthropic', model: 'claude-haiku-5-5', image_probe: null, probed: true, waived: false, reason: '' },
  egress: {
    tlp: 'AMBER', text: { tlp: 'AMBER', provider: 'anthropic', host: 'api.anthropic.com', local: false, allowed: true, reason: '' },
    figures: { tlp: 'AMBER', provider: 'anthropic', host: 'api.anthropic.com', local: false, allowed: true, reason: '' },
  },
  stage3: { would_run: true, provider_ready: true, egress_allowed: true, reasons: [] },
  configuration_doc: 'docs/configuration.md',
}

beforeEach(() => {
  api.fetchJobs.mockReset().mockResolvedValue([JOB])
  api.fetchLlmDiagnostic.mockReset().mockResolvedValue(DIAG)
})

describe('#1276 Dashboard — the Kanban grid is responsive, not a fixed 3x1fr', () => {
  it('renders the Kanban in a .dash-kanban container (1 column <720px via CSS)', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const { container } = render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/dashboard']}>
          <Routes>
            <Route path="/dashboard" element={<Dashboard />} />
            <Route path="/review/:jobId" element={<p>review page</p>} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(await screen.findByText('apt29.pdf')).toBeInTheDocument()
    const grid = container.querySelector('.dash-kanban')
    expect(grid, 'Kanban grid should use the responsive .dash-kanban class').toBeTruthy()
    expect((grid as HTMLElement).style.gridTemplateColumns).toBe('')
  })

  it('Dashboard.tsx no longer hardcodes gridTemplateColumns: repeat(3, 1fr)', () => {
    expect(DASH_SRC).not.toMatch(/gridTemplateColumns:\s*['"]repeat\(3,\s*1fr\)/)
    expect(DASH_SRC).toContain('dash-kanban')
  })
})
