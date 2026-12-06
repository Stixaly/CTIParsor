// The two no-LLM banners (ADR-0112, issue #939): the dashboard one keys off the
// install diagnostic, the report one off the run's stage report.

import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { LlmInstallBanner, LlmReportBanner, llmSkipped } from './LlmBanner'
import type { LlmDiagnostic, StageRecord } from '../types'

const DIAG_NO_LLM: LlmDiagnostic = {
  provider: 'anthropic', model: 'claude-sonnet-5-5', provider_configured: false,
  missing: ['ANTHROPIC_API_KEY'],
  model_probe: { probed: false, reachable: null, detail: 'not probed: the provider is not configured (missing: ANTHROPIC_API_KEY)' },
  vision: { provider: 'anthropic', model: 'claude-haiku-5-5', image_probe: false, probed: false, waived: false, reason: 'no ANTHROPIC_API_KEY' },
  egress: {
    tlp: 'AMBER',
    text: { tlp: 'AMBER', provider: 'anthropic', host: 'api.anthropic.com', local: false, allowed: false, reason: 'TLP:AMBER forbids sending the report to anthropic' },
    figures: { tlp: 'AMBER', provider: 'anthropic', host: 'api.anthropic.com', local: false, allowed: false, reason: 'TLP:AMBER forbids' },
  },
  stage3: {
    would_run: false, provider_ready: false, egress_allowed: false,
    reasons: ['the anthropic provider is not configured — missing: ANTHROPIC_API_KEY',
              'TLP:AMBER forbids sending the report to anthropic'],
  },
  configuration_doc: 'docs/configuration.md#qualified-for-10',
}

const DIAG_OK: LlmDiagnostic = {
  ...DIAG_NO_LLM,
  provider_configured: true, missing: [],
  stage3: { would_run: true, provider_ready: true, egress_allowed: true, reasons: [] },
}

const renderWithRouter = (ui: React.ReactElement) =>
  render(<MemoryRouter>{ui}</MemoryRouter>)

describe('LlmInstallBanner (dashboard)', () => {
  it('says what is missing and links to the Installation page when Stage 3 would not run', () => {
    renderWithRouter(<LlmInstallBanner diagnostic={DIAG_NO_LLM} />)
    const banner = screen.getByRole('alert')
    expect(banner).toHaveTextContent('No LLM is configured')
    expect(banner).toHaveTextContent('Technique selection, LLM relationships and figure reading did not run')
    expect(banner).toHaveTextContent('missing: ANTHROPIC_API_KEY')
    expect(banner).toHaveTextContent('TLP:AMBER forbids')
    expect(screen.getByRole('link', { name: 'Installation status' })).toHaveAttribute('href', '/install')
  })

  it('renders nothing when Stage 3 would run', () => {
    const { container } = renderWithRouter(<LlmInstallBanner diagnostic={DIAG_OK} />)
    expect(container).toBeEmptyDOMElement()
  })
})

describe('LlmReportBanner (a report processed without an LLM)', () => {
  const skipped: StageRecord[] = [
    { stage: '1', label: 'ingestion', status: 'ran' },
    { stage: '3', label: 'LLM enrichment', status: 'skipped', reason: 'disabled' },
  ]

  it('is shown when stage 3 did not run, with the run\'s reason', () => {
    expect(llmSkipped(skipped)?.reason).toBe('disabled')
    renderWithRouter(<LlmReportBanner stages={skipped} />)
    const banner = screen.getByRole('alert')
    expect(banner).toHaveTextContent('processed without an LLM')
    expect(banner).toHaveTextContent('Stage 3 skipped: disabled')
    expect(screen.getByRole('link', { name: 'Installation status' })).toHaveAttribute('href', '/install')
  })

  it('is shown for a failed stage 3 too, and hidden when it ran or there is no report', () => {
    renderWithRouter(<LlmReportBanner stages={[{ stage: '3', status: 'failed', reason: 'no usable LLM answer' }]} />)
    expect(screen.getByRole('alert')).toHaveTextContent('Stage 3 failed')

    const { container, unmount } = renderWithRouter(<LlmReportBanner stages={[{ stage: '3', status: 'ran' }]} />)
    expect(container).toBeEmptyDOMElement()
    unmount()

    const empty = renderWithRouter(<LlmReportBanner stages={undefined} />)
    expect(empty.container).toBeEmptyDOMElement()
  })
})
