// The Installation page (ADR-0112, issue #939): it reads GET /api/llm/diagnostic
// and renders what runs, what is skipped and why, plus the qualified
// configuration of ADR-0100 to copy and the docs link.

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { LlmDiagnostic } from '../types'
import InstallStatus from './InstallStatus'

const api = vi.hoisted(() => ({ fetchLlmDiagnostic: vi.fn() }))

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchLlmDiagnostic: api.fetchLlmDiagnostic,
}))

const NO_LLM: LlmDiagnostic = {
  provider: 'anthropic', model: 'claude-sonnet-5-5', provider_configured: false,
  missing: ['ANTHROPIC_API_KEY'],
  model_probe: { probed: false, reachable: null, detail: 'not probed: the provider is not configured (missing: ANTHROPIC_API_KEY)' },
  vision: { provider: 'anthropic', model: 'claude-haiku-5-5', image_probe: false, probed: false, waived: false, reason: 'no ANTHROPIC_API_KEY' },
  egress: {
    tlp: 'AMBER',
    text: { tlp: 'AMBER', provider: 'anthropic', host: 'api.anthropic.com', local: false, allowed: false, reason: 'TLP:AMBER forbids sending the report to anthropic' },
    figures: { tlp: 'AMBER', provider: 'anthropic', host: 'api.anthropic.com', local: false, allowed: false, reason: 'TLP:AMBER forbids sending the report to anthropic' },
  },
  stage3: {
    would_run: false, provider_ready: false, egress_allowed: false,
    reasons: ['the anthropic provider is not configured — missing: ANTHROPIC_API_KEY',
              'TLP:AMBER forbids sending the report to anthropic'],
  },
  configuration_doc: 'docs/configuration.md#qualified-for-10',
}

const VLLM_OK: LlmDiagnostic = {
  provider: 'vllm', model: 'Inferact/Qwen3.8-27B-NVFP4', provider_configured: true, missing: [],
  model_probe: { probed: true, reachable: true, detail: '' },
  vision: { provider: 'vllm', model: 'Inferact/Qwen3.8-27B-NVFP4', image_probe: true, probed: true, waived: false, reason: '' },
  egress: {
    tlp: 'AMBER',
    text: { tlp: 'AMBER', provider: 'vllm', host: '127.0.0.1', local: true, allowed: true, reason: '' },
    figures: { tlp: 'AMBER', provider: 'vllm', host: '127.0.0.1', local: true, allowed: true, reason: '' },
  },
  stage3: { would_run: true, provider_ready: true, egress_allowed: true, reasons: [] },
  configuration_doc: 'docs/configuration.md#qualified-for-10',
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/install']}>
        <InstallStatus />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

beforeEach(() => {
  api.fetchLlmDiagnostic.mockReset()
})

describe('InstallStatus — a fresh install without an LLM', () => {
  it('says what is skipped and why, and shows the qualified configuration to copy', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(NO_LLM)
    renderPage()

    expect(await screen.findByRole('heading', { name: 'LLM enrichment (Stage 3)' })).toBeInTheDocument()
    expect(screen.getByText('not configured')).toBeInTheDocument()
    expect(screen.getAllByText(/missing: ANTHROPIC_API_KEY/).length).toBeGreaterThan(0)
    expect(screen.getByText(/not probed — /)).toBeInTheDocument()
    expect(screen.getByText('no')).toBeInTheDocument()            // would run: no
    expect(screen.getAllByText(/TLP:AMBER forbids sending the report to anthropic/).length).toBeGreaterThan(0)

    expect(screen.getByRole('heading', { name: 'Figure reading (Stage 1f)' })).toBeInTheDocument()
    expect(screen.getByText(/did not pass — no ANTHROPIC_API_KEY/)).toBeInTheDocument()

    expect(screen.getByRole('heading', { name: 'Network egress for the default marking (TLP:AMBER)' })).toBeInTheDocument()
    expect(screen.getAllByText(/^refused — /).length).toBe(2)   // text + figures, both refused

    // The qualified configuration (ADR-0100), copyable, with the docs link.
    expect(screen.getByRole('heading', { name: 'Qualified configuration (ADR-0100)' })).toBeInTheDocument()
    expect(screen.getByText(/LLM_PROVIDER=vllm/)).toBeInTheDocument()
    expect(screen.getByText(/VISION_PROVIDER=vllm/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'docs/configuration.md#qualified-for-10' }))
      .toHaveAttribute('href', 'https://github.com/Stixaly/CTIParsor/blob/main/docs/configuration.md#qualified-for-10')
  })
})

describe('InstallStatus — an install whose LLM runs', () => {
  it('reports the provider, a passed probe and would-run yes', async () => {
    api.fetchLlmDiagnostic.mockResolvedValue(VLLM_OK)
    renderPage()

    expect(await screen.findByText('the server lists this model')).toBeInTheDocument()
    expect(screen.getAllByText('vllm').length).toBeGreaterThan(0)
    expect(screen.getByText('yes')).toBeInTheDocument()           // would run: yes
    expect(screen.getAllByText('passed').length).toBe(1)          // image probe
    expect(screen.getAllByText('allowed').length).toBe(2)         // text + figures
  })
})

describe('InstallStatus — the diagnostic cannot be read', () => {
  it('says so instead of showing an empty status', async () => {
    api.fetchLlmDiagnostic.mockRejectedValue(new Error('503: Service Unavailable'))
    renderPage()

    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('The diagnostic could not be read (Service Unavailable)')
  })
})
