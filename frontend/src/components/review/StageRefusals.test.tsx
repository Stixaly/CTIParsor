import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { StageRecord } from '../../types'
import StageRefusals from './StageRefusals'

const RAN: StageRecord = { stage: '2', label: 'regex IoCs', status: 'ran', reason: '' }

const REFUSED: StageRecord = {
  stage: '3', label: 'LLM enrichment', status: 'skipped',
  reason: 'TLP:AMBER forbids sending the report to anthropic (api.anthropic.com): only a local provider may process it (ADR-0097)',
  egress: { tlp: 'AMBER', provider: 'anthropic', host: 'api.anthropic.com', local: false, allowed: false },
}

const skipped = (stage: string, reason = 'disabled'): StageRecord =>
  ({ stage, label: `stage ${stage}`, status: 'skipped', reason })

describe('StageRefusals', () => {
  it('leaves an ordinary skip to "Run details"', () => {
    const { container } = render(
      <StageRefusals stages={[RAN, { stage: '1f', label: 'figures', status: 'skipped', reason: 'no PDF' }]} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('keeps a failed stage in view', () => {
    const { container } = render(
      <StageRefusals stages={[{ stage: '2e', label: 'GLiNER', status: 'failed', reason: 'model missing' }]} />)
    expect(screen.getByRole('region')).toHaveTextContent('Stage 2e — GLiNER: failed — model missing')
    expect(container.querySelector('details')).toBeNull()
  })

  it('keeps a degraded stage in view, with the reason', () => {
    const { container } = render(
      <StageRefusals stages={[{ stage: '2', label: 'Extraction', status: 'degraded',
                               reason: 'iocextract not installed: IPv6 addresses are not extracted' }]} />)
    expect(screen.getByRole('region')).toHaveTextContent(
      'Stage 2 — Extraction: degraded — iocextract not installed: IPv6 addresses are not extracted')
    expect(container.querySelector('details')).toBeNull()
  })

  it('highlights an egress refusal in view, says what to do, and leaves the rest out', () => {
    const { container } = render(<StageRefusals stages={[RAN, REFUSED, skipped('3d', 'Stage 3 did not run')]} />)
    expect(screen.getByRole('region')).toHaveTextContent(
      'Stage 3 — LLM enrichment: skipped — TLP:AMBER forbids sending the report to anthropic (api.anthropic.com)')
    const refusal = container.querySelector('[data-egress-refusal="true"]')
    expect(refusal).not.toBeNull()
    expect(container.querySelector('details')).toBeNull()
    expect(screen.getByRole('region')).toHaveTextContent(/Mark the report CLEAR or GREEN.*configure a local model/)
    expect(container).not.toHaveTextContent('Stage 3d')
  })

  it('shows nothing when every stage ran, or when there is no report', () => {
    const { container, rerender } = render(<StageRefusals stages={[RAN]} />)
    expect(container).toBeEmptyDOMElement()
    rerender(<StageRefusals stages={undefined} />)
    expect(container).toBeEmptyDOMElement()
  })
})
