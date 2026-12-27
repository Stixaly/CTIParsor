import { describe, it, expect } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { JobFunnel, RunConfig, StageRecord } from '../../types'
import RunDetails from './RunDetails'
import { RemovalAudit } from './StageVolumes'

const RAN: StageRecord = { stage: '2', label: 'regex IoCs', status: 'ran', reason: '' }
const skipped = (stage: string, reason = 'disabled'): StageRecord =>
  ({ stage, label: `stage ${stage}`, status: 'skipped', reason })

const CONFIG: RunConfig = {
  git_rev: '0123456789abcdef', stages: { gliner: false }, env: { LLM_PROVIDER: 'vllm' },
  manifest: { llm: { model: 'qwen-test' } },
}
const FUNNEL: JobFunnel = {
  job_id: 'job-1',
  stages: [
    { stage: '2', label: 'regex IoCs', status: 'ran', out: 12, removed: { allowlist: 3 } },
    { stage: '4', label: 'STIX mapping', status: 'ran', out: 9, removed: {} },
  ],
}

const details = (c: HTMLElement) => c.querySelector('details') as HTMLDetailsElement

describe('RunDetails', () => {
  it('folds the skips, the configuration and the volumes into one closed line', () => {
    const many = ['1f', '2c', '2d', '2e', '3', '3d', '3f', '3e', '3doc', '3r', '2f', '4c'].map(s => skipped(s))
    const { container } = render(<RunDetails stages={[RAN, ...many]} runConfig={CONFIG} funnel={FUNNEL} />)
    expect(container.querySelectorAll('details')).toHaveLength(1)
    expect(container.children).toHaveLength(1)
    expect(details(container).open).toBe(false)
    const line = container.querySelector('summary')
    expect(line).toHaveTextContent('Run details — 12 stages skipped (1f, 2c, 2d')
    expect(line).toHaveTextContent('run configuration (qwen-test) · volumes of 2 stages')
  })

  it('shows everything after one click, in English', async () => {
    const { container } = render(
      <RunDetails stages={[RAN, skipped('1f', 'no PDF')]} runConfig={CONFIG} funnel={FUNNEL} />)
    await userEvent.setup().click(container.querySelector('summary')!)
    expect(details(container).open).toBe(true)
    const skips = screen.getByRole('region', { name: 'Skipped stages' })
    expect(skips).toHaveTextContent('Stage 1f — stage 1f: skipped — no PDF')
    expect(skips).not.toHaveTextContent('regex IoCs')
    const config = screen.getByRole('region', { name: 'Run configuration' })
    expect(config).toHaveTextContent('Run configuration — qwen-test')
    expect(config).toHaveTextContent('stages: gliner=false')
    expect(config).toHaveTextContent('LLM_PROVIDER=vllm')
    expect(config).toHaveTextContent('git 0123456789ab')
    const volumes = screen.getByRole('region', { name: 'Stage volumes' })
    expect(volumes).toHaveTextContent('Stage volumes (ADR-0109) — 2 stages, 1 removal reason')
    expect(within(volumes).getByText('output 12')).toBeInTheDocument()
    expect(within(volumes).getByText('allowlist ×3')).toBeInTheDocument()
    expect(within(volumes).getByText('nothing removed')).toBeInTheDocument()
  })

  it('shows what a stage that ran left out (#1241)', async () => {
    const noted: StageRecord = {
      stage: '3f', label: 'technique selection', status: 'ran',
      reason: '2 proposal(s) of the model left out, without an id the ATT&CK index holds',
    }
    const { container } = render(<RunDetails stages={[RAN, noted]} runConfig={undefined} funnel={null} />)
    expect(container.querySelector('summary')!.textContent).toBe('Run details — 1 stage note')
    await userEvent.setup().click(container.querySelector('summary')!)
    const notes = screen.getByRole('region', { name: 'Stage notes' })
    expect(notes).toHaveTextContent('2 proposal(s) of the model left out')
    expect(notes).not.toHaveTextContent('regex IoCs')
  })

  it('names only what the run has, and nothing when it has nothing', () => {
    const { container, rerender } = render(<RunDetails stages={[skipped('3d')]} runConfig={undefined} funnel={null} />)
    expect(container.querySelector('summary')!.textContent).toBe('Run details — 1 stage skipped (3d)')
    rerender(<RunDetails stages={[RAN]} runConfig={{ env: {}, stages: {} }} funnel={{ job_id: 'job-1', stages: [] }} />)
    expect(container).toBeEmptyDOMElement()
    rerender(<RunDetails stages={undefined} runConfig={undefined} funnel={undefined} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('leaves a failed stage and an egress refusal to the warning in view', () => {
    const { container } = render(<RunDetails runConfig={undefined} funnel={null} stages={[
      { stage: '2e', label: 'GLiNER', status: 'failed', reason: 'model missing' },
      { ...skipped('3', 'TLP:AMBER forbids it'),
        egress: { tlp: 'AMBER', provider: 'anthropic', host: 'api.anthropic.com', local: false, allowed: false } },
      skipped('3d', 'Stage 3 did not run'),
    ]} />)
    expect(container).toHaveTextContent('1 stage skipped (3d)')
    expect(container).not.toHaveTextContent('GLiNER')
    expect(container).not.toHaveTextContent('TLP:AMBER')
  })
})

describe('RemovalAudit', () => {
  it('warns, outside any fold, about a removal without a recorded reason', () => {
    render(<RemovalAudit funnel={{ ...FUNNEL, removal_audit: ['2: 4 rows', '4: 1 row'] }} />)
    const alert = screen.getByRole('alert')
    expect(alert).toHaveTextContent('2 removals without a recorded reason: 2: 4 rows; 4: 1 row')
    expect(alert.closest('details')).toBeNull()
  })

  it('says how many it does not list', () => {
    render(<RemovalAudit funnel={{ ...FUNNEL, removal_audit: ['a', 'b', 'c', 'd', 'e', 'f', 'g'] }} />)
    expect(screen.getByRole('alert')).toHaveTextContent('7 removals without a recorded reason: a; b; c; d; e; and 2 more')
  })

  it('shows nothing when every removal has its reason', () => {
    const { container, rerender } = render(<RemovalAudit funnel={FUNNEL} />)
    expect(container).toBeEmptyDOMElement()
    rerender(<RemovalAudit funnel={null} />)
    expect(container).toBeEmptyDOMElement()
  })
})
