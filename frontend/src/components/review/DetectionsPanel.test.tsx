import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { DetectionProposals, RuleProposal } from '../../types'
import DetectionsPanel from './DetectionsPanel'

const api = vi.hoisted(() => ({ fetchDetectionProposals: vi.fn() }))
vi.mock('../../api/client', async importOriginal => ({ ...(await importOriginal<object>()), ...api }))

const rule = (id: string, format: string) => ({
  id, corpus: 'c', title: `Rule ${id}`, severity: '', license: 'MIT', source_ref: '', platform: '',
  format, score: 1, tier: 'direct', techniques: [], matches: [], evidence_count: 1, support_count: 0,
}) as unknown as RuleProposal

describe('DetectionsPanel', () => {
  // #1596: the store's `format` column takes any text, and one unknown value emptied the page.
  it('shows a rule whose format it does not know, beside the others', async () => {
    const proposals = [rule('a', 'sigma'), rule('b', 'snort'), rule('d', 'constructor'), rule('e', '')]
    api.fetchDetectionProposals.mockResolvedValue({
      job_id: 'j', platform: '', atom_index_built: true, observables: [], observables_total: 1,
      candidate_total: 4, counts: { direct: 4 }, corroborated_total: 0, returned: 4, proposals,
    } as unknown as DetectionProposals)

    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <DetectionsPanel jobId="j" />
      </QueryClientProvider>)

    for (const id of ['a', 'b', 'd', 'e']) expect(await screen.findByText(`Rule ${id}`)).toBeInTheDocument()
    expect(screen.getByText('snort')).toBeInTheDocument()
    expect(screen.getByText('constructor')).toBeInTheDocument()
    expect(screen.getByText('Unknown')).toBeInTheDocument()
    expect(screen.getByText('.yml')).toBeInTheDocument()
  })
})
