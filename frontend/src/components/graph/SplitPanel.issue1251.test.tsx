// #1251 — splitting towards a value that already exists must be announced:
// same value + same type → the server attaches the moved links to the EXISTING
// entity (created=false), not to a new one; same value + another type → the
// server refuses with a 409 alias collision, so the panel refuses up front too.

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { SplitPanel } from '../../pages/Graph'
import type { GraphEdge, GraphNode } from './graphLayout'

const api = vi.hoisted(() => ({ req: vi.fn() }))

vi.mock('../../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../../api/client')>()),
  req: api.req,
}))

const node = (id: string, name: string, type: string): GraphNode => ({
  id, type, name, confidence: 1, source: 'llm', mitre_id: null, context: '', accepted: true,
})
const edge = (id: string, source: string, target: string, rel = 'uses'): GraphEdge => ({
  id, source, target, rel, confidence: 0.8, accepted: true, evidence: '',
})

const APT29 = node('a', 'APT29', 'threat_actor')
const WELLMESS = node('x', 'WellMess', 'malware')
const EDGES = [edge('e1', 'a', 'x')]

function renderSplitPanel(byId: Map<string, GraphNode>) {
  return render(
    <SplitPanel jobId="job-1" entity={APT29} edges={EDGES} byId={byId} revision={7}
      onClose={vi.fn()} onDone={vi.fn()} />,
  )
}

describe('SplitPanel — split towards a value that already exists (#1251)', () => {
  beforeEach(() => { api.req.mockReset() })

  it('announces that a same-type entity already holds the value: links attach to it, no new entity', async () => {
    const cozy = node('c', 'Cozy Bear', 'threat_actor')   // same value, same type as the chosen new type
    const byId = new Map([APT29, cozy, WELLMESS].map(n => [n.id, n]))
    renderSplitPanel(byId)
    fireEvent.change(screen.getByPlaceholderText('e.g. APT29 Cluster'), { target: { value: 'Cozy Bear' } })

    // Announced next to the input — on the base this text does not exist.
    expect(await screen.findByText(/already exists/)).toHaveTextContent(/attached to that entity/)
    // Same type → the split is allowed, but the preview says where the links go.
    expect(screen.getByRole('button', { name: 'Split' })).toBeEnabled()
    fireEvent.click(screen.getAllByRole('checkbox')[0])
    expect(screen.getByText(/will point at/)).toHaveTextContent(/existing/)
  })

  it('refuses up front when the value exists with another type (the server 409)', () => {
    const cozy = node('c', 'Cozy Bear', 'identity')       // same value, different type
    const byId = new Map([APT29, cozy, WELLMESS].map(n => [n.id, n]))
    renderSplitPanel(byId)
    fireEvent.change(screen.getByPlaceholderText('e.g. APT29 Cluster'), { target: { value: 'Cozy Bear' } })

    expect(screen.getByRole('alert')).toHaveTextContent(/alias collision/)
    expect(screen.getByRole('button', { name: 'Split' })).toBeDisabled()
  })

  it('matches the existing entity case- and whitespace-insensitively', async () => {
    const cozy = node('c', 'Cozy Bear', 'threat_actor')
    const byId = new Map([APT29, cozy, WELLMESS].map(n => [n.id, n]))
    renderSplitPanel(byId)
    fireEvent.change(screen.getByPlaceholderText('e.g. APT29 Cluster'), { target: { value: '  COZY bear ' } })

    expect(await screen.findByText(/already exists/)).toHaveTextContent(/attached to that entity/)
    expect(screen.getByRole('button', { name: 'Split' })).toBeEnabled()
  })

  it('turns into a 409 collision when the chosen type is not the existing entity’s type', () => {
    const cozy = node('c', 'Cozy Bear', 'threat_actor')   // same value, type differs from the chosen one
    const byId = new Map([APT29, cozy, WELLMESS].map(n => [n.id, n]))
    renderSplitPanel(byId)
    fireEvent.change(screen.getByPlaceholderText('e.g. APT29 Cluster'), { target: { value: 'Cozy Bear' } })
    expect(screen.getByRole('status')).toHaveTextContent(/already exists/)   // announced, allowed
    // …but choosing another type for the new value collides with the existing entity
    fireEvent.change(screen.getByRole('combobox'), { target: { value: 'identity' } })
    expect(screen.getByRole('alert')).toHaveTextContent(/alias collision/)
    expect(screen.getByRole('button', { name: 'Split' })).toBeDisabled()
  })
})
