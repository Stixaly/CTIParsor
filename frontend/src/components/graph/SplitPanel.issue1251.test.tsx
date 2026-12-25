// #1251 — splitting towards a value that already exists must be announced:
// same value + same type → the server attaches the moved links to the EXISTING
// entity (created=false), not to a new one; same value + another type → the
// server refuses with a 409 alias collision, so the panel refuses up front too.

import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { SplitPanel } from '../../pages/Graph'
import type { GraphEdge, GraphNode } from './graphLayout'
import type { Entity } from '../../types'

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

const row = (n: GraphNode, accepted: boolean | null = n.accepted): Entity => ({
  id: n.id, job_id: 'job-1', value: n.name, entity_type: n.type, context: '', confidence: 1,
  mitre_id: null, accepted, source: 'llm',
})

/** `rejected`: rows of the job that are not drawn (no node), as on the page. */
function renderSplitPanel(byId: Map<string, GraphNode>, rejected: GraphNode[] = []) {
  const entities = [...[...byId.values()].map(n => row(n)), ...rejected.map(n => row(n, false))]
  return render(
    <SplitPanel jobId="job-1" entity={APT29} edges={EDGES} byId={byId} entities={entities} revision={7}
      onClose={vi.fn()} onDone={vi.fn()} />,
  )
}

const typeNewValue = (value: string) =>
  fireEvent.change(screen.getByPlaceholderText('e.g. APT29 Cluster'), { target: { value } })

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

  it('announces that the links go to a REJECTED entity of the same type', () => {
    renderSplitPanel(new Map([APT29, WELLMESS].map(n => [n.id, n])), [node('c', 'Cozy Bear', 'threat_actor')])
    typeNewValue('cozy bear')

    expect(screen.getByRole('status')).toHaveTextContent(/is REJECTED.*attached to that rejected entity/)
    expect(screen.getByRole('button', { name: 'Split' })).toBeEnabled()
    fireEvent.click(screen.getAllByRole('checkbox')[0])
    expect(screen.getByText(/will point at/)).toHaveTextContent(/existing rejected/)
  })

  it('refuses a collision with a rejected entity of another type, and says it is rejected', () => {
    renderSplitPanel(new Map([APT29, WELLMESS].map(n => [n.id, n])), [node('c', 'Cozy Bear', 'identity')])
    typeNewValue('Cozy Bear')

    expect(screen.getByRole('alert')).toHaveTextContent(/a rejected entity.*alias collision/)
    expect(screen.getByRole('button', { name: 'Split' })).toBeDisabled()
  })

  it('lets a same-type holder win over an earlier one of another type, as the server does', () => {
    const other = node('i', 'Cozy Bear', 'identity')
    const same = node('c', 'Cozy Bear', 'threat_actor')
    renderSplitPanel(new Map([APT29, other, same, WELLMESS].map(n => [n.id, n])))
    typeNewValue('Cozy Bear')

    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent(/attached to that entity/)
    expect(screen.getByRole('button', { name: 'Split' })).toBeEnabled()
  })
})
