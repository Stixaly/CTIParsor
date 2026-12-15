import { describe, it, expect, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'
import { BundleLintPanel } from './BundleLintPanel'
import type { BundleLint } from '../../types'

describe('BundleLintPanel', () => {
  it('ignores prototype keys like "toString" and "constructor" when reading not_evaluated and truncated', () => {
    render(
      <BundleLintPanel
        loading={false}
        error={null}
        labelOf={s => s}
        canPick={() => false}
        onPick={() => {}}
        onClose={() => {}}
        result={{
          findings: [],
          counts: { toString: 2, constructor: 3 },
          truncated: {},
          not_evaluated: {},
          skipped_objects: 0,
          unparsable_dates: 0,
        }}
      />,
    )
    expect(screen.getByText('5 findings')).toBeInTheDocument()
    expect(screen.queryByText(/Not evaluated/)).not.toBeInTheDocument()
    expect(screen.queryByText(/list truncated/)).not.toBeInTheDocument()
    expect(screen.getByText((_, el) => el?.tagName === 'LI' && el.textContent === 'toString: 2')).toBeInTheDocument()
    expect(screen.getByText((_, el) => el?.tagName === 'LI' && el.textContent === 'constructor: 3')).toBeInTheDocument()
  })

  it('renders genuine not_evaluated, truncated, and findings including hostile object_ids safely', () => {
    const onPick = vi.fn()
    render(
      <BundleLintPanel
        loading={false}
        error={null}
        labelOf={id => (id === '__proto__' ? 'ProtoObj' : id)}
        canPick={id => id === '__proto__'}
        onPick={onPick}
        onClose={() => {}}
        result={{
          findings: [
            { rule: 'L01', severity: 'warning', message: 'Check edge', object_ids: ['__proto__', 'missing--1'] },
          ],
          counts: { L01: 1, L02: 0 },
          truncated: { L01: true },
          not_evaluated: { L02: 'disabled by config' },
          skipped_objects: 2,
          unparsable_dates: 1,
        }}
      />,
    )
    expect(screen.getByText('1 finding')).toBeInTheDocument()
    expect(screen.getByText((_, el) => el?.tagName === 'LI' && el.textContent === 'L01: 1 (list truncated)')).toBeInTheDocument()
    expect(screen.getByText((_, el) => el?.tagName === 'LI' && el.textContent === 'L02: Not evaluated — disabled by config')).toBeInTheDocument()
    expect(screen.getByText('Objects skipped: 2')).toBeInTheDocument()
    expect(screen.getByText('Unparsable dates: 1')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'ProtoObj' }))
    expect(onPick).toHaveBeenCalledWith('__proto__')
    expect(screen.getByText('missing--1 — not in the graph')).toBeInTheDocument()
  })

  it('survives malformed non-array findings and non-object counts without crashing', () => {
    const malformed = {
      findings: [null, { rule: { toString: 1 }, severity: 'info', message: { bad: 1 }, object_ids: [42, 'ok--1'] }],
      counts: { bad: { toString: 1 }, ok: 1 },
      truncated: null,
      not_evaluated: 'bad',
      skipped_objects: 0,
      unparsable_dates: 0,
    } as unknown as BundleLint
    expect(() => render(
      <BundleLintPanel
        loading={false}
        error={null}
        labelOf={s => s}
        canPick={() => false}
        onPick={() => {}}
        onClose={() => {}}
        result={malformed}
      />,
    )).not.toThrow()
    expect(screen.getByText('1 finding')).toBeInTheDocument()
  })
})
