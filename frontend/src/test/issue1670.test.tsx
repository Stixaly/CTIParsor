// Issue #1670 — no error boundary: one render error blanked the whole app.
// The boundary must sit around <App/> in main.tsx, and a child that throws must
// show the fallback instead of unmounting the tree.

import { describe, expect, it, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { render, screen } from '@testing-library/react'
import ErrorBoundary from '../components/ErrorBoundary'

function Broken(): never {
  throw new Error('bad STIX object')
}

describe('#1670 ErrorBoundary', () => {
  it('shows a short message when a child throws during render', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {})
    render(
      <ErrorBoundary>
        <Broken />
      </ErrorBoundary>,
    )
    expect(screen.getByRole('alert')).toHaveTextContent('Something went wrong')
    expect(screen.queryByText(/bad STIX object/)).toBeNull()
    expect(spy).toHaveBeenCalled()
    spy.mockRestore()
  })

  it('renders its children when nothing throws', () => {
    render(
      <ErrorBoundary>
        <p>still here</p>
      </ErrorBoundary>,
    )
    expect(screen.getByText('still here')).toBeInTheDocument()
  })

  it('is wired around <App/> in main.tsx', () => {
    const src = readFileSync(join(process.cwd(), 'src/main.tsx'), 'utf-8')
    expect(src).toMatch(/<ErrorBoundary>\s*<App \/>\s*<\/ErrorBoundary>/)
  })
})
