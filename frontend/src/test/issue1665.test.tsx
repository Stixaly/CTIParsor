// Issue #1665 — no catch-all route: an unknown URL rendered an empty window.
// App mounts its own auth provider (network call), so the route table is checked
// in the source, and the page it points to is rendered on its own.

import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import NotFound from '../pages/NotFound'

describe('#1665 catch-all route', () => {
  it('App.tsx declares a path="*" route inside the signed-in block', () => {
    const src = readFileSync(join(process.cwd(), 'src/App.tsx'), 'utf-8')
    const requireAuthAt = src.indexOf('<Route element={<RequireAuth />}>')
    const catchAllAt = src.indexOf('<Route path="*" element={<NotFound />} />')
    expect(requireAuthAt).toBeGreaterThan(-1)
    expect(catchAllAt).toBeGreaterThan(requireAuthAt)
  })

  it('the not-found page says so and links back to the dashboard', () => {
    render(
      <MemoryRouter initialEntries={['/nope']}>
        <NotFound />
      </MemoryRouter>,
    )
    expect(screen.getByRole('alert')).toHaveTextContent('Page not found')
    expect(screen.getByRole('link', { name: 'Go to the dashboard' })).toHaveAttribute('href', '/dashboard')
  })
})
