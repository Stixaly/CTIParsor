import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { act, render, screen } from '@testing-library/react'
import { AuthProvider, useAuth } from './AuthContext'
import { resetSession, sessionEnded, setSessionEndedHandler } from '../api/session'

const api = vi.hoisted(() => ({ fetchMe: vi.fn() }))
vi.mock('../api/auth', async importOriginal => ({ ...(await importOriginal<object>()), ...api }))

function Refresh() {
  const { refresh, status } = useAuth()
  return <button onClick={() => void refresh()}>{status}</button>
}

beforeEach(() => { resetSession(); window.history.pushState({}, '', '/') })
afterEach(() => resetSession())

// #1591: with authentication off /me gives no token, and nothing armed the redirect again.
it('redirects at the next end of session once /me has answered, without a token too', async () => {
  const go = vi.fn()
  setSessionEndedHandler(go)
  api.fetchMe.mockResolvedValue(null)
  render(<AuthProvider><Refresh /></AuthProvider>)
  await screen.findByText('anonymous')
  sessionEnded()
  sessionEnded()
  expect(go).toHaveBeenCalledTimes(1)

  // Still signed out: the page is not sent there a second time.
  await act(async () => { screen.getByRole('button').click() })
  sessionEnded()
  expect(go).toHaveBeenCalledTimes(1)

  api.fetchMe.mockResolvedValue({ auth_mode: 'off', csrf_token: null })
  await act(async () => { screen.getByRole('button').click() })
  await screen.findByText('off')
  sessionEnded()
  expect(go).toHaveBeenCalledTimes(2)

  // A 401 while /me still answers: no second trip, or the page would go back and forth.
  await act(async () => { screen.getByRole('button').click() })
  sessionEnded()
  expect(go).toHaveBeenCalledTimes(2)
})
