// #1064 (security review, round 2): a bundle fetch still in flight when the session
// ends must not re-populate the in-memory cache with its late answer.  S1: sign-out
// while a fetch is in flight — the late 200 reaches its caller but is never cached.
// S3: a 401 on another request ends the session while the fetch is in flight — same.
// S2b: after such a late answer, the next user's fetch sends no If-None-Match (the
// late answer left no entry to revalidate).  Ported from the reviewer's scratch
// reproduction into the repo's normal vitest setup.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { apiFetch, fetchBundle } from './client'
import { cachedBundle, clearBundleCache } from './bundleCache'
import { signOut } from './auth'
import { resetSession, setSessionEndedHandler } from './session'

const TLP = { type: 'bundle', id: 'bundle--tlp-red', objects: [{ name: 'SECRET-IOC' }] }

function response(status: number, etag?: string, json: unknown = TLP) {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: 'x',
    headers: new Headers(etag !== undefined ? { etag } : {}),
    text: () => Promise.resolve(''),
    json: () => Promise.resolve(json),
  }
}

describe('a late bundle answer never re-populates the cache (#1064)', () => {
  beforeEach(() => {
    window.history.pushState({}, '', '/')
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    clearBundleCache()
    resetSession()
  })

  it('S1: a fetch in flight at sign-out is not kept after the late 200', async () => {
    let releaseBundle!: (r: unknown) => void
    const bundleAnswer = new Promise((resolve) => { releaseBundle = resolve })
    vi.stubGlobal('fetch', vi.fn((url: string) => {
      if (url.includes('/auth/logout')) return Promise.resolve(response(200))
      return bundleAnswer // the bundle GET, held open across the sign-out
    }))
    setSessionEndedHandler(() => {})

    const inFlight = fetchBundle('j1')             // the graph refetch starts
    await signOut()                                 // the user signs out meanwhile
    releaseBundle(response(200, '"tlp-etag"'))      // the answer arrives after sign-out
    await inFlight

    // The late 200 reached its caller, but the session is over: the cache stays empty.
    expect(cachedBundle('j1')).toBeNull()
  })

  it('S3: a 401 while a bundle is in flight does not keep the bundle', async () => {
    let releaseBundle!: (r: unknown) => void
    const bundleAnswer = new Promise((resolve) => { releaseBundle = resolve })
    vi.stubGlobal('fetch', vi.fn((url: string) => {
      if (url.includes('/jobs/')) return bundleAnswer
      return Promise.resolve(response(401))
    }))
    setSessionEndedHandler(() => {})

    const inFlight = fetchBundle('j1')
    // Another request answers 401 first: the session ends, the cache is cleared.
    await apiFetch('/api/auth/me').catch(() => {})
    releaseBundle(response(200, '"tlp-etag"'))
    await inFlight

    expect(cachedBundle('j1')).toBeNull()
  })

  it('S2b: after a late answer crossing sign-out, the next fetch sends no If-None-Match', async () => {
    const BUNDLE_B = { type: 'bundle', id: 'bundle--b', objects: [] }
    let releaseA!: (r: unknown) => void
    const answerA = new Promise((resolve) => { releaseA = resolve })
    const sent: (string | null)[] = []
    let n = 0
    vi.stubGlobal('fetch', vi.fn((url: string, init?: RequestInit) => {
      if (url.includes('/auth/logout')) return Promise.resolve(response(200))
      const inm = new Headers(init?.headers).get('If-None-Match')
      sent.push(inm)
      n++
      if (n === 1) return answerA // A's refetch, still open at sign-out
      // A tag sent means the late answer was cached (the bug): the server
      // revalidates it with a 304.  No tag: a fresh fetch, answered in full.
      return inm ? Promise.resolve(response(304)) : Promise.resolve(response(200, '"b-etag"', BUNDLE_B))
    }))
    setSessionEndedHandler(() => {})

    const aInFlight = fetchBundle('j1')
    await signOut()
    releaseA(response(200, '"tlp-etag"'))
    await aInFlight
    const forB = await fetchBundle('j1')

    // B's fetch carries no tag: the late answer left no entry to revalidate.
    expect(sent).toEqual([null, null])
    expect(forB).toBe(BUNDLE_B)
  })
})
