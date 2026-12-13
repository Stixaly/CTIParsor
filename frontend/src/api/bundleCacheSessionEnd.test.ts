// #1064 (security review, round 3): every way a session ends drops the bundle the
// page holds in memory, whatever is in flight, and before anything is awaited.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchBundle } from './client'
import { signOut } from './auth'
import { cachedBundle, clearBundleCache } from './bundleCache'
import { resetSession, sessionEnded, setCsrfToken, setSessionEndedHandler } from './session'

const TLP = { type: 'bundle', id: 'bundle--tlp', objects: [{ name: 'SECRET-IOC' }] }
const B2 = { type: 'bundle', id: 'bundle--2', objects: [{ name: 'OTHER' }] }

function resp(status: number, etag?: string, json: unknown = TLP) {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: 'x',
    headers: new Headers(etag !== undefined ? { etag } : {}),
    text: () => Promise.resolve(''),
    json: () => Promise.resolve(json),
  }
}
const never = () => new Promise<never>(() => {})

describe('the session end drops the cached bundle (#1064)', () => {
  beforeEach(() => {
    window.history.pushState({}, '', '/')
    setSessionEndedHandler(() => {})
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    clearBundleCache()
    resetSession()
    window.history.pushState({}, '', '/')
  })

  // S2a: 304 arrives after sign-out, its retry gets 401 (session dead).
  it('S2a 304 after sign-out, retry 401 -> rejects, nothing cached', async () => {
    let release!: (r: unknown) => void
    const held = new Promise((r) => { release = r })
    let n = 0
    vi.stubGlobal('fetch', vi.fn((url: string) => {
      if (url.includes('/auth/logout')) return Promise.resolve(resp(200))
      n++
      if (n === 1) return Promise.resolve(resp(200, '"e1"'))
      if (n === 2) return held
      return Promise.resolve(resp(401))
    }))
    await fetchBundle('j1')
    const inFlight = fetchBundle('j1')
    await signOut()
    release(resp(304))
    const err = await inFlight.catch((e: unknown) => e)
    expect(String((err as Error).message)).toMatch(/^401/)
    expect(cachedBundle('j1')).toBeNull()
  })

  // S2b: 304 after sign-out, logout POST fails (server session may live), retry 200.
  it('S2b 304 after failed logout, retry 200 -> bundle returned, NOT cached', async () => {
    let release!: (r: unknown) => void
    const held = new Promise((r) => { release = r })
    let n = 0
    const inms: Array<string | null> = []
    vi.stubGlobal('fetch', vi.fn((url: string, init?: RequestInit) => {
      if (url.includes('/auth/logout')) return Promise.reject(new TypeError('network down'))
      n++
      inms.push(new Headers(init?.headers).get('If-None-Match'))
      if (n === 1) return Promise.resolve(resp(200, '"e1"'))
      if (n === 2) return held
      return Promise.resolve(resp(200, '"e2"', B2))
    }))
    await fetchBundle('j1')
    const inFlight = fetchBundle('j1')
    await signOut().catch(() => {})
    release(resp(304))
    const got = await inFlight
    expect(got).toBe(B2)
    expect(inms).toEqual([null, '"e1"', null])
    expect(cachedBundle('j1')).toBeNull()
  })

  // S-hang: logout POST never settles; is the TLP:RED entry dropped at sign-out start?
  it('S-hang a pending logout POST drops the entry at once', async () => {
    vi.stubGlobal('fetch', vi.fn((url: string) => {
      if (url.includes('/auth/logout')) return never()
      return Promise.resolve(resp(200, '"e1"'))
    }))
    await fetchBundle('j1')
    expect(cachedBundle('j1')).not.toBeNull()
    void signOut()
    await new Promise((r) => setTimeout(r, 0))
    expect(cachedBundle('j1')).toBeNull()
  })

  // S-two-jobs: concurrent fetches for j1 (revalidation) and j2 (first) across sign-out.
  it('two jobs across sign-out: both late answers leave nothing cached', async () => {
    let releaseJ1!: (r: unknown) => void
    let releaseJ2!: (r: unknown) => void
    const h1 = new Promise((r) => { releaseJ1 = r })
    const h2 = new Promise((r) => { releaseJ2 = r })
    let j1n = 0
    vi.stubGlobal('fetch', vi.fn((url: string) => {
      if (url.includes('/auth/logout')) return Promise.resolve(resp(200))
      if (url.includes('/jobs/j2')) return h2
      j1n++
      if (j1n === 1) return Promise.resolve(resp(200, '"e1"'))
      if (j1n === 2) return h1
      return Promise.resolve(resp(401))
    }))
    await fetchBundle('j1')
    const x = fetchBundle('j1')
    const y = fetchBundle('j2')
    await signOut()
    releaseJ1(resp(304))
    releaseJ2(resp(200, '"e2"', B2))
    const [xe, ye] = await Promise.allSettled([x, y])
    expect(xe.status).toBe('rejected')
    expect(ye.status).toBe('fulfilled')
    expect(cachedBundle('j1')).toBeNull()
    expect(cachedBundle('j2')).toBeNull()
  })

  // Two concurrent revalidations of j1: both 304 after sign-out; retries 401 then 200.
  it('two 304s after sign-out: the second retry 200 is not cached', async () => {
    let r1!: (r: unknown) => void
    let r2!: (r: unknown) => void
    const h1 = new Promise((r) => { r1 = r })
    const h2 = new Promise((r) => { r2 = r })
    let n = 0
    vi.stubGlobal('fetch', vi.fn((url: string, init?: RequestInit) => {
      if (url.includes('/auth/logout')) return Promise.resolve(resp(200))
      n++
      if (n === 1) return Promise.resolve(resp(200, '"e1"'))
      if (n === 2) return h1
      if (n === 3) return h2
      const inm = new Headers(init?.headers).get('If-None-Match')
      return Promise.resolve(inm ? resp(304) : resp(200, '"e2"', B2))
    }))
    await fetchBundle('j1')
    const x = fetchBundle('j1')
    const y = fetchBundle('j1')
    await signOut()
    r1(resp(304))
    r2(resp(304))
    await Promise.allSettled([x, y])
    expect(cachedBundle('j1')).toBeNull()
  })

  // sessionEnded() returns early when `redirecting` is already set,
  // WITHOUT clearing the cache. A 200 after the first session end is then kept.
  it('a second sessionEnded() while redirecting still clears the entry', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(resp(200, '"e1"'))))
    sessionEnded()                       // session end #1: clears, sets redirecting
    await fetchBundle('j1')              // a 200 arrives (server still accepts the cookie)
    expect(cachedBundle('j1')).not.toBeNull()
    sessionEnded()                       // a 401 on another request: early return
    expect(cachedBundle('j1')).toBeNull()
  })

  // sessionEnded() returns early on /login without clearing.
  it('sessionEnded() on /login clears the entry', async () => {
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(resp(200, '"e1"'))))
    await fetchBundle('j1')
    expect(cachedBundle('j1')).not.toBeNull()
    window.history.pushState({}, '', '/login')   // e.g. Back to the login entry, no sign-out
    sessionEnded()
    expect(cachedBundle('j1')).toBeNull()
  })

  // Consequence: user A's entry survives on /login; B signs in (same tab) and
  // revalidates: is the If-None-Match (A's tag) sent?
  it('after /login and a new sign-in in the same tab, B sends no If-None-Match', async () => {
    const inms: Array<string | null> = []
    vi.stubGlobal('fetch', vi.fn((_url: string, init?: RequestInit) => {
      inms.push(new Headers(init?.headers).get('If-None-Match'))
      return Promise.resolve(inms.length === 1 ? resp(200, '"e1"') : resp(304))
    }))
    await fetchBundle('j1')
    window.history.pushState({}, '', '/login')
    sessionEnded()
    setCsrfToken('token-of-user-B')      // B signs in, no reload
    await fetchBundle('j1').catch(() => {})
    expect(inms[1]).toBeNull()
  })
})
