// #1064 (bug hunt, round 3): the 304-retry path of fetchBundle and a 200 without an
// ETag.  The retry caches its answer only under the epoch read before the first
// request, so a session end during the call keeps the bundle out of memory; a
// missing ETag drops only that job's entry and is not a session end.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchBundle } from './client'
import { signOut } from './auth'
import { cachedBundle, clearBundleCache } from './bundleCache'
import { resetSession, setSessionEndedHandler } from './session'

const BUNDLE = { type: 'bundle', id: 'bundle--1', objects: [] }
const BUNDLE2 = { type: 'bundle', id: 'bundle--2', objects: [] }

function response(status: number, etag?: string, json: unknown = BUNDLE) {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: 'x',
    headers: new Headers(etag !== undefined ? { etag } : {}),
    text: () => Promise.resolve(''),
    json: () => Promise.resolve(json),
  }
}

describe('the 304 retry and a 200 without an ETag (#1064)', () => {
  beforeEach(() => {
    window.history.pushState({}, '', '/')
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    clearBundleCache()
    resetSession()
  })

  // A 304 received after a session end re-runs the call; the retry's 200 reaches the
  // caller but is not cached, like the late 200 of bundleCacheSession.test.ts S1.
  it('a 304 retry after a sign-out does not cache its answer', async () => {
    let releaseInm!: (r: unknown) => void
    const inmAnswer = new Promise((resolve) => { releaseInm = resolve })
    let n = 0
    vi.stubGlobal('fetch', vi.fn((url: string) => {
      if (url.includes('/auth/logout')) return Promise.resolve(response(200))
      n++
      if (n === 1) return Promise.resolve(response(200, '"e1"', BUNDLE))   // seed: cache (j1,"e1")
      if (n === 2) return inmAnswer                                         // revalidation, held open
      return Promise.resolve(response(200, '"e2"', BUNDLE2))                // the retry, after sign-out
    }))
    setSessionEndedHandler(() => {})

    await fetchBundle('j1')                       // seed the cache
    expect(cachedBundle('j1')).not.toBeNull()
    const inFlight = fetchBundle('j1')            // sends If-None-Match "e1", held open
    await signOut()                               // session end: clearBundleCache() bumps the epoch
    releaseInm(response(304))                     // the 304 arrives AFTER the session end
    await inFlight                                // retry path -> 200 "e2" -> serveFreshBundle

    // The session is over: the bundle must not be in memory.
    expect(cachedBundle('j1')).toBeNull()
  })

  // A missing ETag is not a session end: it drops that job's entry only.
  it('a 200 without an ETag for job B keeps job A\'s entry', async () => {
    vi.stubGlobal('fetch', vi.fn((url: string) => {
      if (url.includes('/jobs/j1')) return Promise.resolve(response(200, '"e1"', BUNDLE))
      return Promise.resolve(response(200))       // j2: 200, no ETag
    }))

    await fetchBundle('j1')
    expect(cachedBundle('j1')).not.toBeNull()
    await fetchBundle('j2')
    expect(cachedBundle('j2')).toBeNull()
    expect(cachedBundle('j1')).not.toBeNull()
  })

  // Two concurrent fetches for the same job, both answered 304, both get the
  // cached object and the entry survives.
  it('concurrent fetches for one job both return the cached bundle on 304', async () => {
    vi.stubGlobal('fetch', vi.fn((url: string, init?: RequestInit) => {
      const inm = new Headers(init?.headers).get('If-None-Match')
      if (inm === null) return Promise.resolve(response(200, '"e1"', BUNDLE))  // first fetch
      return Promise.resolve(response(304))                                    // revalidations
    }))

    await fetchBundle('j1')                       // seed
    const [a, b] = await Promise.all([fetchBundle('j1'), fetchBundle('j1')])
    expect(a).toBe(BUNDLE)
    expect(b).toBe(BUNDLE)
    expect(cachedBundle('j1')).not.toBeNull()
  })

  // An error on the 304 retry throws and leaves no entry behind.
  it('an error on the 304 retry throws and leaves no entry', async () => {
    let releaseInm!: (r: unknown) => void
    const inmAnswer = new Promise((resolve) => { releaseInm = resolve })
    let n = 0
    vi.stubGlobal('fetch', vi.fn((url: string) => {
      if (url.includes('/auth/logout')) return Promise.resolve(response(200))
      n++
      if (n === 1) return Promise.resolve(response(200, '"e1"', BUNDLE))
      if (n === 2) return inmAnswer
      return Promise.resolve(response(500))       // the retry fails
    }))
    setSessionEndedHandler(() => {})

    await fetchBundle('j1')
    const inFlight = fetchBundle('j1')
    await signOut()
    releaseInm(response(304))
    await expect(inFlight).rejects.toThrow(/^500:/)
    expect(cachedBundle('j1')).toBeNull()
  })
})
