// #1064: the bundle the page holds in memory (src/api/bundleCache.ts) goes with the
// session.  sessionEnded() (a 401) drops it; an explicit sign-out (auth.ts signOut,
// which Layout.tsx follows with an SPA navigation, no reload) must drop it too, or
// a TLP:RED bundle outlives the session and the next fetch revalidates a stale entry.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchBundle } from './client'
import { signOut } from './auth'
import { cachedBundle, clearBundleCache } from './bundleCache'
import { resetSession } from './session'

describe('explicit sign-out drops the cached bundle (#1064)', () => {
  beforeEach(() => {
    window.history.pushState({}, '', '/')
  })

  afterEach(() => {
    vi.unstubAllGlobals()
    clearBundleCache()
    resetSession()
  })

  const BUNDLE = { type: 'bundle', id: 'bundle--1', objects: [] }

  // Answers the logout POST and every bundle GET; records each bundle call's
  // If-None-Match so a test can see whether a stale entry was revalidated.
  function serve() {
    const inm: Array<string | null> = []
    vi.stubGlobal('fetch', vi.fn((input: unknown, init?: RequestInit) => {
      const url = String(input)
      if (url.includes('/auth/logout')) {
        return Promise.resolve({
          ok: true, status: 200, statusText: 'OK', headers: new Headers(),
          json: () => Promise.resolve({ signed_out: true }),
          text: () => Promise.resolve('{"signed_out":true}'),
        })
      }
      inm.push(new Headers(init?.headers).get('If-None-Match'))
      return Promise.resolve({
        ok: true, status: 200, statusText: 'OK', headers: new Headers({ etag: '"e1"' }),
        json: () => Promise.resolve(BUNDLE), text: () => Promise.resolve(''),
      })
    }))
    return inm
  }

  it('the cache holds the bundle after the first fetch', async () => {
    serve()
    await fetchBundle('j1')
    expect(cachedBundle('j1')).not.toBeNull()
  })

  it('an explicit sign-out drops the entry', async () => {
    serve()
    await fetchBundle('j1')
    expect(cachedBundle('j1')).not.toBeNull()
    await signOut()
    // The session is over: a TLP:RED bundle must not stay in memory.
    expect(cachedBundle('j1')).toBeNull()
  })

  it('after a sign-out the next fetch sends no If-None-Match', async () => {
    const inm = serve()
    await fetchBundle('j1')   // call 0: no cache yet -> no If-None-Match
    await signOut()
    await fetchBundle('j1')   // call 1: must be fresh (no INM) if the cache was dropped
    expect(inm[0]).toBeNull()
    expect(inm[1]).toBeNull()
  })
})
