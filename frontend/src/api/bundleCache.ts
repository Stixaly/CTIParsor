// The one bundle the page holds in memory (#1064, security review): the server
// answers the stored bundle `Cache-Control: no-store` — a bundle can be TLP:RED,
// so the browser keeps no copy on disk — and the web UI revalidates with
// If-None-Match itself.  This module is that copy: memory only, never
// localStorage or sessionStorage.  It is the form without attached files (#1405).
//
// ONE entry, on purpose: the graph shows one job at a time, and react-query
// already holds the same object while the page is open, so a second copy would
// add nothing.  client.ts (fetchBundle) reads and writes it; session.ts drops
// it when the session ends.  It imports nothing at runtime, so the import graph
// stays acyclic: client.ts imports session.ts, which must not import client.ts.
//
// The epoch (#1064, security review round 2): clearBundleCache() bumps it, so a
// fetch that read bundleEpoch() before a session end and answers after it knows
// its response crossed the end — cacheBundle stores it only while that epoch is
// still the current one.  A late 200 reaches its caller but never the cache.

import type { StixBundle } from '../types'

interface CacheEntry {
  jobId: string
  etag: string
  bundle: StixBundle
}

let entry: CacheEntry | null = null
// The session's generation: clearBundleCache() bumps it.  A fetch reads it before
// its request and hands it back to cacheBundle, which stores the answer only while
// it is still the current one (#1064, security review).
let epoch = 0

/** The entry the cache holds for *jobId*, or null when it holds none or another job's. */
export function cachedBundle(jobId: string): CacheEntry | null {
  return entry !== null && entry.jobId === jobId ? entry : null
}

/** The session's generation now.  A fetch reads it before its request; a session
 *  end (clearBundleCache) moves it on, marking every bundle answer in flight late. */
export function bundleEpoch(): number {
  return epoch
}

/** Hold *bundle* as the one entry, tagged *etag* for *jobId* — but only while
 *  *epoch* (the generation the caller read before its request) is still the
 *  current one: a response that crossed a session end is dropped, not cached. */
export function cacheBundle(jobId: string, etag: string, bundle: StixBundle, epoch: number): void {
  if (epoch !== bundleEpoch()) return
  entry = { jobId, etag, bundle }
}

/** Drop the entry when it holds *jobId*'s bundle; another job's entry stays. */
export function dropBundle(jobId: string): void {
  if (entry !== null && entry.jobId === jobId) entry = null
}

/** Drop the one entry and move the session's generation on — the session end calls
 *  it (session.ts).  Every bundle answer in flight is now late: cacheBundle refuses
 *  to store it (#1064, security review). */
export function clearBundleCache(): void {
  entry = null
  epoch += 1
}
