// Search across all reports (route /search, ADR-0115 #688): one input, debounced,
// then the pages of GET /api/search walked through their X-Next-Cursor. Each hit
// lists where it matched, with the server's excerpts — rendered as text, never as
// HTML: a snippet is plain text and may contain markup-looking characters (#688).

import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { useInfiniteQuery } from '@tanstack/react-query'
import { Loader2, Search as SearchIcon, FileText } from 'lucide-react'
import { errorDetail, searchReports } from '../api/client'
import type { SearchHit, SearchMatch } from '../types'

const PAGE_SIZE = 20
const DEBOUNCE_MS = 300

const MONO = "'JetBrains Mono', ui-monospace, monospace"

/** Where one match sits, as a short label: "entity · value", "report · report_text". */
const matchLabel = (m: SearchMatch) => `${m.source} · ${m.field}`

function MatchRow({ m }: { m: SearchMatch }) {
  return (
    <div style={{ padding: '6px 0', borderTop: '1px solid var(--rule-soft)' }}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'baseline', fontSize: 11.5 }}>
        <span style={{ fontFamily: MONO, color: 'var(--ink-3)' }}>{matchLabel(m)}</span>
        {m.match === 'exact_ioc' && (
          <span style={{
            fontSize: 10, fontWeight: 600, color: 'var(--ok)',
            border: '1px solid var(--ok)', borderRadius: 4, padding: '0 5px',
          }}>
            exact IoC
          </span>
        )}
        {m.value && (
          <span style={{ fontFamily: MONO, fontSize: 11.5, color: 'var(--accent)', overflowWrap: 'anywhere' }}>
            {m.value}
          </span>
        )}
        {m.entity_type && <span style={{ fontSize: 11, color: 'var(--ink-4)' }}>{m.entity_type}</span>}
      </div>
      {/* Plain text: React escapes it, the snippet is never rendered as HTML. */}
      <div style={{
        fontFamily: MONO, fontSize: 11.5, color: 'var(--ink-2)', marginTop: 3,
        whiteSpace: 'pre-wrap', overflowWrap: 'anywhere',
      }}>
        {m.snippet}
      </div>
    </div>
  )
}

function HitCard({ hit }: { hit: SearchHit }) {
  return (
    <div style={{
      border: '1px solid var(--rule)', borderRadius: 8, padding: '10px 14px', marginBottom: 10,
      background: 'var(--bg-elev)',
    }}>
      <div style={{ display: 'flex', gap: 10, alignItems: 'baseline' }}>
        <FileText size={14} style={{ flexShrink: 0, color: 'var(--ink-3)' }} />
        <Link
          to={`/review/${encodeURIComponent(hit.job_id)}`}
          style={{ fontWeight: 600, fontSize: 13.5, color: 'var(--accent)', textDecoration: 'none' }}
        >
          {hit.filename}
        </Link>
        <span style={{ fontSize: 11, color: 'var(--ink-4)' }}>{hit.status}</span>
        <span style={{ fontSize: 11, color: 'var(--ink-4)', marginLeft: 'auto' }}>
          {new Date(hit.created_at).toLocaleString()}
        </span>
      </div>
      {hit.matches.map((m, i) => <MatchRow key={i} m={m} />)}
    </div>
  )
}

export default function Search() {
  const [input, setInput] = useState('')
  const [query, setQuery] = useState('')

  // Debounce the input; a new query restarts from the first page.
  useEffect(() => {
    const t = setTimeout(() => setQuery(input.trim()), DEBOUNCE_MS)
    return () => clearTimeout(t)
  }, [input])

  const result = useInfiniteQuery({
    queryKey: ['search', query],
    queryFn: ({ pageParam }) => searchReports(query, PAGE_SIZE, pageParam),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: last => last.nextCursor ?? undefined,
    enabled: query.length > 0,
  })

  const hits = result.data?.pages.flatMap(p => p.hits) ?? []

  return (
    <div style={{ maxWidth: 860, margin: '0 auto', padding: '24px 20px' }}>
      <h1 style={{ fontSize: 20, fontWeight: 650, margin: '0 0 4px' }}>Search</h1>
      <p style={{ fontSize: 12.5, color: 'var(--ink-3)', margin: '0 0 16px' }}>
        Across every report: an IoC, defanged or not (<code>evil[.]com</code> finds <code>evil.com</code>), or words of the text.
      </p>

      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 16 }}>
        <SearchIcon size={16} style={{ color: 'var(--ink-3)', flexShrink: 0 }} />
        <input
          type="search"
          value={input}
          onChange={e => setInput(e.target.value)}
          placeholder="IoC or words…"
          aria-label="Search query"
          style={{
            flex: 1, fontSize: 14, padding: '8px 12px', borderRadius: 8,
            border: '1px solid var(--rule)', background: 'var(--bg-elev)', color: 'var(--ink)',
          }}
        />
        {result.isFetching && <Loader2 size={16} className="spin" style={{ color: 'var(--ink-3)' }} />}
      </div>

      {result.isError && (
        <div style={{ color: 'var(--warn)', fontSize: 13, marginBottom: 12 }}>{errorDetail(result.error)}</div>
      )}

      {query.length > 0 && !result.isPending && !result.isError && hits.length === 0 && (
        <p style={{ color: 'var(--ink-3)', fontSize: 13 }}>No report matches “{query}”.</p>
      )}

      {hits.map(hit => <HitCard key={hit.job_id} hit={hit} />)}

      {result.hasNextPage && (
        <button
          type="button"
          className="btn-ghost"
          onClick={() => void result.fetchNextPage()}
          disabled={result.isFetchingNextPage}
          style={{ marginTop: 4 }}
        >
          {result.isFetchingNextPage ? 'Loading…' : 'More results'}
        </button>
      )}
    </div>
  )
}
