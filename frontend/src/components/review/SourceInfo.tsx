// The source of the report (#978): who published it, where it was read, and the reliability
// the analyst gives it.  It is folded under the report; the bundle's Report states these values
// (external_references, x_opencti_reliability).  A save makes the stored bundle outdated, as a
// review decision does, until the report is finalized again.

import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { fetchSourceInfo, setSourceInfo } from '../../api/client'
import type { Reliability } from '../../types'
import { useReadOnly } from './readOnly'

// OpenCTI's labels, as the Report carries them.
const RELIABILITY: [Reliability, string][] = [
  ['A', 'A - Completely reliable'],
  ['B', 'B - Usually reliable'],
  ['C', 'C - Fairly reliable'],
  ['D', 'D - Not usually reliable'],
  ['E', 'E - Unreliable'],
  ['F', 'F - Reliability cannot be judged'],
]

/** The server's reason for a refused value: its validation message, or the error text as it is. */
function serverMessage(error: unknown): string {
  const text = error instanceof Error ? error.message : String(error)
  const body = text.replace(/^\d{3}:\s*/, '')
  try {
    const detail = (JSON.parse(body) as { detail?: unknown }).detail
    if (typeof detail === 'string') return detail
    if (Array.isArray(detail)) return detail.map((d: { msg?: string }) => d.msg ?? '').join('; ')
  } catch {
    // not JSON: the text is the message
  }
  return text
}

interface Props {
  jobId: string
  /** Called after a save, as after a review decision: the bundle needs a finalize. */
  onSaved?: () => void
}

export default function SourceInfo({ jobId, onSaved }: Props) {
  const readOnly = useReadOnly()
  const qc = useQueryClient()
  const source = useQuery({ queryKey: ['source-info', jobId], queryFn: () => fetchSourceInfo(jobId) })
  const [publisher, setPublisher] = useState('')
  const [url, setUrl] = useState('')
  const [reliability, setReliability] = useState('')

  // The fields show the stored source; a new answer from the server replaces what was typed.
  useEffect(() => {
    if (!source.data) return
    setPublisher(source.data.publisher ?? '')
    setUrl(source.data.url ?? '')
    setReliability(source.data.reliability ?? '')
  }, [source.data])

  const save = useMutation({
    mutationFn: () => setSourceInfo(jobId, {
      publisher: publisher.trim() || null,
      url: url.trim() || null,
      reliability: (reliability || null) as Reliability | null,
    }),
    onSuccess: (data) => {
      qc.setQueryData(['source-info', jobId], data)
      qc.invalidateQueries({ queryKey: ['job', jobId] })
      qc.invalidateQueries({ queryKey: ['jobs'] })
      qc.invalidateQueries({ queryKey: ['bundle', jobId] })
      qc.invalidateQueries({ queryKey: ['bundle-ledger', jobId] })
      qc.invalidateQueries({ queryKey: ['bundleMeta', jobId] })
      onSaved?.()
    },
  })

  const stored = source.data
  // Until the answer comes, the summary says so: "not set" would read as a fact.
  const summary = source.isError ? 'unavailable' : !stored ? 'loading' : (stored.publisher || stored.url || 'not set')
  const reliabilityText = stored ? (stored.reliability ?? 'not set') : '...'
  return (
    <details className="run-details source-info">
      <summary><strong>Source</strong> — {summary}, reliability {reliabilityText}</summary>
      <form className="source-info-body" onSubmit={e => { e.preventDefault(); if (!readOnly) save.mutate() }}>
        <label className="field">
          <span>Publisher</span>
          <input value={publisher} onChange={e => setPublisher(e.target.value)} maxLength={200}
                 readOnly={readOnly} />
        </label>
        <label className="field">
          <span>Address</span>
          <input value={url} onChange={e => setUrl(e.target.value)} maxLength={2048} readOnly={readOnly}
                 spellCheck={false} />
        </label>
        <label className="field">
          <span>Reliability</span>
          <select value={reliability} onChange={e => setReliability(e.target.value)} disabled={readOnly}>
            <option value="">Not set</option>
            {RELIABILITY.map(([letter, label]) => <option key={letter} value={letter}>{label}</option>)}
          </select>
        </label>
        {save.isError && <p className="error" role="alert">{serverMessage(save.error)}</p>}
        {!readOnly && (
          <button type="submit" className="btn-primary" disabled={save.isPending}>Save</button>
        )}
      </form>
    </details>
  )
}
