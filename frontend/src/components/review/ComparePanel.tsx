import { useEffect, useRef, useState } from 'react'
import { GitCompareArrows, Loader2, X } from 'lucide-react'
import { compareJobs, fetchJobs } from '../../api/client'
import type { Job, JobComparison, CompareDifference } from '../../types'

interface Props {
  /** Job A: the report this page shows. */
  jobId: string
  open: boolean
  onClose: () => void
}

const KIND_LABEL: Record<CompareDifference['kind'], string> = {
  added: 'ajouté (B seulement)',
  removed: 'supprimé (A seulement)',
  changed: 'modifié',
}

/** Render a diff value as text.  The values come from report content (untrusted
 *  text): React escapes what it renders, and nothing here is ever set as HTML. */
function valueText(v: unknown): string {
  if (v === null || v === undefined) return '—'
  return typeof v === 'string' ? v : JSON.stringify(v)
}

function DifferenceRow({ diff }: { diff: CompareDifference }) {
  return (
    <li className={`diff-row diff-${diff.kind}`}>
      <span className={`diff-kind diff-kind-${diff.kind}`}>{KIND_LABEL[diff.kind]}</span>
      <span className="diff-match">{valueText(diff.stix_type)} · {diff.match}</span>
      {diff.kind === 'changed' && diff.fields?.map(f => (
        <span className="diff-field" key={f.field}>
          <code>{f.field}</code> : <code>{valueText(f.a)}</code> → <code>{valueText(f.b)}</code>
        </span>
      ))}
    </li>
  )
}

/** The compare view (#687): pick another report, GET /api/jobs/{a}/compare/{b},
 *  and list the differences A → B as plain text.  The answer is JSON; every value
 *  is rendered through React's text escaping, never as markup. */
export default function ComparePanel({ jobId, open, onClose }: Props) {
  const [jobs, setJobs] = useState<Job[] | null>(null)
  const [other, setOther] = useState<string>('')
  const [result, setResult] = useState<JobComparison | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // The page keeps this component mounted while it is closed. Each opening, closing or
  // change of report starts a new generation: an answer asked for by an earlier one
  // writes nothing (#1537).
  const generation = useRef(0)

  useEffect(() => {
    const gen = ++generation.current
    if (!open) return
    setJobs(null)
    setResult(null)
    setError(null)
    setOther('')
    setBusy(false)
    fetchJobs().then(
      list => { if (gen === generation.current) setJobs(list.filter(j => j.id !== jobId)) },
      (err: Error) => {
        if (gen !== generation.current) return
        setJobs([])
        setError(`Impossible de charger la liste des rapports : ${err.message}`)
      },
    )
  }, [open, jobId])

  if (!open) return null

  const load = async () => {
    if (!other) return
    const gen = generation.current
    setBusy(true)
    setError(null)
    try {
      const comparison = await compareJobs(jobId, other)
      if (gen === generation.current) setResult(comparison)
    } catch (err) {
      if (gen !== generation.current) return
      setResult(null)
      setError((err as Error).message)
    } finally {
      if (gen === generation.current) setBusy(false)
    }
  }

  const s = result?.summary
  return (
    <div className="modal-backdrop" role="dialog" aria-label="Comparer deux analyses">
      <div className="modal compare-panel">
        <h2>
          Comparer deux analyses
          <button className="btn-ghost" onClick={onClose} aria-label="Fermer"><X size={14} /></button>
        </h2>
        <div className="compare-controls">
          <select value={other} onChange={e => setOther(e.target.value)} aria-label="Autre rapport (B)">
            <option value="">Choisir un rapport…</option>
            {(jobs ?? []).map(j => (
              <option key={j.id} value={j.id}>
                {j.original_filename} ({j.run_label ?? j.status})
              </option>
            ))}
          </select>
          <button className="btn-primary" onClick={load} disabled={!other || busy}>
            {busy ? <Loader2 size={14} className="spin" /> : <GitCompareArrows size={14} />}
            Comparer
          </button>
        </div>
        {error && <p className="error" role="alert">{error}</p>}
        {result && (
          <div className="compare-result">
            <p className="muted">
              {result.job_a.id === jobId ? 'A' : 'A'} → B : {s?.matched} appariés, {s?.added} ajoutés,
              {' '}{s?.removed} supprimés, {s?.changed} modifiés. Champs ignorés : {result.ignored_fields.join(', ')}.
            </p>
            {result.differences.length === 0
              ? <p>Aucune différence : même contenu sémantique.</p>
              : <ul className="diff-list">{result.differences.map((d, i) => <DifferenceRow key={i} diff={d} />)}</ul>}
          </div>
        )}
      </div>
    </div>
  )
}
