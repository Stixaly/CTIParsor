import { useState } from 'react'
import { RotateCcw, Loader2 } from 'lucide-react'
import { rerunJob } from '../../api/client'
import type { RerunRequest, RerunResult } from '../../types'
import { useReadOnly } from './readOnly'

interface Props {
  jobId: string
  open: boolean
  onClose: () => void
  /** Called with the 202 answer: the parent navigates to the child job. */
  onRerun: (result: RerunResult) => void
}

/** The "Relancer" dialog (#690): re-run this report as a child job.  The label,
 *  the explicit inherit_decisions (off by default — never silent) and an
 *  optional run_config_overrides JSON object (validated server-side against the
 *  allow-list; a rejected key is a 400 naming it).  A reader sees no button. */
export default function RerunButton({ jobId, open, onClose, onRerun }: Props) {
  const readOnly = useReadOnly()
  const [label, setLabel] = useState('')
  const [inherit, setInherit] = useState(false)
  const [overridesText, setOverridesText] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  if (readOnly || !open) return null

  const submit = async () => {
    setError(null)
    let overrides: RerunRequest['run_config_overrides']
    if (overridesText.trim()) {
      try {
        overrides = JSON.parse(overridesText) as RerunRequest['run_config_overrides']
      } catch {
        setError('run_config_overrides is not valid JSON — an object like {"GLINER_THRESHOLD": 0.5}')
        return
      }
      if (overrides === null || typeof overrides !== 'object' || Array.isArray(overrides)) {
        setError('run_config_overrides must be a JSON object of variable names to values')
        return
      }
    }
    setBusy(true)
    try {
      const body: RerunRequest = {}
      if (label.trim()) body.run_label = label.trim()
      if (overrides) body.run_config_overrides = overrides
      if (inherit) body.inherit_decisions = true
      onRerun(await rerunJob(jobId, body))
      onClose()
    } catch (err) {
      // A 400 names the rejected override keys in detail.rejected_keys.
      const detail = (err as Error)?.message ?? ''
      setError(detail.startsWith('400:') ? detail.slice(4) : `The rerun was refused: ${detail}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="modal-backdrop" role="dialog" aria-label="Relancer l'analyse">
      <div className="modal">
        <h2>Relancer l'analyse</h2>
        <p className="muted">
          Crée un nouveau job à partir des mêmes sources ; le rapport d'origine reste consultable.
        </p>
        <label className="field">
          <span>Libellé du run (optionnel)</span>
          <input value={label} onChange={e => setLabel(e.target.value)} placeholder="rerun-1"
                 maxLength={200} />
        </label>
        <label className="field checkbox">
          <input type="checkbox" checked={inherit} onChange={e => setInherit(e.target.checked)} />
          <span>Reprendre les décisions de revue du rapport d'origine (héritées, jamais silencieuses)</span>
        </label>
        <label className="field">
          <span>run_config_overrides (JSON optionnel, liste blanche côté serveur)</span>
          <textarea value={overridesText} onChange={e => setOverridesText(e.target.value)} rows={3}
                    placeholder='{"GLINER_THRESHOLD": 0.5}' spellCheck={false} />
        </label>
        {error && <p className="error" role="alert">{error}</p>}
        <div className="modal-actions">
          <button className="btn-ghost" onClick={onClose} disabled={busy}>Annuler</button>
          <button className="btn-primary" onClick={submit} disabled={busy}>
            {busy ? <Loader2 size={14} className="spin" /> : <RotateCcw size={14} />}
            Relancer
          </button>
        </div>
      </div>
    </div>
  )
}
