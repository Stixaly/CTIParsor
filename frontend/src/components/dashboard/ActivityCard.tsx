import { Loader2, AlertTriangle, Ban, X } from 'lucide-react'
import { useSSE } from '../../hooks/useSSE'
import type { Job, JobPriority } from '../../types'
import { stageOrder } from '../../types'

const MONO = "'JetBrains Mono', ui-monospace, monospace"

function ProgressRail({ jobId }: { jobId: string }) {
  const { latestStage } = useSSE(jobId)
  // "1f" is placed after Ingestion, not NaN (#882).
  const stage = stageOrder(latestStage?.stage ?? 0)
  const pct = Math.min(100, Math.max(6, (stage / 5) * 100))

  return (
    <div style={{ height: 3, borderRadius: 2, background: 'var(--rule-soft)', overflow: 'hidden' }}>
      <div
        style={{
          height: '100%',
          width: pct + '%',
          background: 'var(--accent)',
          borderRadius: 2,
          transition: 'width 240ms ease',
        }}
      />
    </div>
  )
}

interface Props {
  job: Job
  relTime: (iso: string) => string
  onViewProgress: () => void
  /** Without it the card has no remove button (a reader cannot delete). */
  onDelete?: () => void
  /** Stop a queued or processing run (#1150).  Without it there is no Cancel
   *  button (a reader cannot cancel); the card offers one only while the job
   *  is still queued or processing. */
  onCancel?: () => void
  /** Run a cancelled report again (#1150): POST /api/jobs/{id}/rerun creates a
   *  child job from the kept source.  Without it the cancelled card has no
   *  "Run again" button. */
  onRerun?: () => void
  /** Change the place of a report that waits (#683).  Without it the card shows
   *  the priority of a report only when it is not the normal one. */
  onPriority?: (priority: JobPriority) => void
  /** True while a writer request for this job (delete, cancel, rerun, priority) is in
   *  flight (#1240): Remove / Cancel / Run again are disabled, so a double
   *  click cannot send a second request. */
  busy?: boolean
}

/** The small action buttons of the card's bottom row (Cancel, Run again). */
const ghostBtn: React.CSSProperties = {
  padding: '2px 9px',
  fontSize: 11,
  borderRadius: 6,
  border: '1px solid var(--rule)',
  background: 'none',
  color: 'var(--ink-2)',
  cursor: 'pointer',
  flexShrink: 0,
}

export default function ActivityCard({ job, relTime, onViewProgress, onDelete, onCancel, onRerun, onPriority, busy = false }: Props) {
  const isFailed = job.status === 'failed'
  const isCancelled = job.status === 'cancelled'
  // The run can still be stopped: queued or processing, and the page gave a handler.
  const cancellable = onCancel !== undefined && (job.status === 'queued' || job.status === 'processing')
  const waiting = job.status === 'queued'
  const priority = job.priority ?? 'normal'
  // A finished run (failed or cancelled) has no rail to follow anymore.
  const showRail = !isFailed && !isCancelled

  return (
    <div
      style={{
        background: isFailed ? 'color-mix(in oklab, var(--no) 4%, var(--bg-elev))' : 'var(--bg-elev)',
        border: '1px solid ' + (isFailed ? 'color-mix(in oklab, var(--no) 35%, var(--rule))' : 'var(--rule)'),
        borderRadius: 10,
        padding: '10px 12px',
        display: 'flex',
        flexDirection: 'column',
        gap: 6,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
        {isFailed ? (
          <AlertTriangle size={14} style={{ color: 'var(--no)', flexShrink: 0 }} />
        ) : isCancelled ? (
          <Ban size={14} style={{ color: 'var(--ink-3)', flexShrink: 0 }} aria-label="Cancelled" />
        ) : (
          <Loader2 size={14} className="animate-spin" style={{ color: 'var(--accent)', flexShrink: 0 }} />
        )}
        <span
          style={{
            flex: 1,
            overflow: 'hidden',
            textOverflow: 'ellipsis',
            whiteSpace: 'nowrap',
            fontSize: 12.5,
            fontWeight: 600,
            color: 'var(--ink)',
          }}
        >
          {job.original_filename}
        </span>
        {onDelete && (
          <button
            title="Remove job"
            aria-label="Remove job"
            onClick={onDelete}
            disabled={busy}
            style={{
              background: 'none',
              border: 'none',
              padding: 3,
              cursor: busy ? 'progress' : 'pointer',
              color: 'var(--ink-4)',
              opacity: busy ? 0.5 : 1,
              display: 'flex',
              flexShrink: 0,
            }}
          >
            <X size={12} />
          </button>
        )}
      </div>

      {showRail && <ProgressRail jobId={job.id} />}

      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        {isFailed ? (
          <span style={{ fontSize: 11.5, color: 'var(--ink-3)' }}>
            Pipeline failed · {relTime(job.updated_at)}
          </span>
        ) : isCancelled ? (
          <>
            <span style={{ fontSize: 11.5, color: 'var(--ink-3)' }}>
              Cancelled · {relTime(job.updated_at)}
            </span>
            {onRerun && (
              <button
                onClick={onRerun}
                disabled={busy}
                title="Run the report again as a new job — the source document is kept"
                aria-label={`Run ${job.original_filename} again`}
                style={{ ...ghostBtn, cursor: busy ? 'progress' : 'pointer', opacity: busy ? 0.6 : 1 }}
              >
                Run again
              </button>
            )}
          </>
        ) : (
          <>
            <button
              onClick={onViewProgress}
              style={{
                background: 'none',
                border: 'none',
                padding: 0,
                cursor: 'pointer',
                fontSize: 11,
                color: 'var(--accent)',
                textAlign: 'left',
                textDecoration: 'underline',
              }}
            >
              View progress →
            </button>
            {waiting && onPriority ? (
              <label style={{ fontSize: 11, color: 'var(--ink-3)' }}>
                Priority{' '}
                <select
                  value={priority}
                  disabled={busy}
                  aria-label={`Priority of ${job.original_filename}`}
                  title="A high report overtakes the ones that have not waited long; it never stops a running one"
                  onChange={e => onPriority(e.target.value as JobPriority)}
                  style={{ ...ghostBtn, padding: '1px 4px' }}
                >
                  <option value="low">Low</option>
                  <option value="normal">Normal</option>
                  <option value="high">High</option>
                </select>
              </label>
            ) : waiting && priority !== 'normal' && (
              <span style={{ fontSize: 11, color: 'var(--ink-3)' }}>{priority === 'high' ? 'High' : 'Low'} priority</span>
            )}
            {cancellable && (
              <button
                onClick={onCancel}
                disabled={busy}
                title="Stop this run — the source document is kept"
                aria-label={`Cancel ${job.original_filename}`}
                style={{ ...ghostBtn, cursor: busy ? 'progress' : 'pointer', opacity: busy ? 0.6 : 1 }}
              >
                Cancel
              </button>
            )}
          </>
        )}

        <div style={{ flex: 1 }} />

        {job.tlp_level && (
          <span
            style={{
              fontFamily: MONO,
              fontSize: 10,
              color: 'var(--ink-4)',
              border: '1px solid var(--rule-soft)',
              borderRadius: 4,
              padding: '1px 5px',
              whiteSpace: 'nowrap',
            }}
          >
            {`TLP:${job.tlp_level}`}
          </span>
        )}
      </div>
    </div>
  )
}
