// Job board of the dashboard (route /dashboard): a row of stat tiles, then one
// kanban card per job in columns. The list is refetched every 3 seconds. The actions
// of a card are in components/dashboard/KanbanCard.tsx.

import { useState, useEffect, useCallback, useRef } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Plus, Loader2, AlertTriangle, RotateCw } from 'lucide-react'
import { fetchJobs, updateJobStatus, deleteJob, cancelJob, rerunJob, setJobPriority, errorDetail, BundleRefusedError, fetchLlmDiagnostic, fetchBundleStatus } from '../api/client'
import type { Job, JobPriority, JobStatus } from '../types'
import { JOB_STATUS_LABEL } from '../components/jobStatus'
import ProgressModal from '../components/ProgressModal'
import NewReportModal from '../components/NewReportModal'
import { useCanWrite } from '../context/AuthContext'
import { downloadBundle } from '../stix/downloadBundle'
import { splitDrop } from '../components/dropFiles'
import type { IgnoredFile } from '../components/dropFiles'
import { useInFlight } from '../hooks/useInFlight'
import KanbanCard from '../components/dashboard/KanbanCard'
import ActivityCard from '../components/dashboard/ActivityCard'
import { relTime } from '../components/dashboard/relTime'
import { LlmInstallBanner } from '../components/LlmBanner'

/** One entry of GET /api/jobs.  The server adds the delete verdict per entry
 *  (#1273): an admin may delete any report, an analyst only the one they imported
 *  (`may_delete`); absent on an older server, where the writer gate alone applies. */
type JobEntry = Job & { imported_by?: string | null; can_delete?: boolean }

/** May this user be offered Delete on this report?  `can_delete` is the server's
 *  own verdict; when it is absent (older server) a writer is still offered it. */
const mayDelete = (canImport: boolean, job: JobEntry): boolean =>
  canImport && job.can_delete !== false

// ── Design tokens (fonts as constants — avoids repeating the fallback stack) ──

const SERIF = "'Source Serif 4', Georgia, serif"
const MONO  = "'JetBrains Mono', ui-monospace, monospace"

// ── Column definitions ────────────────────────────────────────────────────────

const KANBAN_COLS: { id: JobStatus; label: string; accent: string }[] = [
  { id: 'for_review', label: JOB_STATUS_LABEL.for_review, accent: 'var(--warn)' },
  { id: 'reviewing',  label: JOB_STATUS_LABEL.reviewing,  accent: 'var(--accent)' },
  { id: 'completed',  label: JOB_STATUS_LABEL.completed,  accent: 'var(--ok)' },
]

/** "14:32" — when the list on screen was last fetched. */
const clockTime = (ms: number) =>
  new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })

// ── Helpers ───────────────────────────────────────────────────────────────────

/**
 * Average pipeline duration (created_at → updated_at) for completed jobs.
 * Returns null if no completed jobs have a positive, realistic duration.
 * Durations > 24 h are excluded (likely stale/paused, not actual run time).
 */
function computeAvgTurnaround(jobs: Job[]): string | null {
  const diffs = jobs
    .filter(j => j.status === 'completed')
    .map(j => (new Date(j.updated_at).getTime() - new Date(j.created_at).getTime()) / 60_000)
    .filter(m => m > 0 && m < 1440)
  if (!diffs.length) return null
  const avg = diffs.reduce((a, b) => a + b, 0) / diffs.length
  if (avg < 1)  return '< 1m'
  if (avg < 60) return `${Math.round(avg)}m`
  return `${(avg / 60).toFixed(1)}h`
}

// ── StatTile ──────────────────────────────────────────────────────────────────

function StatTile({ n, label, sub, tone, borderLeft }: {
  n: string | number
  label: string
  sub?: string
  tone?: string
  borderLeft?: boolean
}) {
  return (
    <div style={{
      flex: 1,
      display: 'flex', flexDirection: 'column',
      padding: '12px 18px',
      borderLeft: borderLeft ? '1px solid var(--rule-soft)' : undefined,
    }}>
      <div style={{
        fontFamily: SERIF, fontSize: 30, fontWeight: 600,
        lineHeight: 1, letterSpacing: '-0.01em',
        color: tone ?? 'var(--ink)',
      }}>
        {n}
      </div>
      <div style={{
        fontSize: 11, fontWeight: 500, color: 'var(--ink-3)', marginTop: 7,
      }}>
        {label}
      </div>
      {sub && (
        <div style={{ fontSize: 10, fontFamily: MONO, color: 'var(--ink-4)', marginTop: 2 }}>
          {sub}
        </div>
      )}
    </div>
  )
}

// ── Notice (a failure the page carries on through) ────────────────────────────

function Notice({ tone, children, actions }: {
  tone: string
  children: React.ReactNode
  actions?: React.ReactNode
}) {
  return (
    <div role="alert" style={{
      display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap',
      padding: '9px 12px', borderRadius: 10, fontSize: 12.5, color: 'var(--ink-2)',
      background: `color-mix(in oklab, ${tone} 8%, var(--bg-elev))`,
      border: `1px solid color-mix(in oklab, ${tone} 30%, var(--rule))`,
    }}>
      <AlertTriangle size={14} style={{ color: tone, flexShrink: 0 }} />
      <span style={{ flex: 1, minWidth: 220 }}>{children}</span>
      {actions && <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>{actions}</div>}
    </div>
  )
}

const noticeBtn: React.CSSProperties = { padding: '4px 10px', fontSize: 11.5 }

// ── Dashboard page ────────────────────────────────────────────────────────────

export default function Dashboard() {
  const navigate = useNavigate()
  // A reader cannot import (the server refuses it): no button, and a dropped file is ignored.
  // A reader opens every report read-only and deletes none (#707; docs/api-permissions.md).
  const canImport = useCanWrite()
  const qc = useQueryClient()

  // Local state.  Everything an ingestion needs — the source, the markings, the
  // file input — lives inside NewReportModal.  The Dashboard keeps only what it
  // owns: which job the progress modal follows, which card is selected, and the
  // page-level drag that opens the modal with a file already attached.
  const [activeJobId, setActiveJobId]       = useState<string | null>(null)
  const [activeFilename, setActiveFilename] = useState('')
  const [selectedId, setSelectedId]         = useState<string | null>(null)
  const [modalOpen, setModalOpen]           = useState(false)
  const [pendingFile, setPendingFile]       = useState<File | null>(null)
  const [pendingBundle, setPendingBundle]   = useState<File | null>(null)
  const [pendingIgnored, setPendingIgnored] = useState<IgnoredFile[]>([])
  const [pageDrag, setPageDrag]             = useState(false)
  // The report being moved to Reviewing before it opens, and the last failure.
  const [openingId, setOpeningId]           = useState<string | null>(null)
  const [openError, setOpenError]           = useState<{ job: Job; message: string } | null>(null)
  // A dropped file that could not be read (#876).
  const [dropError, setDropError]           = useState<string | null>(null)
  // Where the progress dialog sends the focus back when what opened it is gone.
  const newReportRef = useRef<HTMLButtonElement>(null)

  // ── Queries & mutations ──────────────────────────────────────────────────

  // A failed fetch must not read as "no reports": with `jobs = []` as the
  // only fallback, a server that did not answer showed zero counters and
  // "Nothing here" in every column.
  const {
    data, isLoading, isError, error, refetch, isFetching, dataUpdatedAt,
  } = useQuery({
    queryKey: ['jobs'],
    queryFn: fetchJobs,
    refetchInterval: 3000,
  })
  const jobs = (data ?? []) as JobEntry[]
  const loadFailed    = isError && data === undefined   // never loaded
  const refreshFailed = isError && data !== undefined   // showing an older list

  // The install-level LLM state (ADR-0112): drives the "no LLM configured" banner.
  // Refetched slowly — the diagnostic probes a local server at most once a minute.
  const { data: llmDiagnostic } = useQuery({
    queryKey: ['llmDiagnostic'],
    queryFn: fetchLlmDiagnostic,
    refetchInterval: 30_000,
    retry: false,
  })

  // The actions in flight, as "action:job": one job's action must not block another's (#1660).
  const inFlight = useInFlight()

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteJob(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['jobs'] }),
    onError:   () => alert('Could not delete job — check server logs'),
    onSettled: (_data, _error, id) => inFlight.end(`delete:${id}`),
  })

  // #1150: stopping a queued or processing run, and running a cancelled report
  // again (its source document was kept).  Both are writer actions; the cards
  // only get their handlers when the page may write.
  const cancelMutation = useMutation({
    mutationFn: (id: string) => cancelJob(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['jobs'] }),
    onError:   () => alert('Could not cancel the job — check server logs'),
    onSettled: (_data, _error, id) => inFlight.end(`cancel:${id}`),
  })
  const rerunMutation = useMutation({
    mutationFn: (id: string) => rerunJob(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['jobs'] }),
    onError:   () => alert('Could not run the report again — check server logs'),
    onSettled: (_data, _error, id) => inFlight.end(`rerun:${id}`),
  })

  const priorityMutation = useMutation({
    mutationFn: ({ id, priority }: { id: string; priority: JobPriority }) => setJobPriority(id, priority),
    onError:   err => alert(`Could not change the priority: ${errorDetail(err)}`),
    onSettled: (_data, _error, { id }) => {
      inFlight.end(`priority:${id}`)
      qc.invalidateQueries({ queryKey: ['jobs'] })
    },
  })

  // ── Handlers (existing logic, unchanged) ─────────────────────────────────

  const openModal = useCallback((file?: File | null, bundle?: File | null, ignored?: IgnoredFile[]) => {
    setPendingFile(file ?? null)
    setPendingBundle(bundle ?? null)
    setPendingIgnored(ignored ?? [])
    setModalOpen(true)
  }, [])

  // Closing always clears the pending files: without it, a file dropped once
  // would be re-attached by the modal's initial-file effect the next time it opens.
  const closeModal = useCallback(() => {
    setModalOpen(false)
    setPendingFile(null)
    setPendingBundle(null)
    setPendingIgnored([])
  }, [])

  // Escape clears the drag overlay.  The modal owns its own Escape handling,
  // so this one only unsticks the overlay.
  //
  // There is deliberately no ⌘N / Ctrl+N here.  Both are reserved by the
  // browser for "new window" and never reach the page, so preventDefault()
  // cannot claim them — the shortcut worked on no platform, while its badge
  // promised that it did.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setPageDrag(false)
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])

  const handlePageDragOver = (e: React.DragEvent) => {
    e.preventDefault()
    setPageDrag(true)
  }

  // relatedTarget is null only when the pointer leaves the window entirely.
  // Clearing on every child boundary makes the overlay flicker as the cursor
  // crosses cards on the way to the drop.
  const handlePageDragLeave = (e: React.DragEvent) => {
    e.preventDefault()
    if (e.relatedTarget === null) setPageDrag(false)
  }

  // A report and a STIX bundle dropped together open the modal with both (ADR-0090).
  // A .json that is not a bundle opens it too, so the modal can say the file was not used.
  // The files are taken before the first await: the drop's list is gone once the event returns.
  const handlePageDrop = (e: React.DragEvent) => {
    e.preventDefault()
    setPageDrag(false)
    if (!canImport) return
    const files = Array.from(e.dataTransfer.files ?? [])
    splitDrop(files).then(({ report, bundle, ignored }) => {
      if (report || bundle || ignored.length > 0) openModal(report, bundle, ignored)
    }).catch(err => setDropError(errorDetail(err)))
  }

  // A report "for review" is moved to Reviewing before it opens.  That update
  // used to be awaited with nothing to catch it: when it failed the page just
  // stayed put, and the button looked dead.  Now the failure is said, with a
  // retry and a way to read the report anyway (its status is only a label).
  // A reader cannot make that update (403): it opens the report read-only (#707).
  const handleAnalyse = async (job: Job) => {
    setOpenError(null)
    if (job.status !== 'for_review' || !canImport) {
      navigate(`/review/${job.id}`)
      return
    }
    setOpeningId(job.id)
    try {
      await updateJobStatus(job.id, 'reviewing')
    } catch (err) {
      setOpenError({ job, message: errorDetail(err) })
      return
    } finally {
      setOpeningId(null)
    }
    qc.invalidateQueries({ queryKey: ['jobs'] })
    navigate(`/review/${job.id}`)
  }

  // The same download as the Review and Graph pages: the file is named <report>_stix.json (#881).
  const handleDownload = async (job: Job) => {
    try {
      // #1360: the stored file may predate the latest review decision — never hand
      // it out while the server says it is stale (same rule as the Review page).
      const st = await fetchBundleStatus(job.id).catch(() => null)
      if (!st || st.bundle_stale) {
        alert('The stored bundle may be outdated — open the report and rebuild it (Finalize) before downloading.')
        return
      }
      await downloadBundle(job.id, job.original_filename)
    } catch (err) {
      alert(err instanceof BundleRefusedError ? err.summary() : 'Bundle not yet available')
    }
  }

  // #1150: cancelling stops the run and keeps the source document — the analyst
  // confirms first, like every irreversible action here (Review.tsx's download
  // guard does the same).  A declined confirm sends nothing.
  const handleCancel = (job: Job) => {
    // Only a click on this job's own request is ignored: another job's pending action must not block it (#1660).
    if (inFlight.keys.has(`cancel:${job.id}`)) return
    if (!window.confirm(`Cancel the processing of ${job.original_filename}? The source document is kept.`)) return
    if (inFlight.begin(`cancel:${job.id}`)) cancelMutation.mutate(job.id)
  }

  // #1240: deleting is irreversible — the report, its entities, its
  // relationships and the source document are gone for good.  The analyst
  // confirms first, like every irreversible action here (same rule as
  // handleCancel): a declined confirm sends nothing, and a click while the
  // request is in flight is ignored, so a double click sends one DELETE.
  const handleDelete = (job: Job) => {
    if (inFlight.keys.has(`delete:${job.id}`)) return
    if (!window.confirm(`Delete the report ${job.original_filename}? The report, its entities and relationships, and the source document are permanently removed.`)) return
    if (inFlight.begin(`delete:${job.id}`)) deleteMutation.mutate(job.id)
  }

  // #1240: rerun creates a child job; a double click would start two runs of
  // the same report, so a click while one is in flight is ignored.
  const handleRerun = (job: Job) => {
    if (inFlight.begin(`rerun:${job.id}`)) rerunMutation.mutate(job.id)
  }

  const handlePriority = (job: Job, priority: JobPriority) => {
    if (inFlight.begin(`priority:${job.id}`)) priorityMutation.mutate({ id: job.id, priority })
  }

  // ── Derived data ─────────────────────────────────────────────────────────

  // #1240: while a writer request for a job is in flight, that job's card
  // disables its Supprimer / Annuler / Relancer buttons — a second click must
  // not send a second DELETE (the second would 404 and show a misleading
  // "Could not delete job" alert after the deletion actually succeeded).
  const isDeleting = (id: string) => inFlight.keys.has(`delete:${id}`)
  const isBusy = (id: string) => isDeleting(id) || ['cancel', 'rerun', 'priority'].some(k => inFlight.keys.has(`${k}:${id}`))

  // Activity strip: jobs that are not yet actionable in the kanban — running,
  // queued, failed, or cancelled (#1150: a cancelled report stays here with its
  // "Run again", it is never silently gone)
  const activityJobs = jobs.filter(j =>
    j.status === 'processing' || j.status === 'uploaded' || j.status === 'failed' ||
    j.status === 'queued' || j.status === 'cancelled'
  )
  // Kanban: jobs that are fully extracted and ready for review
  const kanbanJobs = (col: JobStatus) => jobs.filter(j => j.status === col)

  // Stat ribbon — computed from live jobs array, real fields only
  const awaitingCount   = jobs.filter(j => j.status === 'for_review').length
  const inProgressCount = jobs.filter(j =>
    j.status === 'reviewing' || j.status === 'processing' || j.status === 'uploaded'
  ).length
  const completedCount  = jobs.filter(j => j.status === 'completed').length
  const totalEntities   = jobs.reduce((s, j) => s + (j.entity_count ?? 0), 0)
  const avgTurnaround   = computeAvgTurnaround(jobs)

  // ── Style objects ────────────────────────────────────────────────────────

  const s = {
    topbar: {
      borderBottom: '1px solid var(--rule)',
      padding: '11px 26px',
      display: 'flex', alignItems: 'center', justifyContent: 'space-between',
      flexWrap: 'wrap', rowGap: 6,   // #1276: narrow viewports wrap instead of clipping
      background: 'var(--bg-elev)',
      flexShrink: 0,
    } as React.CSSProperties,

    body: {
      flex: 1,
      overflowY: 'auto' as const,
      padding: '26px 30px 60px',
      display: 'flex', flexDirection: 'column' as const,
      gap: 22,
    },

    ribbon: {
      display: 'flex', flexWrap: 'wrap', rowGap: 4,   // #1276: tiles wrap on narrow screens
      background: 'var(--bg-elev)',
      border: '1px solid var(--rule)',
      borderRadius: 14,
      padding: 6,
      boxShadow: 'var(--shadow-card)',
    } as React.CSSProperties,

    kanbanCol: {
      background: 'var(--bg-elev)',
      border: '1px solid var(--rule)',
      borderRadius: 12,
      overflow: 'hidden',
      display: 'flex', flexDirection: 'column' as const,
    },
  }

  // ── Render ───────────────────────────────────────────────────────────────

  return (
    <div
      style={{ height: '100%', display: 'flex', flexDirection: 'column' }}
      onDragOver={handlePageDragOver}
      onDragLeave={handlePageDragLeave}
      onDrop={handlePageDrop}
    >

      {/* ── Top bar ── */}
      <div style={s.topbar}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span style={{ fontSize: 14, fontWeight: 700, color: 'var(--ink)' }}>Dashboard</span>
          <span style={{ fontSize: 13, color: 'var(--ink-4)' }}>/</span>
          <span style={{ fontSize: 14, fontWeight: 500, color: 'var(--ink-2)' }}>Reports</span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <div style={{
            width: 28, height: 28, borderRadius: '50%',
            background: 'var(--accent-soft)', color: 'var(--accent)',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            fontSize: 11, fontWeight: 700, flexShrink: 0,
          }}>
            U
          </div>
        </div>
      </div>

      {/* ── Scrolling body ── */}
      <div style={s.body}>

        {/* Page head ─────────────────────────────────────────────────────── */}
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'flex-start', justifyContent: 'space-between', gap: 16 }}>
        <div>
          <h1 style={{
            margin: '0 0 5px',
            fontFamily: SERIF,
            fontSize: 26, fontWeight: 700,
            letterSpacing: '-0.015em', lineHeight: 1.1,
            color: 'var(--ink)',
          }}>
            Threat reports
          </h1>
          <p style={{ margin: 0, fontSize: 13, color: 'var(--ink-3)' }}>
            Triage extracted intelligence and finalize STIX 2.1 bundles.
          </p>
        </div>

          {/* Makes the page-wide drop target discoverable — without it the
              behaviour exists but nothing announces it. */}
          <div style={{
            display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0,
            fontSize: 11.5, color: 'var(--ink-4)',
          }}>
            <span style={{
              width: 14, height: 9, flexShrink: 0,
              border: '1px dashed var(--ink-4)', borderRadius: 2,
            }} />
            Drop a PDF anywhere on this page to start
          </div>
        </div>

        {/* Stat ribbon ────────────────────────────────────────────────────── */}
        <div style={s.ribbon}>
          <StatTile
            n={loadFailed ? '—' : awaitingCount}
            label="Awaiting review"
            tone="var(--warn)"
          />
          <StatTile
            n={loadFailed ? '—' : inProgressCount}
            label="In progress"
            tone="var(--accent)"
            borderLeft
          />
          <StatTile
            n={loadFailed ? '—' : completedCount}
            label="Completed"
            tone="var(--ok)"
            borderLeft
          />
          <StatTile
            n={loadFailed ? '—' : totalEntities.toLocaleString()}
            label="Entities extracted"
            borderLeft
          />
          {/* avgTurnaround was computed but never rendered — display it so
              the value is actually useful to the analyst. */}
          {avgTurnaround && (
            <StatTile
              n={avgTurnaround}
              label="Avg turnaround"
              sub="completed jobs"
              borderLeft
            />
          )}
        </div>

        {/* Action row — the single entry point for ingestion (ADR-0029). */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          {canImport && <button
            ref={newReportRef}
            className="btn-primary"
            onClick={() => openModal(null)}
            style={{
              display: 'flex', alignItems: 'center', gap: 8,
              padding: '7px 12px 7px 11px',
              fontSize: 12.5, fontWeight: 600, borderRadius: 7,
              letterSpacing: '.01em', cursor: 'pointer',
            }}
          >
            <Plus size={14} strokeWidth={2.4} />
            New report
          </button>}
          <span style={{ fontSize: 11, fontFamily: MONO, color: 'var(--ink-3)' }}>
            {loadFailed ? 'reports unavailable' : `${jobs.length} reports`}
          </span>
        </div>

        {/* No-LLM banner (ADR-0112): visible while Stage 3 would not run on this install */}
        {llmDiagnostic && <LlmInstallBanner diagnostic={llmDiagnostic} />}

        {/* Activity strip ─────────────────────────────────────────────────── */}
        {activityJobs.length > 0 && (
          <div>
            <div style={{
              fontSize: 10, fontWeight: 600,
              letterSpacing: '.12em', textTransform: 'uppercase',
              color: 'var(--ink-3)', marginBottom: 8,
            }}>
              Activity
            </div>
            <div style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fill, minmax(330px, 1fr))',
              gap: 10,
            }}>
              {activityJobs.map(job => (
                <ActivityCard
                  key={job.id}
                  job={job}
                  relTime={relTime}
                  onViewProgress={() => {
                    setActiveJobId(job.id)
                    setActiveFilename(job.original_filename)
                  }}
                  onDelete={mayDelete(canImport, job) ? () => handleDelete(job) : undefined}
                  onCancel={canImport ? () => handleCancel(job) : undefined}
                  onRerun={canImport ? () => handleRerun(job) : undefined}
                  onPriority={canImport ? p => handlePriority(job, p) : undefined}
                  busy={isBusy(job.id)}
                />
              ))}
            </div>
          </div>
        )}

        {dropError && (
          <Notice
            tone="var(--no)"
            actions={
              <button className="btn-ghost" style={noticeBtn} onClick={() => setDropError(null)}>
                Dismiss
              </button>
            }
          >
            Could not read the dropped files ({dropError}).
          </Notice>
        )}

        {openError && (
          <Notice
            tone="var(--no)"
            actions={<>
              <button className="btn-ghost" style={noticeBtn} onClick={() => handleAnalyse(openError.job)}>
                Retry
              </button>
              <button
                className="btn-ghost"
                style={noticeBtn}
                onClick={() => { setOpenError(null); navigate(`/review/${openError.job.id}`) }}
              >
                Open anyway
              </button>
              <button className="btn-ghost" style={noticeBtn} onClick={() => setOpenError(null)}>
                Dismiss
              </button>
            </>}
          >
            Could not open “{openError.job.original_filename}”: moving it to Reviewing
            failed ({openError.message}).
          </Notice>
        )}

        {refreshFailed && (
          <Notice
            tone="var(--warn)"
            actions={
              <button className="btn-ghost" style={noticeBtn} onClick={() => refetch()} disabled={isFetching}>
                {isFetching ? 'Retrying…' : 'Retry'}
              </button>
            }
          >
            Could not refresh the reports ({errorDetail(error)}) — this is the list
            as of {clockTime(dataUpdatedAt)}.
          </Notice>
        )}

        {/* Kanban board ───────────────────────────────────────────────────── */}
        {isLoading ? (
          <div style={{
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            padding: '48px 0', gap: 8, color: 'var(--ink-4)',
          }}>
            <Loader2 size={18} className="animate-spin" />
            Loading…
          </div>
        ) : loadFailed ? (
          <div role="alert" style={{
            display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 8,
            padding: '40px 24px', textAlign: 'center',
            background: 'var(--bg-elev)', border: '1px solid var(--rule)', borderRadius: 12,
          }}>
            <AlertTriangle size={22} style={{ color: 'var(--no)' }} />
            <div style={{ fontFamily: SERIF, fontSize: 18, fontWeight: 600, color: 'var(--ink)' }}>
              Could not load the reports
            </div>
            <div style={{ fontSize: 12.5, color: 'var(--ink-3)', maxWidth: 520, lineHeight: 1.5 }}>
              The server did not answer ({errorDetail(error)}). This is not an empty
              list: the reports could not be fetched.
            </div>
            <button
              className="btn-primary"
              style={{ marginTop: 8 }}
              onClick={() => refetch()}
              disabled={isFetching}
            >
              {isFetching ? <Loader2 size={13} className="animate-spin" /> : <RotateCw size={13} />}
              {isFetching ? 'Retrying…' : 'Retry'}
            </button>
          </div>
        ) : (
          // #1276: responsive grid — the .dash-kanban class (index.css) drops
          // to 2 columns <1000 px and 1 column <720 px, with minmax(0,1fr)
          // tracks so cards never overflow horizontally.
          <div className="dash-kanban">
            {KANBAN_COLS.map(col => {
              const list = kanbanJobs(col.id)
              return (
                <div key={col.id} style={s.kanbanCol}>

                  {/* Column header */}
                  <div style={{
                    borderTop: `3px solid ${col.accent}`,
                    padding: '11px 14px',
                    background: 'var(--bg-soft)',
                    display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                    flexShrink: 0,
                  }}>
                    <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--ink)' }}>
                      {col.label}
                    </span>
                    <span style={{
                      fontSize: 11, fontFamily: MONO,
                      padding: '1px 8px', borderRadius: 20,
                      background: 'var(--bg)',
                      color: 'var(--ink-3)',
                      border: '1px solid var(--rule-soft)',
                    }}>
                      {list.length}
                    </span>
                  </div>

                  {/* Column body */}
                  <div style={{
                    padding: 9,
                    display: 'flex', flexDirection: 'column', gap: 8,
                    minHeight: 120,
                  }}>
                    {list.length === 0 ? (
                      <p style={{
                        margin: 0,
                        fontSize: 12, fontStyle: 'italic',
                        color: 'var(--ink-4)', textAlign: 'center',
                        padding: '16px 0',
                      }}>
                        Nothing here
                      </p>
                    ) : (
                      list.map(job => (
                        <KanbanCard
                          key={job.id}
                          job={job}
                          selected={selectedId === job.id}
                          relTime={relTime}
                          onSelect={() =>
                            setSelectedId(prev => prev === job.id ? null : job.id)
                          }
                          onAnalyse={() => handleAnalyse(job)}
                          opening={openingId === job.id}
                          onDelete={mayDelete(canImport, job) ? () => handleDelete(job) : undefined}
                          deleting={isDeleting(job.id)}
                          onDownload={() => handleDownload(job)}
                          onGraph={() => navigate(`/graph/${job.id}`)}
                          onCoverage={() => navigate(`/coverage/${job.id}`)}
                        />
                      ))
                    )}
                  </div>

                </div>
              )
            })}
          </div>
        )}

      </div>{/* end scrolling body */}

      {/* Progress modal ─────────────────────────────────────────────────────── */}
      <NewReportModal
        open={modalOpen}
        initialFile={pendingFile}
        initialBundle={pendingBundle}
        initialIgnored={pendingIgnored}
        onClose={closeModal}
        onJobCreated={(jobId, filename) => {
          setActiveJobId(jobId)
          setActiveFilename(filename)
        }}
      />

      {/* Full-screen drop affordance.  pointer-events: none so it never eats
          the drop it is advertising. */}
      {pageDrag && (
        <div style={{
          position: 'fixed', inset: 0, zIndex: 80,
          background: 'color-mix(in oklab, var(--accent) 12%, rgba(250,247,241,.86))',
          backdropFilter: 'blur(2px)',
          pointerEvents: 'none',
          display: 'flex', alignItems: 'center', justifyContent: 'center',
          animation: 'dashFadeIn .12s ease',
        }}>
          <div style={{
            border: '2px dashed var(--accent)', borderRadius: 16,
            padding: '36px 56px', background: 'var(--bg-elev)',
            boxShadow: 'var(--shadow-pop)', textAlign: 'center',
          }}>
            <div style={{ fontFamily: SERIF, fontSize: 22, fontWeight: 600, color: 'var(--ink)' }}>
              Drop to start a report
            </div>
            <div style={{ fontFamily: MONO, fontSize: 12, color: 'var(--ink-3)', marginTop: 6 }}>
              PDF · DOCX · HTML · TXT · MD
            </div>
          </div>
        </div>
      )}

      {activeJobId && (
        <ProgressModal
          jobId={activeJobId}
          filename={activeFilename}
          returnFocusTo={newReportRef}
          onClose={() => {
            setActiveJobId(null)
            qc.invalidateQueries({ queryKey: ['jobs'] })
          }}
        />
      )}
    </div>
  )
}
