// Review page of one job (route /review/:jobId, full window): the report with its
// entities and relationships (DocumentReader), the entity list (Marginalia), the
// relationship rail, the proposed detections and the pipeline's stage refusals. Each
// decision is sent to the API through api/client.ts.

import { useState, useEffect, useMemo, useRef, useCallback } from 'react'
import { usePref } from '../hooks/usePref'
import { createPortal } from 'react-dom'
import { useParams, useNavigate } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Loader2, FileText, AlignLeft, BookOpen, ShieldCheck, Filter, PanelRight, Table } from 'lucide-react'
import MarkdownPreview from '../components/MarkdownPreview'
import SourceViewer from '../components/SourceViewer'

import {
  fetchJob, fetchEntities, fetchRelationships, fetchJobFunnel,
  updateEntity, createEntity,
  createRelationship, updateRelationship, bulkUpdateRelationships,
  finalizeJob, finalizeJobQuick, sourceUrl, bulkUpdateEntities,
  fetchCoverageReportRules, detectionsExportUrl,
  errorDetail, fetchThresholds, BundleRefusedError, apiFetch, fetchBundleMeta, fetchBundle, downloadSignedBundle,
  fetchBundleStatus, waitForBundleCurrent, fetchBundleLedger, fetchUnlinkedMalware,
  summaryUrl, summaryFilename, downloadNavigatorLayer, NAVIGATOR_DOMAINS, type NavigatorDomain,
} from '../api/client'
import { downloadBundle } from '../stix/downloadBundle'
import type { ClientDecisionOrigin, Entity, ExportMode, Job, Relationship, TextSelection } from '../types'
import { isImported } from '../types'

import TopChrome from '../components/review/TopChrome'
import RerunButton from '../components/review/RerunButton'
import ComparePanel from '../components/review/ComparePanel'
import PipelineRibbon, { type StageInfo } from '../components/review/PipelineRibbon'
import AutoAcceptBanner from '../components/review/AutoAcceptBanner'
import StageRefusals from '../components/review/StageRefusals'
import { LlmReportBanner } from '../components/LlmBanner'
import LanguageNotice from '../components/review/LanguageNotice'
import PartialReads from '../components/review/PartialReads'
import PassagesToCheck from '../components/review/PassagesToCheck'
import { filterOf, passageLabel, unreadPassages, type PassageFilter, type PassageMark } from '../components/review/unreadPassages'
import RunDetails from '../components/review/RunDetails'
import SourceInfo from '../components/review/SourceInfo'
import { RemovalAudit } from '../components/review/StageVolumes'
import TypeRail, { type UnlinkedBlock } from '../components/review/TypeRail'
import DocumentReader from '../components/review/DocumentReader'
import DetectionsPanel from '../components/review/DetectionsPanel'
import Marginalia from '../components/review/Marginalia'
import InlineHoverChip from '../components/review/InlineHoverChip'
import RelationshipRail, { type BulkAction, type DatePatch } from '../components/review/RelationshipRail'
import RelationshipCreator from '../components/review/RelationshipCreator'
import DragRubberBand from '../components/review/DragRubberBand'
import KeyboardHelp from '../components/review/KeyboardHelp'
import TriageTable, { type TriageAction } from '../components/TriageTable'
import { acceptedUnread, editDecision, heldPending, typeLabel } from '../components/review/tokens'
import EntityPopover from '../components/EntityPopover'
import { noIndicatorReasons } from '../components/review/noIndicator'
import { usePromotedRules } from '../hooks/usePromotedRules'
import { RowWrites, trackWrite, tallyWriteFailures, type WriteResult } from '../components/review/rowWrites'
import { ReadOnlyContext } from '../components/review/readOnly'
import { useCanWrite } from '../context/AuthContext'

// ── Review-specific types ─────────────────────────────────────────────────────
type SortMode = 'position' | 'type'

/** A side panel the window is too narrow to show in place (index.css,
 *  RESPONSIVE), opened over the document instead. */
type Drawer = 'filters' | 'entities'

// The widths at which index.css folds the two side panels away.
const FOLD_QUERIES = ['(max-width: 1180px)', '(max-width: 900px)']

// ── tiny localStorage hook ───────────────────────────────────────────────────
// ── ClientEntity extends Entity with local auto-accept flag ─────────────────
interface ClientEntity extends Entity {
  autoAccepted?: boolean
}

interface ClientRelationship extends Relationship {
  _localOnly?: boolean   // true for manually-created, not yet persisted
}

interface Point { x: number; y: number }
interface HoverTarget { id: string; x: number; y: number; bottom?: number }
interface RelCreatorState {
  srcId?: string
  tgtId?: string
  x: number
  y: number
  evidenceText?: string
}
interface PopoverState {
  mode: 'create'
  text: string
  x: number
  y: number
  selection?: TextSelection
}

/** A write the page could not save: shown until dismissed or retried. */
interface WriteFailure {
  key: number
  message: string
  /** Sends the decision again; absent when a newer decision on the row stands. */
  retry?: () => void
}

/** The failure banner's note for a type change the server did not save (#1254).
 *  An OLDER change that fails while a newer one was already sent is reported too —
 *  the newer one stands, and no retry is offered for the older one (the same rule
 *  setAccepted applies).  Returns null when the write succeeded. */
export function changeTypeFailureNote(
  res: WriteResult,
  label: string,
): { message: string; canRetry: boolean } | null {
  if (res.ok) return null
  if (!res.latest) {
    return {
      message: `An earlier type change on "${label}" was not saved; the newer one stands.`,
      canRetry: false,
    }
  }
  return {
    message: `The type of "${label}" was not saved; the page shows the server's copy again.`,
    canRetry: true,
  }
}

/** Polls while `busy()` holds, up to `capMs`, then returns anyway.  Never throws. */
async function waitWhile(busy: () => boolean, capMs = 10_000, stepMs = 50): Promise<void> {
  const deadline = Date.now() + capMs
  while (busy() && Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, stepMs))
  }
}

/** #1256: what a finished manual finalize means for the page.
 *  `bundleCurrent` is waitForBundleCurrent's answer — false on timeout, and the
 *  call sites turn a failed status poll into false too: it must NOT be read as a
 *  success, or the page would show "Completed"/"Download STIX" for a rebuild that
 *  failed or never published (the server keeps `_bundle_stale` true in that case).
 *  Even a current bundle is not enough: the job is re-read from the server and
 *  only a 'completed' status confirms the completion.  A 409 refusal always wins. */
export function decideFinalizeOutcome(o: {
  bundleCurrent: boolean
  /** The 409 refusal's summary, null when the bundle read was not a refusal. */
  refused: string | null
  /** The job's status re-read from the server; null when the re-read failed. */
  serverStatus: string | null
}): 'completed' | 'refused' | 'not-current' | 'not-confirmed' {
  if (o.refused) return 'refused'
  if (!o.bundleCurrent) return 'not-current'
  if (o.serverStatus !== 'completed') return 'not-confirmed'
  return 'completed'
}

/** The server's copy of an entity, as the page shows it when nothing is pending. */
const toClientEntity = (e: Entity): ClientEntity => ({
  ...e,
  autoAccepted: e.decision_origin === 'auto_policy' && e.accepted === true,
})

// ═══════════════════════════════════════════════════════════════════════════
export default function Review() {
  const { jobId } = useParams<{ jobId: string }>()
  const navigate = useNavigate()
  const qc = useQueryClient()
  // A reader (#707) reads the report: every function below that writes returns at once,
  // and the page shows no control that writes (ReadOnlyContext, components/review).
  const readOnly = !useCanWrite()

  // ── prefs (persisted) ───────────────────────────────────────────────────
  // theme + accent come from the shared ThemeContext (TopChrome reads it).
  const [fontFamily]                = usePref<'serif' | 'sans'>('review.font', 'serif')
  const [density]                   = usePref<'compact' | 'comfortable' | 'spacious'>('review.density', 'comfortable')
  const [margSort, setMargSort]     = usePref<SortMode>('review.margSort', 'position')
  const [showRibbon]                = usePref('review.ribbon', true)

  // Apply Review-specific data attributes (density, font) — theme/accent are synced by ThemeContext.
  // useEffect keeps this out of the render phase (render must be pure) and
  // ensures the DOM mutation only fires when the values actually change.
  useEffect(() => {
    document.documentElement.dataset.density = density
    document.documentElement.dataset.font    = fontFamily
  }, [density, fontFamily])

  // ── remote data ─────────────────────────────────────────────────────────
  // `isLoadingError` = the first load failed, so there is no data at all.
  // Without it the page fell through to an empty report — 0 entities, 0
  // relationships — which reads as a result, not as a server that is down.
  const {
    data: job, isLoading: jobLoading,
    isLoadingError: jobFailed, error: jobError, refetch: refetchJob,
  } = useQuery({
    queryKey: ['job', jobId],
    queryFn: () => fetchJob(jobId!),
    enabled: !!jobId,
  })

  // Per-stage volumes of the report (ADR-0109): the no-gold half of the funnel.
  const { data: funnel } = useQuery({
    queryKey: ['job-funnel', jobId],
    queryFn: () => fetchJobFunnel(jobId!),
    enabled: !!jobId,
  })

  // Detected Sigma rules — shared cache key with the Detections tab; drives the
  // "Download Sigma rules" button's count and enabled state.
  const { data: coverageRules } = useQuery({
    queryKey: ['coverage-rules', jobId],
    queryFn: () => fetchCoverageReportRules(jobId!),
    enabled: !!jobId,
  })
  const promoted = usePromotedRules(jobId)
  // Ids the report itself matched, kept as a set so a promotion that is ALREADY
  // covered is not counted twice — the top proposals usually are, being the
  // evidence-backed ones, and the button read 6 for a 5-rule archive.
  const coverageIds = useMemo(
    () => new Set((coverageRules?.techniques ?? []).flatMap(g => g.rules.map(r => r.id))),
    [coverageRules],
  )
  const promotedExtra = useMemo(
    () => [...promoted.promoted].filter(id => !coverageIds.has(id)),
    [promoted.promoted, coverageIds],
  )
  // Promotions ADD to what the report matched, so the button's count must
  // include them or it contradicts the ZIP it produces.
  const sigmaRuleCount = (coverageRules?.rule_total ?? 0) + promotedExtra.length

  const {
    data: remoteEntities = [], isLoading: entLoading,
    isLoadingError: entFailed, error: entError, refetch: refetchEntities,
  } = useQuery({
    queryKey: ['entities', jobId],
    queryFn: () => fetchEntities(jobId!),
    enabled: !!jobId,
  })

  const {
    data: remoteRels = [], isLoading: relsLoading,
    isLoadingError: relsFailed, error: relsError, refetch: refetchRels,
  } = useQuery({
    queryKey: ['relationships', jobId],
    queryFn: () => fetchRelationships(jobId!),
    enabled: !!jobId,
  })

  // Enrich jobs (ADR-0090): a row the analyst added by hand comes back with no
  // bundle status (null), but it is new to the bundle, so it reads as 'new'.
  // Full jobs keep null.  These two lists are what every view below is copied
  // from, so the banner, the margin, the rail and the ribbon all see the same.
  const enrich = job?.pipeline_mode === 'enrich'
  const serverEntities = useMemo((): Entity[] => enrich
    ? remoteEntities.map(e => e.enrichment_status == null ? { ...e, enrichment_status: 'new' as const } : e)
    : remoteEntities,
  [remoteEntities, enrich])
  const serverRels = useMemo((): Relationship[] => enrich
    ? remoteRels.map(r => r.enrichment_status == null ? { ...r, enrichment_status: 'new' as const } : r)
    : remoteRels,
  [remoteRels, enrich])

  // The latest server copies, read by a failed write to put its row back (#706).
  const serverEntitiesRef = useRef<Entity[]>([])
  useEffect(() => { serverEntitiesRef.current = serverEntities }, [serverEntities])
  const serverRelsRef = useRef<Relationship[]>([])
  useEffect(() => { serverRelsRef.current = serverRels }, [serverRels])

  // The auto-accept level is the server's (pipeline/decisions.py) — shown in
  // the banner only; nothing on this page accepts anything by itself.
  const { data: thresholdsInfo } = useQuery({
    queryKey: ['thresholds'],
    queryFn: fetchThresholds,
    staleTime: 5 * 60_000,
  })
  const autoAcceptPct = Math.round((thresholdsInfo?.auto_accept_level ?? 0.9) * 100)

  // What the download will carry, before the analyst chooses an export (ADR-0111,
  // #929/#930): the stored bundle's verdict and export mode, the rows per review
  // state, and how many ship unreviewed in mode `all` but not in `reviewed_only`.
  const { data: bundleMeta } = useQuery({
    queryKey: ['bundleMeta', jobId],
    queryFn: () => fetchBundleMeta(jobId!),
    enabled: !!jobId,
  })

  // #1402 — the entity list is capped server-side (LIST_CAP = 5000, header X-Truncated):
  // bundleMeta.counts.entities is the UNCAPPED server total, so the page can tell an
  // incomplete list (received rows < total) and announce "5 000 / N" instead of only the
  // rows it received, and refuse the by-type action while the list is cut.
  const serverEntityTotal = useMemo(() => {
    const c = bundleMeta?.counts?.entities
    return c ? c.accepted + c.rejected + c.pending + c.held : null
  }, [bundleMeta])
  const entitiesTruncated =
    serverEntityTotal !== null && !entLoading && remoteEntities.length < serverEntityTotal

  // The same ceiling cuts the relationships (#1402).
  const serverRelTotal = useMemo(() => {
    const c = bundleMeta?.counts?.relationships
    return c ? c.accepted + c.rejected + c.pending + c.held : null
  }, [bundleMeta])
  const relsTruncated =
    serverRelTotal !== null && !relsLoading && remoteRels.length < serverRelTotal

  // #975 lot 2 (ADR-0139): the stored bundle's mapping ledger, which carries each
  // governed STIX property value with its citation and the emitted aliases.
  const { data: bundleLedger } = useQuery({
    queryKey: ['bundle-ledger', jobId],
    queryFn: () => fetchBundleLedger(jobId!),
    enabled: !!jobId,
    retry: false,
  })

  // #1394: the malware rows no relationship of the stored bundle cites, or why that is not known.
  // Refetched with bundleMeta (see the invalidations below); a suspended answer is not an error.
  const { data: unlinked, isError: unlinkedFailed } = useQuery({
    queryKey: ['unlinked-malware', jobId],
    queryFn: () => fetchUnlinkedMalware(jobId!),
    enabled: !!jobId,
    retry: false,
  })

  // ── local entity state ───────────────────────────────────────────────────
  // ADR-0058: opening this page used to write accepted=true for every entity
  // at or above 90 %, through the same PATCH an analyst's click uses, so the
  // store could not tell the two apart.  The worker applies auto-accept now
  // and stamps it `auto_policy`; the page only reads it.
  const [localEntities, setLocalEntities] = useState<ClientEntity[]>([])
  // Always-current snapshot, for the callbacks that must not re-create on every edit.
  const localEntitiesRef = useRef<ClientEntity[]>([])
  useEffect(() => { localEntitiesRef.current = localEntities }, [localEntities])
  const bootstrappedRef = useRef(false)
  // Entity writes not yet answered by the server (#706).
  const entityWrites = useRef(new RowWrites())

  // Waits for the job too: the enrich mapping above depends on its pipeline_mode.
  useEffect(() => {
    if (!job || !serverEntities.length || bootstrappedRef.current) return
    bootstrappedRef.current = true
    setLocalEntities(serverEntities.map(toClientEntity))
  }, [job, serverEntities])

  // A refresh brings the server's copy of every row, except a row with a write
  // still unanswered: that row keeps the analyst's copy (#706).  So a decision
  // another session made shows up, and an answer that arrives late does not
  // overwrite a newer decision.
  useEffect(() => {
    if (!bootstrappedRef.current) return
    setLocalEntities(prev => {
      const prevMap = new Map(prev.map(e => [e.id, e] as const))
      return serverEntities.map(e => {
        const local = prevMap.get(e.id)
        return local && entityWrites.current.isPending(e.id) ? local : toClientEntity(e)
      })
    })
  }, [serverEntities])

  // ── local relationship state ─────────────────────────────────────────────
  const [localRels, setLocalRels] = useState<ClientRelationship[]>([])
  // Always-current snapshot used by setRelAccepted / setRelType to avoid
  // stale-closure reads of localRels inside non-memoised handlers.
  const localRelsRef = useRef<ClientRelationship[]>([])
  useEffect(() => { localRelsRef.current = localRels }, [localRels])
  // Relationship writes not yet answered by the server (#706).
  const relWrites = useRef(new RowWrites())

  // Guards the one-time bootstrap for relationships — mirrors the entities
  // above.  No auto-accept pass: the pipeline stores its relationships
  // accepted (`default`), so the old pass never found a pending row to act on.
  const bootstrappedRelsRef = useRef(false)

  // Waits for the job too, as the entities do.
  useEffect(() => {
    if (!job || !serverRels.length || bootstrappedRelsRef.current) return
    bootstrappedRelsRef.current = true
    setLocalRels(serverRels)
  }, [job, serverRels])

  // Subsequent updates: as for the entities, a row with a write still unanswered
  // keeps the analyst's copy, and every other row takes the server's (#706).
  useEffect(() => {
    if (!bootstrappedRelsRef.current) return
    setLocalRels(prev => {
      const prevMap = new Map(prev.map(r => [r.id, r] as const))
      return serverRels.map((r): ClientRelationship => {
        const local = prevMap.get(r.id)
        return local && relWrites.current.isPending(r.id) ? local : r
      })
    })
  }, [serverRels])

  // ── ui state ────────────────────────────────────────────────────────────
  const [viewMode, setViewMode]   = useState<'text' | 'preview' | 'source' | 'detections' | 'table'>('text')
  const [focusedId, setFocusedId] = useState<string | null>(null)
  const [hoverEntity, setHoverEntity] = useState<HoverTarget | null>(null)
  const [activeTypes, setActiveTypes] = useState<string[]>([])
  // #1394: show only the malware no relationship of the bundle cites (read on the server).
  const [unlinkedOnly, setUnlinkedOnly] = useState(false)
  const [drawer, setDrawer] = useState<Drawer | null>(null)
  const [kbdOpen, setKbdOpen] = useState(false)
  const [finalizing, setFinalizing] = useState(false)
  const [finalized, setFinalized] = useState(false)
  /** The "finalized" toast's timer, cleared on unmount (#816). */
  const finalizedTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
  /** True after a successful manual finalize, until the next mutation.
   *  One input of reviewCompletedShown below (#1257): the server's
   *  job.status === 'completed' is the other, so a reload keeps the toggle. */
  const [reviewCompleted, setReviewCompleted] = useState(false)
  /** True while the detected-Sigma-rules ZIP is being built/streamed. */
  const [downloadingSigma, setDownloadingSigma] = useState(false)
  const [downloadingNavigator, setDownloadingNavigator] = useState(false)
  const navigatorInFlight = useRef(false)
  const [popover, setPopover] = useState<PopoverState | null>(null)
  const [relCreator, setRelCreator] = useState<RelCreatorState | null>(null)
  const [dragState, setDragState] = useState<{ srcId: string; from: Point; to: Point } | null>(null)
  const [relInDoc, setRelInDoc] = useState(false)
  // The relationship last jumped to from the rail: its arrow is highlighted (#629).
  const [focusedRelId, setFocusedRelId] = useState<string | null>(null)
  const dragStateRef = useRef<typeof dragState>(null)
  /** Brief "not found in text" hint shown when a focused entity has no text mark. */
  const [notInTextHint, setNotInTextHint] = useState<string | null>(null)
  const notInTextTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
  /** True after any mutation until the background auto-finalize succeeds — and,
   *  on every page load, until the mount-time /bundle/status check confirms the
   *  stored bundle is current (#1360): `job.status === 'completed'` alone does not
   *  prove it — a decision taken after the last build leaves bundle_stale=true
   *  server-side.  Starting unconfirmed means no "Bundle current" banner and no
   *  download before the server has answered. */
  const [bundleStale,    setBundleStale]    = useState(true)
  /** #1360: the mount-time GET /bundle/status check — 'checking' until it answers,
   *  'ok' once it did (stale or not), 'error' when it failed.  An error is an
   *  explicit state, never a silent "current". */
  const [bundleStatusCheck, setBundleStatusCheck] = useState<'checking' | 'ok' | 'error'>('checking')
  /** #1257 — the buttons must survive a reload of a completed report: derive
   *  the shown state from the server's status too, not only from this session's
   *  finalize.  markDirty() sets bundleStale, which hides them again until
   *  the rebuild publishes a bundle that matches the page. */
  const reviewCompletedShown = (reviewCompleted || job?.status === 'completed') && !bundleStale
  /** True while the background quick-finalize API call is in-flight. */
  const [autoFinalizing, setAutoFinalizing] = useState(false)
  const autoFinalizeTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
  /** Counts every edit (markDirty).  A rebuild that started before an edit does not
   *  describe the page any more, so its answer must not clear bundleStale (#809). */
  const editSeqRef = useRef(0)
  /** Monotonic token of the freshest bundle-freshness information: the mount-time
   *  /bundle/status check captures it, and every later server-confirmed outcome
   *  (finalize, auto-finalize, revalidate) bumps it, so a late answer to an older
   *  check is discarded whole — check state AND stale flag (#1360 race: editSeqRef
   *  alone does not cover a finalize that completed in between).  A plain edit does
   *  NOT bump it: the check still answered, so its state is recorded, and editSeqRef
   *  alone keeps the answer from clearing the dirty flag. */
  const bundleStatusSeqRef = useRef(0)
  /** Row writes (entityWrite, relWrite) still unanswered.  They run through trackWrite,
   *  so qc.isMutating() does not count them: finalize waits for both (see handleFinalize). */
  const writesInFlight = useRef(0)
  /** #1248: a manual finalize already in flight.  A ref rather than the `finalizing`
   *  state, because the keyboard handler can fire again before the re-render that
   *  would update the state — a double press of `f` must not send a second
   *  POST /finalize while one is running. */
  const finalizeInFlight = useRef(false)
  /** Writes the server did not save, until the analyst retries or dismisses them (#706). */
  const [writeFailures, setWriteFailures] = useState<WriteFailure[]>([])
  const failureKey = useRef(0)
  /** Aborts the /bundle/status polls when the page unmounts (#1231): a wait in flight
   *  used to keep querying after the analyst left (up to 120 requests per finalize).
   *  The route keys <Review> by jobId (App.tsx), so unmount is this controller's only end.
   *  StrictMode (main.tsx) also runs that cleanup once on a SIMULATED unmount in dev,
   *  which would abort the controller for good — so newPollSignal() hands out a
   *  fresh one when the current one is aborted: only a real unmount is final, since
   *  nothing runs after it (#1360 bugrev). */
  const pollAbortRef = useRef(new AbortController())
  /** Signal for a NEW poll/fetch: fresh if the current one was aborted (StrictMode's
   *  simulated unmount), so a live page is never tied to a dead controller. */
  const newPollSignal = useCallback(() => {
    if (pollAbortRef.current.signal.aborted) pollAbortRef.current = new AbortController()
    return pollAbortRef.current.signal
  }, [])
  /** The current signal, without resetting: aborted means the page left (#1231). */
  const pollSignal = useCallback(() => pollAbortRef.current.signal, [])

  // ── #1360: confirm the stored bundle's freshness at mount ─────────────
  // `job.status === 'completed'` does not imply the stored bundle is the current
  // one: a decision taken after the last build leaves bundle_stale=true on the
  // server while the page used to start with bundleStale=false — "✓ Bundle current"
  // and a download of the outdated file.  So the page starts unconfirmed and asks
  // GET /bundle/status; only its answer clears the state, and `bundle_stale` — not
  // revision equality — decides (a pending/running/failed rebuild counts as stale
  // even with equal revisions).
  useEffect(() => {
    if (!jobId) return
    const signal = newPollSignal()
    // A status answer that lands after an edit in this session must not clear the
    // dirty flag the edit set (same rule as #809 for rebuilds): the edit count
    // captured now guards the answer.  bundleStatusSeqRef guards against any newer
    // server-confirmed outcome (a finalize that completed meanwhile): the whole
    // answer — check state included — is then discarded (#1360 race).  `alive`
    // covers a jobId change without remount.
    const seq = editSeqRef.current
    const mySeq = ++bundleStatusSeqRef.current
    let alive = true
    setBundleStatusCheck('checking')
    setBundleStale(true)
    fetchBundleStatus(jobId, signal)
      .then(st => {
        if (!alive || signal.aborted) return
        // A server-confirmed outcome since the request was sent (a finalize that
        // completed meanwhile) discards the whole answer — check state included.
        if (bundleStatusSeqRef.current !== mySeq) return
        setBundleStatusCheck('ok')
        // An edit in this session must not be cleared by this answer (#809 rule):
        // the edit count captured above guards the stale flag only.
        if (editSeqRef.current !== seq) return
        setBundleStale(st.bundle_stale)
        // A rebuild already running may publish meanwhile: follow it, and clear
        // the stale flag only when the server confirms the bundle is current.
        if (st.bundle_stale) {
          void (async () => {
            const current = await waitForBundleCurrent(jobId, { signal, intervalMs: 3_000 })
            if (!alive || signal.aborted || bundleStatusSeqRef.current !== mySeq || editSeqRef.current !== seq) return
            if (!current) return
            setBundleStale(false)
            for (const key of ['bundle', 'bundle-ledger', 'bundleMeta', 'unlinked-malware']) qc.invalidateQueries({ queryKey: [key, jobId] })
          })().catch(() => { /* the page was left: nothing new is claimed */ })
        }
      })
      .catch(() => {
        // An error is an explicit state, never a success: the bundle stays
        // unconfirmed, so nothing is announced "current" and nothing downloads
        // until a check succeeds.
        if (!alive || signal.aborted) return
        if (bundleStatusSeqRef.current !== mySeq) return
        setBundleStatusCheck('error')
        if (editSeqRef.current !== seq) return
        setBundleStale(true)
      })
    return () => { alive = false }
  }, [jobId, newPollSignal, qc])

  // A drawer belongs to the width it was opened at: crossing a fold puts the
  // panel back in its column (or away), and the drawer state must not
  // survive to reopen it by surprise the next time the window narrows.
  useEffect(() => {
    if (typeof window.matchMedia !== 'function') return
    const mqs = FOLD_QUERIES.map(q => window.matchMedia(q))
    const close = () => setDrawer(null)
    mqs.forEach(mq => mq.addEventListener?.('change', close))
    return () => mqs.forEach(mq => mq.removeEventListener?.('change', close))
  }, [])

  // ── derived ─────────────────────────────────────────────────────────────
  // #1394 — the malware filter is usable only for the bundle the page shows: a decision since the build
  // (bundleStale) or a suspended answer makes it unavailable, and the filter then turns off.
  // A cut entity list (#1402) or a failed request makes it unavailable too.
  const unlinkedSuspended: UnlinkedBlock | null =
    unlinkedFailed ? 'request_failed'
      : !unlinked ? null
        : unlinked.status === 'suspended' ? (unlinked.reason ?? 'relations_unknown')
          : bundleStale ? 'bundle_stale'
            : entitiesTruncated ? 'list_truncated' : null
  const unlinkedFilter = unlinkedOnly && unlinked?.status === 'ok' && !unlinkedSuspended
  const unlinkedIds = useMemo(
    () => new Set(unlinked?.status === 'ok' ? unlinked.entity_ids : []),
  [unlinked])
  useEffect(() => {
    if (unlinkedSuspended && unlinkedOnly) setUnlinkedOnly(false)
  }, [unlinkedSuspended, unlinkedOnly])

  const docEntities = useMemo(() => {
    const byType = activeTypes.length === 0 ? localEntities : localEntities.filter(e => activeTypes.includes(e.entity_type))
    return unlinkedFilter ? byType.filter(e => unlinkedIds.has(e.id)) : byType
  }, [localEntities, activeTypes, unlinkedFilter, unlinkedIds])

  const counts = useMemo(() => ({
    pending:  localEntities.filter(e => e.accepted === null).length,
    accepted: localEntities.filter(e => e.accepted === true).length,
    rejected: localEntities.filter(e => e.accepted === false).length,
    rels:     localRels.length,
  }), [localEntities, localRels])

  // Enrich jobs (ADR-0090): the supplied bundle already holds everything
  // CTIParsor found.  Counted from the rows, not the ribbon's counts.
  const enrichAllCovered = enrich
    && !serverEntities.some(e => e.enrichment_status === 'new')
    && !serverRels.some(r => r.enrichment_status === 'new')

  // ── stage info for PipelineRibbon ────────────────────────────────────────
  const stageInfo = useMemo((): StageInfo => {
    const chars = job?.report_text?.length ?? 0
    const approxChunks = chars > 0 ? Math.max(1, Math.round(chars / 3000)) : 0
    const iocCount  = localEntities.filter(e => e.source === 'ioc').length
    const nerCount  = localEntities.filter(e =>
      e.source === 'gazetteer' || e.source === 'semantic' ||
      e.source === 'gliner'    || e.source === 'cyner'
    ).length
    const llmCount  = localEntities.filter(e => e.source === 'llm').length
    const ttpCount  = localEntities.filter(e =>
      e.entity_type === 'technique' || e.entity_type === 'ttp' ||
      e.entity_type === 'tactic'    || e.entity_type === 'procedure'
    ).length
    return { chars, approxChunks, iocCount, nerCount, llmCount, ttpCount, relCount: localRels.length }
  }, [job, localEntities, localRels])

  const acceptedUnreadCount = useMemo(
    () => localEntities.filter(acceptedUnread).length + localRels.filter(acceptedUnread).length,
    [localEntities, localRels])

  // #958: why an observable has no Indicator, read in the same ledger.
  const noIndicator = useMemo(() => noIndicatorReasons(bundleLedger), [bundleLedger])

  const autoAcceptedCount = localEntities.filter(e => e.autoAccepted && e.accepted === true).length

  // ── #975 lot 2 (ADR-0139) — the focused entity's governed STIX properties ──
  // Read from the bundle ledger: the row that produced the entity's STIX object,
  // the `properties` the mapping annotated on it ({property: {value: citation}}),
  // and the aliases ADR-0132 emitted for it.  Each value is shown with the
  // report sentence that states it; removing the object (rejecting the row on
  // its card) removes its properties with it.
  interface FocusedStixProperties {
    stixId: string
    stixType: string
    properties: Record<string, Record<string, string>>
    aliases: string[]
  }
  const focusedStix = useMemo<FocusedStixProperties | null>(() => {
    if (!focusedId || !bundleLedger) return null
    const entity = localEntities.find(e => e.id === focusedId)
    if (!entity) return null
    const row = bundleLedger.entities.find(en =>
      en.stix_id && en.outcome !== 'dropped' && en.value.toLowerCase() === entity.value.toLowerCase())
    if (!row?.stix_id) return null
    // LedgerObjectInfo carries an index signature, so `properties` (annotated by
    // ADR-0139) reads as unknown and is narrowed here.
    const info = bundleLedger.objects[row.stix_id] as { properties?: unknown } | undefined
    const properties = (info?.properties ?? {}) as Record<string, Record<string, string>>
    const aliasRows = (bundleLedger as unknown as {
      object_aliases?: { stix_id: string; value: string; outcome: string }[]
    }).object_aliases ?? []
    const aliases = aliasRows
      .filter(a => a.stix_id === row.stix_id && a.outcome === 'emitted')
      .map(a => a.value)
    if (Object.keys(properties).length === 0 && aliases.length === 0) return null
    return { stixId: row.stix_id, stixType: row.stix_type ?? '', properties, aliases }
  }, [focusedId, bundleLedger, localEntities])

  // ── entity mutations ─────────────────────────────────────────────────────
  // ── writes to rows (#706) ─────────────────────────────────────────────────
  // Every write is tracked from the moment it is sent until the server answers
  // (RowWrites, rowWrites.ts).  A failure puts the row back on the server's copy
  // and adds a line to the failure banner with a retry for the newest decision.
  const reportWriteFailure = (message: string, retry?: () => void) => {
    failureKey.current += 1
    const key = failureKey.current
    setWriteFailures(fs => [...fs, { key, message, retry }])
  }
  const dismissFailure = (key: number) => setWriteFailures(fs => fs.filter(f => f.key !== key))
  const retryFailure = (f: WriteFailure) => { dismissFailure(f.key); f.retry?.() }

  const revertEntity = (id: string) => {
    const server = serverEntitiesRef.current.find(e => e.id === id)
    if (server) setLocalEntities(es => es.map(e => e.id === id ? toClientEntity(server) : e))
  }
  const entityWrite = (ids: string[], send: () => Promise<unknown>) => {
    writesInFlight.current += 1
    return trackWrite(entityWrites.current, ids, send, revertEntity, ok => {
      qc.invalidateQueries({ queryKey: ['entities', jobId] })
      if (ok) markDirty()
      writesInFlight.current -= 1
    })
  }

  const revertRel = (id: string) => {
    const server = serverRelsRef.current.find(r => r.id === id)
    if (server) setLocalRels(rs => rs.map(r => r.id === id ? server : r))
  }
  const relWrite = (ids: string[], send: () => Promise<unknown>) => {
    writesInFlight.current += 1
    return trackWrite(relWrites.current, ids, send, revertRel, ok => {
      qc.invalidateQueries({ queryKey: ['relationships', jobId] })
      if (ok) markDirty()
      writesInFlight.current -= 1
    })
  }

  /** A relationship write the server refused: the page's alert, then the banner. */
  const reportRelWrite = (res: WriteResult, alertPrefix: string, retry: () => void) => {
    if (res.ok) return
    if (!res.latest) {
      reportWriteFailure('An earlier change to a relationship was not saved; the newer one stands.')
      return
    }
    alert(`${alertPrefix}: ${errorDetail(res.error)}`)
    reportWriteFailure(`${alertPrefix}; the page shows the server's copy again.`, retry)
  }

  const createEntityMutation = useMutation({
    mutationFn: (body: Parameters<typeof createEntity>[1]) => createEntity(jobId!, body),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['entities', jobId] }); markDirty() },
    onError: (err: Error) => {
      console.error('[createEntity] failed:', err.message)
      alert(`Could not create entity: ${errorDetail(err)}`)
    },
  })

  const createRelMutation = useMutation({
    mutationFn: (body: Parameters<typeof createRelationship>[1]) => createRelationship(jobId!, body),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['relationships', jobId] }); markDirty() },
    // The creator closes before the answer (createRel), so a refusal must say so here (#813).
    onError: (err: Error) => {
      console.error('[createRelationship] failed:', err.message)
      alert(`Could not create relationship: ${errorDetail(err)}`)
      reportWriteFailure(`Could not create relationship: ${errorDetail(err)}`)
    },
  })

  // ── local-first entity mutations ─────────────────────────────────────────
  // `bulk` marks a decision taken over many cards in one click (a group, a
  // selection) — stored as `human_bulk`, which calibration does not read.
  // A failed decision puts the card back on the server's copy and says so (#286,
  // #706); the alert is kept for a single card, the banner also offers a retry.
  const setAccepted = (id: string, val: boolean | null, bulk = false) => {
    if (readOnly) return
    const decision_origin: ClientDecisionOrigin = bulk ? 'human_bulk' : 'human'
    const value = localEntitiesRef.current.find(e => e.id === id)?.value ?? id
    setLocalEntities(es => es.map(e => e.id === id
      ? { ...e, accepted: val, autoAccepted: false, decision_origin }
      : e))
    void entityWrite([id], () => updateEntity(jobId!, id, { accepted: val, decision_origin }))
      .then(res => {
        if (res.ok) return
        if (!res.latest) {
          reportWriteFailure(`An earlier decision on "${value}" was not saved; the newer one stands.`)
          return
        }
        alert(`The decision on "${value}" was not saved: ${errorDetail(res.error)}`)
        reportWriteFailure(`The decision on "${value}" was not saved; the page shows the server's copy again.`,
          () => setAccepted(id, val, bulk))
      })
  }
  // accept / reject / reset keep their identity (the keyboard effect and the
  // card handlers depend on it) and call the setAccepted of the latest render.
  const setAcceptedRef = useRef(setAccepted)
  useEffect(() => { setAcceptedRef.current = setAccepted })
  const accept = useCallback((id: string, bulk?: boolean) => setAcceptedRef.current(id, true, bulk), [])
  const reject = useCallback((id: string, bulk?: boolean) => setAcceptedRef.current(id, false, bulk), [])
  const reset  = useCallback((id: string) => setAcceptedRef.current(id, null), [])

  // ── triage table bulk (#718) ─────────────────────────────────────────────
  // The table's selection bulk runs the SAME per-row writes as the margin's
  // selection bulk (Marginalia.tsx): accept skips held rows (ADR-0082), and
  // every row goes through setAccepted, so a failure reverts the row and lands
  // in the same failure banner.  There is no second mutation path to diverge.
  const bulkEntities = (ids: string[], action: TriageAction) => {
    if (readOnly || ids.length === 0) return
    const held = new Set(localEntitiesRef.current.filter(heldPending).map(e => e.id))
    for (const id of ids) {
      if (action === 'accept' && held.has(id)) continue
      if (action === 'accept') accept(id, true)
      else if (action === 'reject') reject(id, true)
      else setAcceptedRef.current(id, null, true)
    }
  }

  // A row from the analyst's STIX bundle keeps its fields (ADR-0090): the server
  // answers 409.  The hint takes the same slot and timer as the "not in text" one.
  const hintFromBundle = (subject: string) => {
    if (notInTextTimer.current) clearTimeout(notInTextTimer.current)
    setNotInTextHint(`${subject} comes from your STIX bundle: accept or reject it; edit it in the source bundle`)
    notInTextTimer.current = setTimeout(() => setNotInTextHint(null), 3000)
  }

  const changeType = (id: string, entity_type: string) => {
    if (readOnly) return
    // Every entry point (chip, reader, type rail) lands here.
    const entity = localEntitiesRef.current.find(e => e.id === id)
    if (entity && isImported(entity.enrichment_status)) {
      hintFromBundle(`"${entity.value}"`)
      return
    }
    setLocalEntities(es => es.map(e => e.id === id ? { ...e, entity_type, ...editDecision(e), autoAccepted: false } : e))
    void entityWrite([id], () => updateEntity(jobId!, id, { entity_type })).then(res => {
      // An older change that fails while a newer one was sent is reported too (#1254).
      const note = changeTypeFailureNote(res, entity?.value ?? id)
      if (!note) return
      reportWriteFailure(note.message, note.canRetry ? () => changeType(id, entity_type) : undefined)
    })
  }

  const undoAutoAccept = () => {
    if (readOnly) return
    // The rows auto-accept holds, read before the screen changes.
    const ids = localEntitiesRef.current.filter(e => e.autoAccepted).map(e => e.id)
    if (ids.length === 0) return
    const chosen = new Set(ids)
    setLocalEntities(es => es.map(e => chosen.has(e.id)
      ? { ...e, accepted: null, autoAccepted: false, decision_origin: 'human_bulk' }
      : e))
    // Persist to the server — without these PATCH calls the entities remain
    // accepted=true in the DB and will re-appear as accepted on next page load.
    // One click over many rows: `human_bulk`, and — being a decision — it also
    // keeps auto-accept from ever re-accepting them.  One PATCH per row, so a
    // failure is per row: a row the server still holds as accepted comes back
    // on screen as auto-accepted, and the banner says how many did not undo (#706).
    // A row whose undo failed only because a newer decision (e.g. a reject) was
    // sent meanwhile is NOT "still accepted" — it shows that newer decision (#1251).
    void Promise.all(ids.map(id => entityWrite([id], () =>
      updateEntity(jobId!, id, { accepted: null, decision_origin: 'human_bulk' }))))
      .then(results => {
        const { failed } = tallyWriteFailures(results)
        if (failed > 0) {
          reportWriteFailure(
            `${failed} of ${ids.length} automatic acceptances could not be undone; they are still accepted.`,
            undoAutoAccept)
        }
      })
  }

  // ── bulk mutations (one API call per type, not N individual PATCHes) ──────
  /** Accept all pending entities of type `t` — local-first, single API call.
   *  Held rows (ADR-0082) stay pending: the server skips them too. */
  const acceptAllOfType = (t: string) => {
    // #1402: while the list is truncated the by-type perimeter is not the one the
    // analyst sees — the server answers 409; the rail disables the button, this is
    // the second guard.
    if (readOnly || entitiesTruncated) return
    const ids = localEntitiesRef.current
      .filter(e => e.entity_type === t && e.accepted === null && !heldPending(e))
      .map(e => e.id)
    const chosen = new Set(ids)
    setLocalEntities(es => es.map(e => chosen.has(e.id)
      ? { ...e, accepted: true, autoAccepted: false }
      : e))
    void entityWrite(ids, () => bulkUpdateEntities(jobId!, t, 'accept', 'pending')).then(res => {
      if (!res.ok) {
        reportWriteFailure(`Accepting the pending ${typeLabel(t)} was not saved; the page shows the server's copy again.`,
          () => acceptAllOfType(t))
      }
    })
  }

  /** Reject all pending entities of type `t` — local-first, single API call. */
  const rejectAllOfType = (t: string) => {
    if (readOnly || entitiesTruncated) return
    const ids = localEntitiesRef.current
      .filter(e => e.entity_type === t && e.accepted === null)
      .map(e => e.id)
    const chosen = new Set(ids)
    setLocalEntities(es => es.map(e => chosen.has(e.id)
      ? { ...e, accepted: false, autoAccepted: false }
      : e))
    void entityWrite(ids, () => bulkUpdateEntities(jobId!, t, 'reject', 'pending')).then(res => {
      if (!res.ok) {
        reportWriteFailure(`Rejecting the pending ${typeLabel(t)} was not saved; the page shows the server's copy again.`,
          () => rejectAllOfType(t))
      }
    })
  }

  const toggleType = (t: string) =>
    setActiveTypes(curr => curr.includes(t) ? curr.filter(x => x !== t) : [...curr, t])

  // ── relationship mutations ───────────────────────────────────────────────
  const setRelAccepted = (id: string, val: boolean | null) => {
    if (readOnly) return
    setLocalRels(rs => rs.map(r => r.id === id ? { ...r, accepted: val, decision_origin: 'human' } : r))
    // Use the always-current ref so we never read stale localRels from a closure
    if (!localRelsRef.current.find(r => r.id === id)?._localOnly) {
      void relWrite([id], () => updateRelationship(jobId!, id, { accepted: val }))
        .then(res => reportRelWrite(res, 'Could not update relationship', () => setRelAccepted(id, val)))
    }
  }

  // A review group — every relationship sharing a target — in one call
  // (ADR-0065).  `human_bulk`, like the entity groups: calibration does not
  // read it.
  const setRelsBulk = (ids: string[], action: BulkAction) => {
    if (readOnly) return
    const val = action === 'accept' ? true : action === 'reject' ? false : null
    // A held claim (ADR-0082) is accepted on its own card only; the server
    // skips it too.  Rejecting a group may include it.
    if (action === 'accept') {
      const held = new Set(localRelsRef.current.filter(heldPending).map(r => r.id))
      ids = ids.filter(id => !held.has(id))
    }
    const chosen = new Set(ids)
    setLocalRels(rs => rs.map(r => chosen.has(r.id) ? { ...r, accepted: val, decision_origin: 'human_bulk' } : r))
    const stored = ids.filter(id => !localRelsRef.current.find(r => r.id === id)?._localOnly)
    if (stored.length) {
      void relWrite(stored, () => bulkUpdateRelationships(jobId!, stored, action))
        .then(res => reportRelWrite(res, 'Could not update these relationships', () => setRelsBulk(stored, action)))
    }
  }

  const setRelType = (id: string, relationship_type: string) => {
    if (readOnly) return
    const rel = localRelsRef.current.find(r => r.id === id)
    if (rel && isImported(rel.enrichment_status)) {
      hintFromBundle(`"${rel.source_value} → ${rel.target_value}"`)
      return
    }
    setLocalRels(rs => rs.map(r => r.id === id ? { ...r, relationship_type, ...editDecision(r) } : r))
    if (!rel?._localOnly) {
      void relWrite([id], () => updateRelationship(jobId!, id, { relationship_type }).then(saved => {
        // ADR-0146: a held generic link named here is accepted by this same write.
        // Show the server's answer now, not when the list reloads.
        if (rel && heldPending(rel) && saved.accepted === true) {
          setLocalRels(rs => rs.map(r => r.id === id ? { ...r, accepted: true, decision_origin: saved.decision_origin } : r))
        }
      }))
        .then(res => reportRelWrite(res, 'Could not update relationship', () => setRelType(id, relationship_type)))
    }
  }

  // Only the bound that changed is sent (ADR-0063 §9): the API turns each bound
  // it receives into the analyst's date, replacing the model's.
  const setRelDates = (id: string, patch: DatePatch) => {
    if (readOnly) return
    const rel = localRelsRef.current.find(r => r.id === id)
    if (rel && isImported(rel.enrichment_status)) {
      hintFromBundle(`"${rel.source_value} → ${rel.target_value}"`)
      return
    }
    setLocalRels(rs => rs.map(r => r.id === id ? { ...r, ...patch, ...editDecision(r) } : r))
    if (!rel?._localOnly) {
      void relWrite([id], () => updateRelationship(jobId!, id, patch))
        .then(res => reportRelWrite(res, 'Could not update relationship', () => setRelDates(id, patch)))
    }
  }

  const createRel = ({ src, tgt, type, evidence }: { src: string; tgt: string; type: string; evidence: string }) => {
    if (readOnly) return
    setRelCreator(null)
    createRelMutation.mutate({
      source_value: src,
      relationship_type: type,
      target_value: tgt,
      confidence: 1.0,   // API expects 0.0–1.0 scale; was wrongly 100
      evidence_text: evidence || null,
    })
  }

  // ── hover grace timer ─────────────────────────────────────────────────────
  const hoverTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const showHover = (id: string, x: number, y: number, bottom?: number) => {
    if (hoverTimerRef.current) { clearTimeout(hoverTimerRef.current); hoverTimerRef.current = null }
    setHoverEntity({ id, x, y, bottom })
  }
  const scheduleHide = (delay = 220) => {
    if (hoverTimerRef.current) clearTimeout(hoverTimerRef.current)
    hoverTimerRef.current = setTimeout(() => setHoverEntity(null), delay)
  }
  const cancelHide = () => {
    if (hoverTimerRef.current) { clearTimeout(hoverTimerRef.current); hoverTimerRef.current = null }
  }

  // ── drag-to-relate ───────────────────────────────────────────────────────
  // The window listeners of the drag in progress.  They go on release, on a
  // cancelled pointer and when the page unmounts, so none outlives the drag (#816).
  const dragListenersRef = useRef<{ move: (e: PointerEvent) => void; end: (e: PointerEvent) => void; cancel: () => void } | null>(null)
  const detachDragListeners = useCallback(() => {
    const l = dragListenersRef.current
    if (!l) return
    window.removeEventListener('pointermove', l.move)
    window.removeEventListener('pointerup', l.end)
    window.removeEventListener('pointercancel', l.cancel)
    dragListenersRef.current = null
  }, [])

  const onMarkDragStart = (eid: string, fromPoint: Point, evt: PointerEvent) => {
    if (readOnly) return
    detachDragListeners()
    let moved = false
    const startX = evt.clientX, startY = evt.clientY
    dragStateRef.current = { srcId: eid, from: fromPoint, to: fromPoint }

    const onMove = (e: PointerEvent) => {
      if (!moved && Math.hypot(e.clientX - startX, e.clientY - startY) > 8) {
        moved = true; setHoverEntity(null)
      }
      if (moved) {
        const next = { srcId: eid, from: fromPoint, to: { x: e.clientX, y: e.clientY } }
        dragStateRef.current = next
        setDragState(next)
      }
    }
    const onUp = (e: PointerEvent) => {
      detachDragListeners()
      if (!moved) { dragStateRef.current = null; setDragState(null); return }
      const el = document.elementFromPoint(e.clientX, e.clientY)
      const mark = el?.closest('mark[data-eid]')
      const tgtId = (mark as HTMLElement)?.dataset?.eid
      dragStateRef.current = null; setDragState(null)
      if (tgtId && tgtId !== eid) {
        // The text the drag selected on its way is not a second request: the mouseup
        // that follows would read it and open another panel (#1600).
        window.getSelection()?.removeAllRanges()
        setPopover(null)
        setRelCreator({ srcId: eid, tgtId, x: e.clientX, y: e.clientY })
      }
    }
    // A cancelled pointer ends the drag without relating anything.
    const onCancel = () => {
      detachDragListeners()
      dragStateRef.current = null; setDragState(null)
    }
    dragListenersRef.current = { move: onMove, end: onUp, cancel: onCancel }
    window.addEventListener('pointermove', onMove)
    window.addEventListener('pointerup', onUp)
    window.addEventListener('pointercancel', onCancel)
  }

  // ── shift-click to relate ─────────────────────────────────────────────────
  const openRelCreatorFromShiftClick = (eid: string, x: number, y: number) => {
    if (readOnly) return
    if (!relCreator) {
      setRelCreator({ srcId: eid, x, y })
    } else if (!relCreator.tgtId && relCreator.srcId !== eid) {
      setRelCreator({ ...relCreator, tgtId: eid, x, y })
    } else {
      setRelCreator({ srcId: eid, x, y })
    }
  }

  // ── passages the model did not read, or found nothing in (#1381) ──────────
  // Reads only: nothing is sent to the server.
  const unread = useMemo(() => unreadPassages(job?.stages, job?.report_text ?? ''), [job?.stages, job?.report_text])
  const [passageFilter, setPassageFilter] = useState<PassageFilter>('unread')
  const [passageAt, setPassageAt] = useState<number | null>(null)
  const [passageScroll, setPassageScroll] = useState<number | null>(null)
  // Nothing is walked nor marked when no passage was read: the banner says it once.
  const passageWalk = useMemo(() => typeof unread === 'string' || unread.noneRead
    ? []
    : unread.items.filter(p => p.ranges && filterOf(p.state) === passageFilter),
  [unread, passageFilter])
  const passageMarks = useMemo((): PassageMark[] | undefined => {
    if (!passageWalk.length) return undefined
    return passageWalk
      .flatMap((p, key) => p.ranges!.map(([start, end]) =>
        ({ start, end, key, kind: passageFilter, title: passageLabel(p.state, p.reason) })))
      .sort((a, b) => a.start - b.start)
  }, [passageWalk, passageFilter])

  const stepPassage = useCallback((dir: 1 | -1) => {
    const n = passageWalk.length
    if (!n) return
    const to = passageAt === null || passageAt >= n ? (dir === 1 ? 0 : n - 1) : (passageAt + dir + n) % n
    setViewMode('text')
    setPassageAt(to)
    setPassageScroll(to)
  }, [passageWalk, passageAt])
  const passageShown = useCallback(() => setPassageScroll(null), [])
  const filterPassages = (filter: PassageFilter) => {
    setPassageFilter(filter)
    setPassageAt(null)
  }

  // ── keyboard navigation ───────────────────────────────────────────────────
  // J/K walk the entities on screen (docEntities, so the type filter applies),
  // in the order their value first appears in the text, whatever its case (#448).
  const orderedEntityIds = useMemo(() => {
    const text = (job?.report_text ?? '').toLowerCase()
    return [...docEntities]
      .sort((a, b) => {
        const ai = text.indexOf(a.value.toLowerCase())
        const bi = text.indexOf(b.value.toLowerCase())
        return (ai === -1 ? 9e9 : ai) - (bi === -1 ? 9e9 : bi)
      })
      .map(e => e.id)
  }, [docEntities, job?.report_text])

  // #1248: always-current snapshot of the navigation inputs, so goNextPending can
  // compute from the latest committed render even when called from a stale handler.
  const navRef = useRef({ focusedId, orderedEntityIds, docEntities })
  useEffect(() => { navRef.current = { focusedId, orderedEntityIds, docEntities } },
    [focusedId, orderedEntityIds, docEntities])

  const goNextPending = useCallback((dir: 1 | -1) => {
    // #1248: read the latest committed state through a ref, so a keyboard handler
    // installed by an older render still walks from the current focus and list.
    const { focusedId: fid, orderedEntityIds: ids, docEntities: ents } = navRef.current
    const N = ids.length
    const startIdx = fid ? ids.indexOf(fid) : -1
    for (let i = 1; i <= N; i++) {
      const k = ((startIdx + dir * i) % N + N) % N
      const e = ents.find(x => x.id === ids[k])
      if (e?.accepted === null) { setFocusedId(ids[k]); return }
    }
  }, [])

  // #1248: the last (entity, key) pair decided from the keyboard.  A write key
  // pressed twice before the re-render (same entity, same key) is ignored, so a
  // double appui sends a single PATCH; a different key on the same entity
  // (a then u) is a different decision and still goes out.  The ref is read at
  // event time, so it guards even the handler installed by the previous render.
  const lastKeyDecision = useRef<{ id: string; key: string } | null>(null)
  // A new focus re-arms the guard (the entity was left, another one is focused).
  useEffect(() => { lastKeyDecision.current = null }, [focusedId])
  const takeKeyDecision = useCallback((key: string, id: string): boolean => {
    const last = lastKeyDecision.current
    if (last && last.id === id && last.key === key) return false
    lastKeyDecision.current = { id, key }
    return true
  }, [])

  const jumpToValue = (value: string, relId?: string) => {
    const match = localEntities.find(e => e.value === value)
    if (match) setFocusedId(match.id)
    setFocusedRelId(relId ?? null)
  }

  // ── finalize ──────────────────────────────────────────────────────────────
  // Declared before the keyboard effect so the dep array reference is valid.
  const handleFinalize = useCallback(async () => {
    if (!jobId || readOnly) return
    // #1248: one finalize at a time — a second press (double appui, key held down)
    // while one is already running is ignored, so no second POST /finalize goes out.
    if (finalizeInFlight.current) return
    finalizeInFlight.current = true
    // Cancel any pending auto-finalize — manual takes precedence and, unlike
    // the quick auto-finalize, completes the report.
    if (autoFinalizeTimer.current) clearTimeout(autoFinalizeTimer.current)
    autoFinalizeTimer.current = null
    setFinalizing(true)
    try {
      // An edit already sent is part of this bundle: its answer marks the page dirty
      // (markDirty), so wait for it before taking the edit count below.  Nothing
      // pending: no await, so the finalize goes out in the same tick as the press.
      const writing = () => qc.isMutating() > 0 || writesInFlight.current > 0
      if (writing()) await waitWhile(writing)
      // An answer received in that wait re-armed the auto-finalize timer; this full finalize covers it.
      if (autoFinalizeTimer.current) clearTimeout(autoFinalizeTimer.current)
      autoFinalizeTimer.current = null
      const seq = editSeqRef.current
      await finalizeJob(jobId)   // 202 (#1063): the rebuild is queued, the request does not run it
      // Wait for the worker's rebuild to publish (or refuse) the bundle before
      // reading the outcome.  #1256: the answer is checked, never swallowed — a
      // timeout (false) or a failed status poll means the rebuild did not publish,
      // and the page must not claim a completion the server never made.
      // Aborted on unmount (#1231): leaving the page stops the poll.
      const cur = await waitForBundleCurrent(jobId, { signal: newPollSignal() }).catch(() => false)
      qc.invalidateQueries({ queryKey: ['jobs'] })
      qc.invalidateQueries({ queryKey: ['bundle', jobId] })
      qc.invalidateQueries({ queryKey: ['bundle-ledger', jobId] })
      // #1261: the validation badge and the Export to OpenCTI button read the
      // bundle meta (verdict, unreviewed counts) — refetch it with the rest.
      qc.invalidateQueries({ queryKey: ['bundleMeta', jobId] })
      qc.invalidateQueries({ queryKey: ['unlinked-malware', jobId] })
      // The page was left during the wait (#1231): no outcome to report.
      if (pollSignal().aborted) return
      // From here the finalize's outcome is the freshest freshness information:
      // a late mount-time status answer must not overwrite it (#1360 race).
      bundleStatusSeqRef.current += 1
      // A refused rebuild is stored, not served: reading the bundle says so (409).
      let refused: BundleRefusedError | null = null
      try {
        await fetchBundle(jobId)   // without its attached files (#1405): only the answer matters
      } catch (e) {
        if (e instanceof BundleRefusedError) refused = e
        else throw e   // a 500 reading the bundle is a failure, not a completion (#1256)
      }
      // Confirm the outcome on the server: re-read the job, only a 'completed'
      // status counts (#1256).
      let serverStatus: string | null = null
      try { serverStatus = (await fetchJob(jobId)).status } catch { serverStatus = null }
      switch (decideFinalizeOutcome({ bundleCurrent: cur, refused: refused?.summary() ?? null, serverStatus })) {
        case 'refused':
          // The server did not complete the report (one it had completed is back
          // in review); the refused bundle is stored but not served.
          qc.invalidateQueries({ queryKey: ['job', jobId] })
          setBundleStale(true)
          alert(`Report not completed. ${refused!.summary()}`)
          break
        case 'not-current':
          // The rebuild did not publish in time (timeout) or the status poll
          // failed: the stored bundle may be the old one — keep the page
          // outdated and say so instead of showing "Completed".
          qc.invalidateQueries({ queryKey: ['job', jobId] })
          setBundleStale(true)
          alert('The rebuild did not finish in time — the bundle is still outdated. Run Finalize again once the server has caught up.')
          break
        case 'not-confirmed':
          // The bundle is current but the server did not report the job completed
          // (or its status could not be re-read): no "Completed", no download.
          qc.invalidateQueries({ queryKey: ['job', jobId] })
          setBundleStale(true)
          alert(serverStatus
            ? `Report not completed (server status: ${serverStatus}).`
            : 'Could not confirm the report status on the server — not marked completed.')
          break
        case 'completed': {
          // The server marks the report completed; the breadcrumb follows without
          // refetching the whole report text.
          qc.setQueryData<Job>(['job', jobId], j => j && { ...j, status: 'completed' })
          // An edit made while the finalize was in flight is not in this bundle (#809):
          // the page stays outdated and keeps "Complete Review" until the next rebuild.
          if (editSeqRef.current === seq) {
            setBundleStale(false)      // bundle is now definitively current
            setBundleStatusCheck('ok') // the finalize's own status poll confirmed it (#1360)
            setReviewCompleted(true)   // flips the primary button to "Download STIX"
          }
          // Stay on the page — the bundle is downloadable in place. A brief toast
          // confirms completion. The report is marked "Completed" server-side and
          // will appear in the Completed column when the user returns to the dashboard.
          setFinalized(true)
          if (finalizedTimer.current) clearTimeout(finalizedTimer.current)
          finalizedTimer.current = setTimeout(() => {
            finalizedTimer.current = null
            setFinalized(false)
          }, 2600)
          break
        }
      }
    } catch (e) {
      // #1256: a failed finalize never leaves the page claiming a current bundle.
      setBundleStale(true)
      if (e instanceof BundleRefusedError) {
        // The server did not complete the report (one it had completed is back
        // in review); the refused bundle is stored but not served.
        qc.invalidateQueries({ queryKey: ['jobs'] })
        qc.invalidateQueries({ queryKey: ['job', jobId] })
        alert(`Report not completed. ${e.summary()}`)
      } else {
        alert('Finalize failed — check server logs')
      }
    } finally {
      finalizeInFlight.current = false
      setFinalizing(false)
    }
  }, [jobId, qc, readOnly, newPollSignal, pollSignal])

  // ── download the finalized STIX bundle ────────────────────────────────────
  // Available once the review is completed; the bundle is guaranteed current in
  // that state (any edit sets bundleStale, which hides the buttons again —
  // #1257). Declared before the keyboard effect so the dep array reference is valid.
  // `mode` (ADR-0111, #929) picks the export: undefined = the stored one, or
  // 'reviewed_only'. A bundle whose verdict is not `validated` (unverified or
  // unknown, #930) is never downloaded silently: the analyst confirms first —
  // the verdict also travels in the file (x_ctiparsor_validation).
  const [revalidating, setRevalidating] = useState(false)
  // #690/#687: the rerun dialog and the compare view.
  const [rerunOpen, setRerunOpen] = useState(false)
  const [compareOpen, setCompareOpen] = useState(false)
  const handleDownload = useCallback(async (mode?: ExportMode) => {
    if (!jobId) return
    // #1360: the click and the F key follow the same rule — no download while the
    // stored bundle's freshness is not confirmed current (mount check still
    // pending or failed, or an edit marked the bundle stale since).
    if (bundleStale) {
      alert(bundleStatusCheck === 'error'
        ? 'The bundle freshness could not be confirmed (the status request failed) — not downloading until it is.'
        : 'The stored bundle may be outdated — not downloading until its freshness is confirmed current.')
      return
    }
    const verdict = bundleMeta?.validation
    if (verdict === 'unverified' || verdict === 'unknown') {
      const what = mode === 'reviewed_only' ? 'the accepted-only export' : mode === 'human_only' ? 'the human-reviewed export' : 'this bundle'
      if (!window.confirm(
        `This bundle's validation verdict is "${verdict}" — ` +
        (verdict === 'unverified'
          ? 'the STIX 2.1 JSON schemas were missing when it was validated (only the stix2 library checked it).'
          : 'no verdict was recorded for it (it was built before verdicts were stored).') +
        `\n\nDownload ${what} anyway? The file will say "${verdict}" (x_ctiparsor_validation).`,
      )) return
    }
    try {
      await downloadBundle(jobId, job?.original_filename, mode)
    } catch (e) {
      alert(e instanceof BundleRefusedError ? e.summary() : 'Bundle not yet available')
    }
  }, [jobId, job?.original_filename, bundleMeta?.validation, bundleStale, bundleStatusCheck])

  // ── the signed export (#692): the server's own bytes, never written again here ──
  const handleDownloadSigned = useCallback(async () => {
    if (!jobId) return
    try {
      const { blob, filename } = await downloadSignedBundle(jobId)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      try {
        a.href = url
        a.download = filename
        document.body.appendChild(a)
        a.click()
      } finally {
        a.remove()
        setTimeout(() => URL.revokeObjectURL(url), 100)
      }
    } catch (e) {
      alert(e instanceof BundleRefusedError ? e.summary() : errorDetail(e))
    }
  }, [jobId])

  // ── revalidate an `unknown` bundle (ADR-0111, #930) ────────────────────────
  // A quick finalize rebuilds and re-judges the bundle instead of leaving the
  // report in the "no verdict recorded" state.
  const handleRevalidate = useCallback(async () => {
    if (!jobId || revalidating) return
    setRevalidating(true)
    try {
      await finalizeJobQuick(jobId)   // 202 (#1063)
      // #1256: check the wait's answer — a timeout (false) means the rebuild did
      // not publish; the stored bundle stays outdated and the analyst is told.
      // Aborted on unmount (#1231): leaving the page stops the poll.
      const seq = editSeqRef.current
      const cur = await waitForBundleCurrent(jobId, { signal: newPollSignal() }).catch(() => false)
      qc.invalidateQueries({ queryKey: ['bundleMeta', jobId] })
      qc.invalidateQueries({ queryKey: ['unlinked-malware', jobId] })
      qc.invalidateQueries({ queryKey: ['bundle', jobId] })
      qc.invalidateQueries({ queryKey: ['jobs'] })
      qc.invalidateQueries({ queryKey: ['job', jobId] })
      if (pollSignal().aborted) return   // a page left during the wait is no timeout (#1231)
      bundleStatusSeqRef.current += 1
      if (cur && editSeqRef.current === seq) {
        // The rebuild published: the bundle is current again — same rule as the
        // auto-finalize, the check state included (#1360: the mount check had
        // left the page stale, a confirmed revalidate must clear it).
        setBundleStale(false)
        setBundleStatusCheck('ok')
      } else if (!cur) {
        setBundleStale(true)
        alert('The rebuild did not finish in time — the bundle may be outdated. Run Finalize again once the server has caught up.')
      }
    } catch {
      bundleStatusSeqRef.current += 1
      setBundleStale(true)
      alert('Revalidation failed — check server logs')
    } finally {
      setRevalidating(false)
    }
  }, [jobId, revalidating, qc, newPollSignal, pollSignal])

  // ── export the readable summary (ADR-0114) ───────────────────────────────
  // The Markdown downloads; the printable HTML opens in a new tab (Ctrl+P
  // there). Both are reads, so a reader sees the buttons too.
  const handleDownloadSummary = useCallback(() => {
    if (!jobId) return
    const a = document.createElement('a')
    a.href = summaryUrl(jobId, 'markdown')
    a.download = summaryFilename(job?.original_filename)
    document.body.appendChild(a); a.click()
    document.body.removeChild(a)
  }, [jobId, job?.original_filename])

  const handlePrintSummary = useCallback(() => {
    if (!jobId) return
    window.open(summaryUrl(jobId, 'html'), '_blank', 'noopener')
  }, [jobId])

  const handleDownloadNavigator = useCallback(async (domain: NavigatorDomain) => {
    if (!jobId || navigatorInFlight.current) return
    navigatorInFlight.current = true
    setDownloadingNavigator(true)
    try {
      const { blob, filename, empty, skipped } = await downloadNavigatorLayer(jobId, domain, job?.original_filename)
      const a = document.createElement('a')
      const url = URL.createObjectURL(blob)
      try {
        a.href = url
        a.download = filename
        document.body.appendChild(a)
        a.click()
      } finally {
        a.remove()
        setTimeout(() => URL.revokeObjectURL(url), 100)
      }
      if (empty) {
        const skippedNotice = skipped > 0 ? ` ${skipped} attack-patterns skipped.` : ''
        alert(`No ATT&CK techniques for ${NAVIGATOR_DOMAINS[domain]}: the layer is empty.${skippedNotice}`)
      }
    } catch (e) {
      alert(e instanceof BundleRefusedError ? e.summary() : errorDetail(e))
    } finally {
      navigatorInFlight.current = false
      setDownloadingNavigator(false)
    }
  }, [jobId, job?.original_filename])

  // ── download all detected Sigma rules (ZIP) ───────────────────────────────
  // The server builds the archive on the fly (can be tens of MB), so we fetch it
  // with an explicit loading state rather than a bare anchor click — the button
  // shows a spinner and the user gets an error if it fails, instead of silence.
  const handleDownloadSigma = useCallback(async () => {
    if (!jobId || sigmaRuleCount === 0 || downloadingSigma) return
    setDownloadingSigma(true)
    try {
      // The streaming GET rebuilds the archive from the report's OWN rules and
      // knows nothing about promotions, so once anything has been promoted the
      // explicit id list is the only correct request — otherwise the ZIP
      // silently omits exactly the rules the analyst chose to add.
      const res = promotedExtra.length === 0
        ? await apiFetch(detectionsExportUrl(jobId))
        : await apiFetch(`/api/jobs/${encodeURIComponent(jobId)}/detections/export`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              rule_ids: [...coverageIds, ...promotedExtra],
            }),
          })
      if (!res.ok) throw new Error(`${res.status}`)
      const blob = await res.blob()
      // Prefer the server-provided filename from Content-Disposition.
      const disp = res.headers.get('content-disposition') ?? ''
      const match = /filename="?([^"]+)"?/.exec(disp)
      const filename = match?.[1]
        ?? `${(job?.original_filename ?? 'report').replace(/\.[^.]+$/, '')}_sigma_rules.zip`
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url; a.download = filename
      try {
        document.body.appendChild(a); a.click()
      } finally {
        // Revoked whatever the click did (#1098.3); deferred — revoking
        // synchronously after click() breaks Firefox.
        a.remove()
        setTimeout(() => URL.revokeObjectURL(url), 100)
      }
    } catch {
      alert('Could not build the Sigma rule archive — check server logs.')
    } finally {
      setDownloadingSigma(false)
    }
  }, [jobId, sigmaRuleCount, downloadingSigma, job?.original_filename,
      promotedExtra, coverageIds])

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement).tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (e.target as HTMLElement).isContentEditable) return
      if (e.ctrlKey || e.metaKey || e.altKey) return
      if (e.key === '?')                              { setKbdOpen(true); e.preventDefault() }
      else if (e.key === 'Escape')                    { setKbdOpen(false); setFocusedId(null); setDrawer(null) }
      else if (e.key === 'j' || e.key === 'ArrowDown') { goNextPending(1); e.preventDefault() }
      else if (e.key === 'k' || e.key === 'ArrowUp')  { goNextPending(-1); e.preventDefault() }
      else if (e.key === 'n' || e.key === 'N') {
        // The jump scrolls the text: not behind an open window (#1381).
        if (document.querySelector('[role="dialog"], dialog[open], .kbd-overlay, .rc-backdrop')) return
        stepPassage(e.shiftKey ? -1 : 1)
        e.preventDefault()
      }
      // The keys that write are not taken by a reader (#707); the others read.
      // #1248: a write key repeated on the same entity before the re-render is
      // ignored (takeKeyDecision) — one PATCH per press, not two.
      else if (!readOnly && focusedId && (e.key === 'a' || e.key === 'A')) { if (takeKeyDecision('a', focusedId)) { accept(focusedId); goNextPending(1) } }
      else if (!readOnly && focusedId && (e.key === 'r' || e.key === 'R')) { if (takeKeyDecision('r', focusedId)) { reject(focusedId); goNextPending(1) } }
      else if (!readOnly && focusedId && (e.key === 'u' || e.key === 'U')) { if (takeKeyDecision('u', focusedId)) { reset(focusedId) } }
      else if (e.key === 'g' || e.key === 'G')        { navigate(`/graph/${jobId}`) }
      else if (e.key === 'c' || e.key === 'C')        { navigate(`/coverage/${jobId}`) }
      else if (e.key === 'f' || e.key === 'F')        { reviewCompletedShown ? handleDownload() : handleFinalize() }
    }
    window.addEventListener('keydown', handler)
    return () => window.removeEventListener('keydown', handler)
  }, [focusedId, orderedEntityIds, goNextPending, handleFinalize, handleDownload, reviewCompletedShown,
      accept, reject, reset, navigate, jobId, readOnly, takeKeyDecision, stepPassage])

  // ── auto-finalize (debounced) ─────────────────────────────────────────────
  //
  // Every entity/relationship mutation calls markDirty(), which:
  //   1. Sets bundleStale=true so the TopChrome shows "⚠ Bundle outdated"
  //   2. Resets a 4-second debounce timer
  // When the timer fires (4 s of no further changes), triggerAutoFinalize()
  // calls POST /finalize?quick=true (rebuilds the bundle, leaves the status alone).
  // On success, bundleStale resets to false → "✓ Bundle current".

  const triggerAutoFinalize = async () => {
    // Fired: nothing is pending any more, so leaving the page rebuilds nothing.
    autoFinalizeTimer.current = null
    if (!jobId) return
    setAutoFinalizing(true)
    const seq = editSeqRef.current
    try {
      await finalizeJobQuick(jobId)   // 202 (#1063): the rebuild is queued
      // Wait until the worker published the bundle, then refresh what reads it.
      // #1256: the answer is checked — a timeout (false) or a failed poll means
      // the rebuild did not publish, so the bundle stays outdated.
      // Aborted on unmount (#1231): leaving the page stops the poll.
      const cur = await waitForBundleCurrent(jobId, { signal: newPollSignal() }).catch(() => false)
      qc.invalidateQueries({ queryKey: ['jobs'] })
      qc.invalidateQueries({ queryKey: ['bundle', jobId] })
      qc.invalidateQueries({ queryKey: ['bundle-ledger', jobId] })
      // #1261: same as handleFinalize — the verdict badge / Export to OpenCTI
      // read ['bundleMeta', jobId] and would stay stale until a reload.
      qc.invalidateQueries({ queryKey: ['bundleMeta', jobId] })
      qc.invalidateQueries({ queryKey: ['unlinked-malware', jobId] })
      // An edit during the rebuild has its own debounce timer, so the bundle is
      // rebuilt again; until then it stays outdated (#809).  Neither does a
      // rebuild that did not publish (#1256): bundleStale is not cleared.
      if (cur && editSeqRef.current === seq) {
        bundleStatusSeqRef.current += 1
        setBundleStale(false)
        setBundleStatusCheck('ok')   // the rebuild's status poll confirmed freshness (#1360)
      }
    } catch {
      // Non-blocking — keep stale=true so the user knows the bundle is outdated.
      // They can always click the manual Finalize button.
    } finally {
      setAutoFinalizing(false)
    }
  }

  const markDirty = () => {
    // editSeqRef alone guards the late status answer's stale flag here; the check
    // STATE is still recorded when the answer lands (a check did answer) — only a
    // server-confirmed outcome (bundleStatusSeqRef) discards the whole answer.
    editSeqRef.current += 1
    setBundleStale(true)
    // A STIX object changed/was added → the completed bundle is no longer in
    // sync with the report, so revert the button to "Complete Review".
    setReviewCompleted(false)
    if (autoFinalizeTimer.current) clearTimeout(autoFinalizeTimer.current)
    autoFinalizeTimer.current = setTimeout(triggerAutoFinalize, 4000)
  }

  // Cancel all pending timers when the component unmounts to prevent calling
  // setState after unmount (React 18 Strict Mode logs these as errors).  A
  // pending bundle rebuild still runs on the way out, as useDebouncedFinalize does.
  useEffect(() => () => {
    // Unmounting aborts the /bundle/status polls still in flight (#1231).
    pollAbortRef.current.abort()
    if (autoFinalizeTimer.current) {
      clearTimeout(autoFinalizeTimer.current)
      if (jobId) void finalizeJobQuick(jobId).catch(() => {})
    }
    if (hoverTimerRef.current)     clearTimeout(hoverTimerRef.current)
    if (notInTextTimer.current)    clearTimeout(notInTextTimer.current)
    if (finalizedTimer.current)    clearTimeout(finalizedTimer.current)
    detachDragListeners()
  }, [jobId, detachDragListeners])

  // ── "not found verbatim" hint ─────────────────────────────────────────────
  // LLM-extracted entities (malware/actor/TTP/campaign names) are paraphrased
  // from context and often don't appear verbatim in the source text.  Shared by
  // the Text view and the Source view so both give the same self-dismissing hint.
  // Reads localEntitiesRef so the callback keeps its identity across decisions:
  // a new one reruns the reader's focus effect and repeats the hint.
  const handleEntityNotInText = useCallback((id: string) => {
    const entity = localEntitiesRef.current.find(e => e.id === id)
    if (!entity) return
    if (notInTextTimer.current) clearTimeout(notInTextTimer.current)
    // ADR-0090: a row the analyst's own bundle supplied is not in the text by
    // definition, so the hint says where it comes from instead.
    setNotInTextHint(entity.enrichment_status === 'baseline_only'
      ? `"${entity.value}" comes from your STIX bundle; it is not in the report text`
      : `"${entity.value}" not found verbatim in document text`)
    notInTextTimer.current = setTimeout(() => setNotInTextHint(null), 3000)
  }, [])

  // The Marginalia's focus.  A bundle-only row gets the same hint here: the PDF
  // viewer never reports a missing occurrence, so nothing else would say it.
  const focusFromMargin = (id: string) => {
    setFocusedId(id)
    if (localEntities.find(e => e.id === id)?.enrichment_status === 'baseline_only') handleEntityNotInText(id)
  }

  // ── create entity from text selection ────────────────────────────────────
  // value = technique name (ATT&CK) or selected text (other types)
  const finishCreate = (value: string, type: string, mitreId?: string) => {
    if (readOnly) return
    createEntityMutation.mutate({
      value, entity_type: type,
      context: '', confidence: 1.0, source: 'manual', mitre_id: mitreId ?? null,
      // The occurrence that was selected, whatever name the entity gets (#1396).
      selection: popover?.selection,
    })
    setPopover(null)
  }

  // ── load failure / loading ────────────────────────────────────────────────
  if (jobFailed || entFailed || relsFailed) {
    const retry = () => {
      if (jobFailed)  refetchJob()
      if (entFailed)  refetchEntities()
      if (relsFailed) refetchRels()
    }
    return (
      <div className="review-loading review-failed" role="alert">
        <strong>Could not load this report</strong>
        <span className="review-failed-detail">
          {errorDetail(jobError ?? entError ?? relsError)}
        </span>
        <span className="review-failed-detail">
          Nothing is shown rather than an empty report: the server did not answer.
        </span>
        <div className="review-failed-actions">
          <button className="btn-primary" onClick={retry}>Retry</button>
          <button className="btn-ghost" onClick={() => navigate('/dashboard')}>Back to dashboard</button>
        </div>
      </div>
    )
  }

  if (jobLoading || entLoading || relsLoading) {
    return (
      <div className="review-loading">
        <Loader2 size={22} className="animate-spin" />
        Loading…
      </div>
    )
  }

  const relEvidence = relInDoc
    ? localRels.filter(r => r.accepted !== false).map(r => r.evidence_text ?? '').filter(Boolean)
    : []

  return (
    <ReadOnlyContext.Provider value={readOnly}>
    <div className="app">
      {/* ── top chrome ── */}
      <TopChrome
        title={job?.original_filename ?? ''}
        status={job?.status}
        pendingCount={counts.pending}
        finalizing={finalizing}
        onBack={() => navigate('/dashboard')}
        onGraph={() => navigate(`/graph/${jobId}`)}
        onCoverage={() => navigate(`/coverage/${jobId}`)}
        onFinalize={handleFinalize}
        onDownload={handleDownload}
        onDownloadSigned={!readOnly && bundleMeta?.signed_export ? handleDownloadSigned : undefined}
        onDownloadSummary={handleDownloadSummary}
        onPrintSummary={handlePrintSummary}
        onDownloadNavigator={jobId ? handleDownloadNavigator : undefined}
        navigatorDownloading={downloadingNavigator}
        bundleValidation={bundleMeta?.validation ?? null}
        unreviewed={bundleMeta?.unreviewed ?? null}
        acceptedUnread={acceptedUnreadCount}
        onRevalidate={readOnly ? undefined : handleRevalidate}
        revalidating={revalidating}
        onDownloadSigma={handleDownloadSigma}
        sigmaRuleCount={sigmaRuleCount}
        sigmaDownloading={downloadingSigma}
        reviewCompleted={reviewCompletedShown}
        bundleStale={bundleStale}
        bundleStatusCheck={bundleStatusCheck}
        autoFinalizing={autoFinalizing}
        onRerun={readOnly ? undefined : () => setRerunOpen(true)}
        onCompare={() => setCompareOpen(true)}
      />
      <RerunButton jobId={jobId ?? ''} open={rerunOpen} onClose={() => setRerunOpen(false)}
                   onRerun={result => navigate(`/review/${result.job_id}`)} />
      <ComparePanel jobId={jobId ?? ''} open={compareOpen} onClose={() => setCompareOpen(false)} />

      {/* ── pipeline ribbon ── */}
      {showRibbon && (
        <PipelineRibbon
          filename={job?.original_filename ?? ''}
          counts={counts}
          stageInfo={stageInfo}
          enrichment={job?.pipeline_mode === 'enrich' ? job.enrichment : undefined}
        />
      )}

      {/* ── enrich: nothing for CTIParsor to add (ADR-0090) ── */}
      {enrichAllCovered && (
        <div
          role="status"
          style={{
            padding: '8px 22px', fontSize: 12.5, color: 'var(--ink-3)',
            background: 'var(--bg-soft)', borderBottom: '1px solid var(--rule)',
            flexShrink: 0,
          }}
        >
          The supplied STIX bundle already covers everything CTIParsor found in this report.
        </div>
      )}

      {/* ── no LLM on this report (ADR-0112) ── */}
      <LlmReportBanner stages={job?.stages} />

      {/* ── stages that failed, were degraded or were refused ── */}
      <StageRefusals stages={job?.stages} />

      {/* ── a report outside the qualified language (#685) ── */}
      <LanguageNotice stages={job?.stages} />

      {/* ── stages that read the document only in part (#940) ── */}
      <PartialReads stages={job?.stages} />

      {/* ── passages the model did not read, or found nothing in (#1381) ── */}
      <PassagesToCheck
        stages={job?.stages}
        unread={unread}
        filter={passageFilter}
        onFilter={filterPassages}
        walk={passageWalk}
        current={passageAt}
        onStep={stepPassage}
      />

      {/* ── removals without a recorded reason (ADR-0109): none should exist ── */}
      <RemovalAudit funnel={funnel} />

      {/* ── skipped stages, run configuration (ADR-0112), per-stage volumes (ADR-0109): one folded line ── */}
      <RunDetails stages={job?.stages} runConfig={job?.run_config} funnel={funnel} />
      {jobId && <SourceInfo jobId={jobId} onSaved={markDirty} />}

      {/* ── auto-accept banner ── */}
      <AutoAcceptBanner
        count={autoAcceptedCount}
        threshold={autoAcceptPct}
        onUndo={undoAutoAccept}
      />

      {/* ── writes the server did not save (#706): the screen shows the server's copy ── */}
      {writeFailures.length > 0 && (
        <div
          role="alert"
          style={{
            padding: '8px 22px', fontSize: 12.5, color: 'var(--ink-2)',
            background: 'var(--bg-soft)', borderBottom: '1px solid var(--rule)',
            flexShrink: 0, display: 'flex', flexDirection: 'column', gap: 6,
          }}
        >
          {writeFailures.map(f => (
            <div key={f.key} style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
              <span style={{ flex: 1 }}>{f.message}</span>
              {f.retry && (
                <button className="btn-ghost" onClick={() => retryFailure(f)}>Retry</button>
              )}
              <button className="btn-ghost" onClick={() => dismissFailure(f.key)}>Dismiss</button>
            </div>
          ))}
        </div>
      )}

      {/* ── scrollable content area ── */}
      <div className="stage-wrapper">
        {/* data-drawer: on a narrow window the side panels fold away and
            open over the document instead (index.css, RESPONSIVE). */}
        <div className="stage" data-drawer={drawer ?? undefined}>
          {/* left — type filter rail */}
          <TypeRail
            entities={localEntities}
            activeTypes={activeTypes}
            toggleType={toggleType}
            onAcceptAllOfType={acceptAllOfType}
            onRejectAllOfType={rejectAllOfType}
            truncated={entitiesTruncated}
            serverTotal={serverEntityTotal}
            onClose={() => setDrawer(null)}
            unlinkedCount={unlinked?.status === 'ok' ? unlinked.entity_ids.length : null}
            unlinkedActive={unlinkedFilter}
            unlinkedSuspended={unlinkedSuspended}
            onToggleUnlinked={() => setUnlinkedOnly(on => !on)}
            bulkDisabled={unlinkedFilter}
          />

          {/* centre — document reader / source viewer */}
          <div style={{ display: 'flex', flexDirection: 'column', minWidth: 0 }}>

            {/* View-mode toggle — sits above the document */}
            {jobId && (() => {
              // Preview is shown for all file types — for .md it renders markdown,
              // for PDF/DOCX/HTML/TXT it renders the extracted text with light
              // markdown-like formatting (headers, bold, code fences, etc.).
              const tabs: { id: 'text' | 'preview' | 'source' | 'detections' | 'table'; icon: React.ReactNode; label: string }[] = [
                { id: 'text',       icon: <AlignLeft   size={12} />, label: 'Text'    },
                { id: 'preview',    icon: <BookOpen    size={12} />, label: 'Preview' },
                { id: 'source',     icon: <FileText    size={12} />, label: 'Source'  },
                { id: 'detections', icon: <ShieldCheck size={12} />, label: 'Detections' },
                { id: 'table',      icon: <Table       size={12} />, label: 'Table'   },
              ]
              return (
                <div className="doc-toolbar">
                  <div style={{
                    display: 'inline-flex', borderRadius: 7,
                    border: '1px solid var(--rule)', overflow: 'hidden',
                    background: 'var(--bg-soft)',
                  }}>
                    {tabs.map(opt => (
                      <button
                        key={opt.id}
                        onClick={() => setViewMode(opt.id)}
                        style={{
                          display: 'flex', alignItems: 'center', gap: 5,
                          padding: '4px 10px',
                          fontSize: 11, fontWeight: 500, border: 'none',
                          cursor: 'pointer', transition: 'background .12s, color .12s',
                          background: viewMode === opt.id ? 'var(--accent-soft)' : 'transparent',
                          color:      viewMode === opt.id ? 'var(--accent)'      : 'var(--ink-3)',
                        }}
                      >
                        {opt.icon}
                        {opt.label}
                      </button>
                    ))}
                  </div>

                  <div className="doc-tools">
                    {/* Always said, at every width: a filter hides entities,
                        and on a narrow window its rail is not on screen. */}
                    {(activeTypes.length > 0 || unlinkedFilter) && (
                      <span className="filter-note" role="status">
                        Showing {docEntities.length} of {localEntities.length}
                        {' · '}{[
                          ...activeTypes.map(typeLabel),
                          ...(unlinkedFilter ? ['malware without a relationship'] : []),
                        ].join(', ')}
                        <button className="filter-clear" onClick={() => { setActiveTypes([]); setUnlinkedOnly(false) }}>
                          Clear filter
                        </button>
                      </span>
                    )}
                    <button
                      className="btn-ghost drawer-toggle drawer-toggle-filters"
                      aria-expanded={drawer === 'filters'}
                      onClick={() => setDrawer(d => d === 'filters' ? null : 'filters')}
                    >
                      <Filter size={13} />
                      Filters{activeTypes.length > 0 ? ` · ${activeTypes.length}` : ''}
                    </button>
                    <button
                      className="btn-ghost drawer-toggle drawer-toggle-entities"
                      aria-expanded={drawer === 'entities'}
                      onClick={() => setDrawer(d => d === 'entities' ? null : 'entities')}
                    >
                      <PanelRight size={13} />
                      Entities · {docEntities.length}
                    </button>
                  </div>
                </div>
              )
            })()}

            {/* #975 lot 2 (ADR-0139) — the focused entity's governed STIX
                properties, each value with the report sentence that states it
                (the bundle ledger's `properties` annotation), plus its aliases. */}
            {focusedStix && (
              <div
                className="entity-stix-props"
                data-testid="entity-stix-properties"
                style={{
                  margin: '8px 12px', padding: '8px 12px',
                  border: '1px solid var(--rule)', borderRadius: 8,
                  background: 'var(--bg-soft)', fontSize: 12,
                }}
              >
                <div style={{ color: 'var(--ink-3)', marginBottom: 4 }}>
                  STIX object {focusedStix.stixType} · <code>{focusedStix.stixId}</code>
                  {' '}— every value below is stated by the quoted sentence (ADR-0139)
                </div>
                {focusedStix.aliases.length > 0 && (
                  <div style={{ marginBottom: 4 }}>
                    <span style={{ color: 'var(--ink-3)' }}>aliases: </span>
                    {focusedStix.aliases.map(a => (
                      <span key={a} className="marg-mitre" style={{ marginRight: 6 }}>{a}</span>
                    ))}
                  </div>
                )}
                {Object.entries(focusedStix.properties).map(([prop, values]) => (
                  <div key={prop} style={{ marginTop: 4 }}>
                    <span style={{ color: 'var(--ink-3)', fontFamily: 'monospace' }}>{prop}: </span>
                    {Object.entries(values).map(([value, citation]) => (
                      <span key={value} style={{ display: 'block', margin: '2px 0 2px 10px' }}>
                        <span
                          style={{
                            background: 'var(--accent-soft)', color: 'var(--accent)',
                            borderRadius: 5, padding: '1px 6px',
                          }}
                          title={citation}
                        >
                          {value}
                        </span>
                        <span style={{ color: 'var(--ink-3)', fontStyle: 'italic', marginLeft: 6 }}>
                          “{citation.length > 160 ? citation.slice(0, 160) + '…' : citation}”
                        </span>
                      </span>
                    ))}
                  </div>
                ))}
              </div>
            )}

            {/* Text annotation view */}
            {viewMode === 'text' && (
              <DocumentReader
                text={job?.report_text ?? ''}
                title={job?.original_filename ?? ''}
                byline={`Ingested at ${job?.created_at ?? ''}`}
                entities={docEntities}
                highlightStyle="underline"
                focusedId={focusedId}
                setFocusedId={setFocusedId}
                setHoverEntity={h => h ? showHover(h.id, h.x, h.y, h.bottom) : scheduleHide()}
                onAccept={accept}
                onReject={reject}
                onReset={reset}
                onChangeType={changeType}
                onCreate={(text, x, y, selection) => {
                  setRelCreator(null)       // one panel at a time (#1600)
                  setPopover({ mode: 'create', text, x, y, selection })
                }}
                onMarkShiftClick={openRelCreatorFromShiftClick}
                onMarkDragStart={onMarkDragStart}
                onSelectionRelate={payload => { setPopover(null); setRelCreator(payload) }}
                relEvidence={relEvidence}
                relsForOverlay={localRels}
                showRelArrows={relInDoc}
                focusedRelId={focusedRelId}
                onEntityNotInText={handleEntityNotInText}
                passageMarks={passageMarks}
                currentPassage={passageAt}
                scrollToPassage={passageScroll}
                onPassageShown={passageShown}
              />
            )}

            {/* Markdown preview — VS Code-style rendered view (only for .md files) */}
            {viewMode === 'preview' && (
              <MarkdownPreview source={job?.report_text ?? ''} />
            )}

            {/* Source file view — inline for every supported format
                (PDF, HTML, TXT/MD); download fallback for DOCX. */}
            {viewMode === 'source' && jobId && (
              <SourceViewer
                url={sourceUrl(jobId)}
                filename={job?.original_filename ?? ''}
                entities={docEntities}
                focusedId={focusedId}
                onFocusEntity={setFocusedId}
                onEntityNotInText={handleEntityNotInText}
              />
            )}

            {/* Detections — Sigma rules linkable to this report's techniques */}
            {viewMode === 'detections' && jobId && (
              <DetectionsPanel jobId={jobId} />
            )}

            {/* Triage table (#718) — the same rows and the same mutations as the
                margin and the rail; focusing a row feeds the page's j/k/a/r/u keys. */}
            {viewMode === 'table' && (
              <TriageTable
                entities={unlinkedFilter ? docEntities : localEntities}
                rels={localRels}
                focusedId={focusedId}
                onFocusEntity={setFocusedId}
                onAccept={id => accept(id)}
                onReject={id => reject(id)}
                onReset={id => reset(id)}
                onBulkEntities={bulkEntities}
                onBulkRels={(ids, action) => setRelsBulk(ids, action)}
                entityTypeOf={value => {
                  const v = value.toLowerCase()
                  return localEntities.find(e => e.value.toLowerCase() === v)?.entity_type
                }}
              />
            )}

          </div>

          {/* right — marginalia */}
          <Marginalia
            entities={docEntities}
            focusedId={focusedId}
            setFocusedId={focusFromMargin}
            onAccept={accept}
            onReject={reject}
            onReset={reset}
            onChangeType={changeType}
            sortMode={margSort}
            setSortMode={setMargSort}
            onClose={() => setDrawer(null)}
            noIndicator={noIndicator}
          />

          {drawer && <div className="drawer-backdrop" onClick={() => setDrawer(null)} />}
        </div>

        {/* ── relationship rail (sticky bottom) ── */}
        <RelationshipRail
          rels={localRels}
          onAccept={id => setRelAccepted(id, true)}
          onReject={id => setRelAccepted(id, false)}
          onReset={id => setRelAccepted(id, null)}
          onJump={jumpToValue}
          onChangeType={setRelType}
          onChangeDates={setRelDates}
          showInDoc={relInDoc}
          setShowInDoc={setRelInDoc}
          onNewRelationship={(x, y) => setRelCreator({ x, y })}
          getEntityType={value =>
            localEntities.find(e => e.value === value)?.entity_type
          }
          getEntityEnrichment={value => {
            // ADR-0090: a case-insensitive match, so "apt29" finds "APT29".
            const v = value.toLowerCase()
            return localEntities.find(e => e.value.toLowerCase() === v)?.enrichment_status ?? null
          }}
          onBulk={setRelsBulk}
          serverTotal={relsTruncated ? serverRelTotal : null}
        />
      </div>

      {/* ── inline hover chip ── */}
      {hoverEntity && (() => {
        const e = localEntities.find(x => x.id === hoverEntity.id)
        return e ? (
          <InlineHoverChip
            entity={e}
            x={hoverEntity.x}
            y={hoverEntity.y}
            bottom={hoverEntity.bottom}
            onAccept={accept}
            onReject={reject}
            onReset={reset}
            onOpen={id => { setFocusedId(id); setHoverEntity(null) }}
            onChangeType={changeType}
            onEnterChip={cancelHide}
            onLeaveChip={() => scheduleHide(150)}
          />
        ) : null
      })()}

      {/* ── select-to-create popover ── */}
      {popover && createPortal(
        <EntityPopover
          state={popover}
          onClose={() => setPopover(null)}
          onCreate={finishCreate}
        />,
        document.body,
      )}

      {/* ── drag rubber-band ── */}
      {dragState && (
        <DragRubberBand from={dragState.from} to={dragState.to} />
      )}

      {/* ── relationship creator popover ── */}
      {relCreator && (
        <RelationshipCreator
          entities={localEntities}
          initial={relCreator}
          onCancel={() => setRelCreator(null)}
          onCreate={createRel}
          onAddEntity={async (value, entity_type) => {
            // Create the entity on the server.  Pass source: 'manual' so the
            // source badge in MarginaliaCard shows correctly instead of blank.
            const result = await createEntity(jobId!, {
              value,
              entity_type,
              confidence: 1.0,
              source: 'manual',
              context: '',
            })
            // Optimistic local insert — the picker sees it immediately without
            // waiting for the invalidateQueries refetch to complete
            setLocalEntities(prev => [
              ...prev,
              { ...result, accepted: null, autoAccepted: false },
            ])
            // Background refetch to sync server state
            qc.invalidateQueries({ queryKey: ['entities', jobId] })
            return result
          }}
        />
      )}

      {/* ── keyboard help ── */}
      <KeyboardHelp open={kbdOpen} onClose={() => setKbdOpen(false)} />

      {/* ── "not in text" hint — shown when focused entity has no text occurrence ── */}
      {notInTextHint && (
        <div
          style={{
            position: 'fixed', bottom: 80, left: '50%', transform: 'translateX(-50%)',
            background: 'var(--bg-elev)',
            border: '1px solid var(--rule)',
            borderRadius: 8,
            padding: '8px 14px',
            fontSize: 12,
            color: 'var(--ink-3)',
            boxShadow: 'var(--shadow-card)',
            pointerEvents: 'none',
            zIndex: 50,
            display: 'flex', alignItems: 'center', gap: 7,
            maxWidth: 420, textAlign: 'center',
            animation: 'hintFadeIn .15s ease',
          }}
        >
          <span style={{ fontSize: 14 }}>💬</span>
          {notInTextHint}
        </div>
      )}

      {/* ── finalize toast ── */}
      {finalized && (
        <div className="toast">
          ✓ Review completed — STIX 2.1 bundle ready to download
        </div>
      )}
    </div>
    </ReadOnlyContext.Provider>
  )
}
