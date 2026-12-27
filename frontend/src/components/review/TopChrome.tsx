import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link, useParams } from 'react-router-dom'
import { ArrowLeft, Ellipsis, GitGraph, ShieldCheck, Download, FileCode, FileText, Loader2, Printer, BadgeCheck, BadgeAlert, RotateCcw, GitCompareArrows, Upload } from 'lucide-react'
import { NAVIGATOR_DOMAINS, type NavigatorDomain, listOpenCtiDestinations, previewOpenCtiExport, exportToOpenCti, req, errorDetail } from '../../api/client'
import { useAppTheme, themeLabel, THEME_LABELS } from '../../context/ThemeContext'
import { JOB_STATUS_LABEL } from '../jobStatus'
import { useReadOnly } from './readOnly'
import OpenCtiExportDialog from './OpenCtiExportDialog'
import type { BundleValidation, ExportMode, JobStatus } from '../../types'
import type { DestinationChoice, ExportPreview, ExportResult } from '../../types'

/** The distinctive clause of the push route's 409 when the stored bundle moved
 *  since the preview (api/routes/export.py).  No other 409 of the route carries
 *  it, so matching it clears only that preview; matched with `includes` on the
 *  parsed string detail (#1142). */
const BUNDLE_CHANGED_MARK = 'the bundle changed since the preview'

/** Push/preview errors never show a raw body nor OpenCTI's text (#1142 security
 *  review): the 502's `detail` IS the ledger row (`api/routes/export.py`), which
 *  carries the platform's exception text.  Fixed messages per HTTP status; a 409
 *  shows the API's `detail` only when it is a plain string PARSED FROM A JSON
 *  BODY of at most 200 characters (bug hunt 2, H-a/H-b: an intermediary's plain
 *  text or an unbounded string never reaches the screen); a 502 may add the
 *  row's `status` when that is a short (non-empty, <= 40 chars) string, nothing
 *  else.  `errorDetail` is left alone — other pages rely on its raw fallback. */
const ERROR_PUSH_502 = 'OpenCTI could not be reached or refused the export; the attempt is recorded in the export history.'
/** The draft workspace could not be opened: the API writes no ledger row for it (#1550). */
const ERROR_DRAFT_502 = 'OpenCTI could not be reached or refused to open the draft workspace; nothing was sent. You can export again.'
const ERROR_PUSH_503 = 'The OpenCTI token is not available; ask an administrator.'
const ERROR_PUSH_409 = 'The export was refused (HTTP 409).'

/** #1146 (ADR-0143): where the export goes — the destination's knowledge base
 *  (`direct`) or one of its draft workspaces (`draft`).  Chosen per export,
 *  shown next to the Export button. */
type OpenCtiExportMode = 'direct' | 'draft'

/** The draft workspace the last export was sent to, read from the ledger row's
 *  `result.draft` (ADR-0143).  The id is shape-checked and the URL is only
 *  linked when it is an https destination (or the dev-allowlisted loopback)
 *  page of that draft: `<base>/dashboard/drafts/<id>`. */
interface DraftLink {
  id: string
  name: string
  url: string | null
}

function draftOfResult(result: ExportResult | null): DraftLink | null {
  const r = result?.result
  if (!r || typeof r !== 'object') return null
  const d = (r as { draft?: unknown }).draft
  if (!d || typeof d !== 'object') return null
  const { id, name, url } = d as { id?: unknown; name?: unknown; url?: unknown }
  if (typeof id !== 'string' || !/^[A-Za-z0-9-]{1,64}$/.test(id)) return null
  if (typeof name !== 'string' || !name || name.length > 128) return null
  let href: string | null = null
  if (typeof url === 'string') {
    if (/^https:\/\/[^/\s]+(:[0-9]+)?\/dashboard\/drafts\/[A-Za-z0-9-]{1,64}$/.test(url)) href = url
    else if (/^http:\/\/127\.0\.0\.1:[0-9]+\/dashboard\/drafts\/[A-Za-z0-9-]{1,64}$/.test(url)) href = url
  }
  return { id, name, url: href }
}

interface ExportErrorInfo {
  /** The status `req` prefixed ("<status>: <body>"), or null when unparseable. */
  status: number | null
  /** FastAPI's `detail` for a JSON body, the plain body otherwise, null for a
   *  JSON body without `detail`. */
  detail: unknown
  /** True only when `detail` came from a JSON body's `detail` key — our FastAPI
   *  API always answers JSON; a plain-text body means an intermediary answered
   *  (#1142 bug hunt 2, H-a). */
  fromJson: boolean
  /** The original message — read by the bundle-changed detection only. */
  raw: string
}

function parseExportError(e: unknown): ExportErrorInfo {
  const raw = e instanceof Error ? e.message : String(e)
  const idx = raw.indexOf(': ')
  if (idx === -1) return { status: null, detail: null, fromJson: false, raw }
  const code = raw.slice(0, idx)
  const status = /^\d{3}$/.test(code) ? Number(code) : null
  const body = raw.slice(idx + 2)
  try {
    const parsed: unknown = JSON.parse(body)
    if (parsed !== null && typeof parsed === 'object' && 'detail' in parsed) {
      return { status, detail: (parsed as { detail: unknown }).detail, fromJson: true, raw }
    }
    return { status, detail: null, fromJson: false, raw }
  } catch {
    // Plain-text body: NOT necessarily our API's wording — an intermediary or a
    // proxy can answer it (#1142 bug hunt 2, H-a) — so it is kept but flagged
    // `fromJson: false`; only the 409 branch decides what such a body may show.
    return { status, detail: body, fromJson: false, raw }
  }
}

const PAP_LEVELS = ['WHITE', 'GREEN', 'AMBER', 'RED']

/** The message of a `pap_too_high` refusal (#677), written here from the two
 *  levels once each is a known one: the server's text is never shown. */
function papRefusal(detail: unknown): string | null {
  if (detail === null || typeof detail !== 'object') return null
  const { error, job_pap_level: job, destination_max_pap: max } = detail as Record<string, unknown>
  return error === 'pap_too_high' && PAP_LEVELS.includes(job as string) && PAP_LEVELS.includes(max as string)
    ? `Refused: the report is PAP:${job as string}, above the PAP:${max as string} this destination accepts.`
    : null
}

function describeExportError(info: ExportErrorInfo): string {
  switch (info.status) {
    case 502: {
      if (info.detail !== null && typeof info.detail === 'object'
          && (info.detail as { error?: unknown }).error === 'draft_unavailable') return ERROR_DRAFT_502
      const rowStatus = info.detail !== null && typeof info.detail === 'object'
        ? (info.detail as { status?: unknown }).status
        : undefined
      return typeof rowStatus === 'string' && rowStatus.length > 0 && rowStatus.length <= 40
        ? `${ERROR_PUSH_502} — ${rowStatus}`
        : ERROR_PUSH_502
    }
    case 503:
      return ERROR_PUSH_503
    case 409:
      // Shown as it stands only when it is OUR API's JSON string detail and short
      // enough to stay a message (#1142 bug hunt 2, H-a/H-b).
      return info.fromJson && typeof info.detail === 'string' && info.detail.length > 0
        && info.detail.length <= 200
        ? info.detail
        : (info.fromJson ? papRefusal(info.detail) : null) ?? ERROR_PUSH_409
    default:
      return info.status != null ? `Export failed (HTTP ${info.status}).` : 'Export failed.'
  }
}

/** One secondary action, defined once and drawn twice: inline in the header,
 *  and in the "More actions" panel that replaces it below 1400 px (#1276). */
interface SecondaryAction {
  key: string
  label: ReactNode
  title?: string
  disabled?: boolean
  onClick?: () => void
  /** A navigation: drawn as a link. */
  to?: string
}

interface Props {
  title: string
  /** The report's status, as the Dashboard shows it; unknown → "Reports". */
  status?: JobStatus
  pendingCount: number
  finalizing: boolean
  onBack: () => void
  onGraph: () => void
  onCoverage: () => void
  onFinalize: () => void
  /** Download the STIX bundle; `mode` asks for the other export (ADR-0111). */
  onDownload: (mode?: ExportMode) => void
  /** Stage 5's verdict of the stored bundle (GET /bundle/meta, ADR-0111 #930):
   *  shown next to the download, and an unverified/unknown one asks for a
   *  confirmation before the file is written. */
  bundleValidation?: BundleValidation | null
  /** Rows that ship unreviewed in mode `all` but not in `reviewed_only`
   *  (GET /bundle/meta) — shown before the export, ADR-0111 #929. */
  unreviewed?: { entities: number; relationships: number } | null
  /** Rows accepted by the auto-accept policy or by default, which nobody read. */
  acceptedUnread?: number
  /** Rebuild and re-judge the bundle (quick finalize) — offered when the
   *  verdict is `unknown` (#930). */
  onRevalidate?: () => void
  revalidating?: boolean
  /** Set only when the server can sign an export (#692). */
  onDownloadSigned?: () => void
  /** Download the readable Markdown summary of the report (ADR-0114). */
  onDownloadSummary: () => void
  /** Open the printable HTML summary in a new tab (ADR-0114). */
  onPrintSummary: () => void
  onDownloadNavigator?: (domain: NavigatorDomain) => void
  navigatorDownloading?: boolean
  /** Download a ZIP of every detected rule for this report, in every format.
   *  (The `sigma*` prop names predate the multi-format store — ADR-0015/0022.) */
  onDownloadSigma: () => void
  /** Number of detected (linkable) rules — labels the button and gates it. */
  sigmaRuleCount: number
  /** True while the archive is being built/streamed — shows a spinner. */
  sigmaDownloading: boolean
  /** True when the review is completed and the bundle is current — derived by
   *  the caller from (finalize in this session || job.status === 'completed')
   *  && !bundleStale (#1257), so a reloaded completed report keeps the buttons.
   *  When true the primary button is "Download STIX"; otherwise "Complete Review". */
  reviewCompleted: boolean
  /** True while any entity/relationship mutation has fired but the bundle
   *  has not yet been regenerated. */
  bundleStale: boolean
  /** #1360: the mount-time GET /bundle/status check — 'checking' while it runs,
   *  'ok' once it answered (stale or not), 'error' when it failed.  While it is
   *  not 'ok' the indicator never shows "current" (Review keeps bundleStale true in
   *  those states, so the download stays blocked too). */
  bundleStatusCheck?: 'checking' | 'ok' | 'error'
  /** True while the background quick-finalize API call is in-flight. */
  autoFinalizing: boolean
  /** #690: open the rerun dialog (analyst only — the button is hidden for a reader). */
  onRerun?: () => void
  /** #687: open the compare view against another report. */
  onCompare?: () => void
}

export default function TopChrome({
  title, status, pendingCount, finalizing,
  onBack, onGraph, onCoverage, onFinalize, onDownload, onDownloadSigned, onDownloadSummary, onPrintSummary,
  onDownloadNavigator, navigatorDownloading, onDownloadSigma,
  sigmaRuleCount, sigmaDownloading, reviewCompleted,
  bundleStale, bundleStatusCheck = 'ok', autoFinalizing,
  bundleValidation, unreviewed, acceptedUnread = 0, onRevalidate, revalidating,
  onRerun, onCompare,
}: Props) {
  // The label says what is applied — it used to know only "dark" and
  // "everything else", so Cool + indigo read "Warm · oxblood".
  const { theme, accentKey, isDark, lightTheme, toggleDark } = useAppTheme()
  // A reader gets no Finalize (a write) and no rule export (an analyst's read, docs/api-permissions.md).
  const readOnly = useReadOnly()
  const { jobId } = useParams()
  const [navigatorOpen, setNavigatorOpen] = useState(false)
  const navigatorToggle = useRef<HTMLButtonElement>(null)

  // ── "More actions" (#1276) ───────────────────────────────────────────────
  const [moreOpen, setMoreOpen] = useState(false)
  const moreRef = useRef<HTMLDivElement>(null)
  const moreToggle = useRef<HTMLButtonElement>(null)
  // A click outside closes the panel: it may move no focus, so blur is not enough.
  useEffect(() => {
    if (!moreOpen) return
    const onPointerDown = (event: Event) => {
      if (!moreRef.current?.contains(event.target as Node)) setMoreOpen(false)
    }
    document.addEventListener('pointerdown', onPointerDown)
    return () => document.removeEventListener('pointerdown', onPointerDown)
  }, [moreOpen])
  /** Focus goes back to the toggle first, so a dialog the action opens returns it there. */
  const closeMore = () => {
    moreToggle.current?.focus()
    setMoreOpen(false)
  }

  // ── OpenCTI export dialog state ──────────────────────────────────────────
  const [openCtiOpen, setOpenCtiOpen] = useState(false)
  const [openCtiDestinations, setOpenCtiDestinations] = useState<DestinationChoice[]>([])
  const [openCtiSelected, setOpenCtiSelected] = useState<DestinationChoice | null>(null)
  const [openCtiPreview, setOpenCtiPreview] = useState<ExportPreview | null>(null)
  const [openCtiExporting, setOpenCtiExporting] = useState(false)
  const [openCtiError, setOpenCtiError] = useState<string | null>(null)
  const [openCtiListError, setOpenCtiListError] = useState<string | null>(null)
  /** True while the destination list is being fetched: the dialog shows its
   *  status line instead of claiming "none configured" (#1142 bug hunt 2, B1). */
  const [openCtiListLoading, setOpenCtiListLoading] = useState(false)
  const [openCtiResult, setOpenCtiResult] = useState<ExportResult | null>(null)
  /** #1146: the mode of the next export — `direct` (knowledge base) or `draft`
   *  (a draft workspace of the destination, ADR-0143).  Shown as a two-option
   *  control next to the Export button. */
  const [openCtiMode, setOpenCtiMode] = useState<OpenCtiExportMode>('direct')
  /** #1146: the draft workspace the LAST export was sent to (null after a direct
   *  export) — kept after the dialog closes, so the link stays visible. */
  const [openCtiDraft, setOpenCtiDraft] = useState<DraftLink | null>(null)

  /** The element to return focus to, memorized at dialog open time. */
  const openCtiRestoreFocus = useRef<HTMLElement | null>(null)
  /** Mirrors `openCtiSelected` for async continuations: a preview that resolves
   *  after the analyst chose another destination is ignored, never shown (#1142). */
  const openCtiSelectedRef = useRef<DestinationChoice | null>(null)
  /** Dialog-INSTANCE counter, bumped at every open AND close (#1142 bug hunt 2,
   *  B2/B4).  Every async call captures it at departure and writes NO state when
   *  it differs at arrival: a slow list/preview/export answer of a former
   *  instance can never land in the current one — not even for the same
   *  destination. */
  const openCtiGeneration = useRef(0)

  const fetchOpenCtiDestinations = async () => {
    const gen = openCtiGeneration.current
    try {
      const dests = await listOpenCtiDestinations()
      if (gen !== openCtiGeneration.current) return
      setOpenCtiDestinations(dests)
      setOpenCtiListError(null)
      setOpenCtiListLoading(false)
    } catch (e) {
      if (gen !== openCtiGeneration.current) return
      setOpenCtiListError(errorDetail(e))
      setOpenCtiListLoading(false)
    }
  }

  const handleOpenCtiOpen = () => {
    openCtiRestoreFocus.current = document.activeElement as unknown as HTMLElement | null
    openCtiGeneration.current += 1
    setOpenCtiOpen(true)
    setOpenCtiListLoading(true)
    fetchOpenCtiDestinations()
  }

  const handleOpenCtiClose = () => {
    openCtiGeneration.current += 1
    setOpenCtiOpen(false)
    openCtiSelectedRef.current = null
    setOpenCtiSelected(null)
    setOpenCtiPreview(null)
    setOpenCtiError(null)
    setOpenCtiListError(null)
    setOpenCtiListLoading(false)
    setOpenCtiResult(null)
  }

  const handleOpenCtiSelect = (dest: DestinationChoice | null) => {
    openCtiSelectedRef.current = dest
    setOpenCtiSelected(dest)
    setOpenCtiPreview(null)
    setOpenCtiError(null)
  }

  const handleOpenCtiPreview = async (dest: DestinationChoice) => {
    const gen = openCtiGeneration.current
    openCtiSelectedRef.current = dest
    setOpenCtiSelected(dest)
    setOpenCtiPreview(null)
    setOpenCtiError(null)
    try {
      const p = await previewOpenCtiExport(jobId ?? '', dest.name)
      // An answer of a former dialog instance writes nothing (#1142 bug hunt 2),
      // nor one for a destination the analyst has since left.
      if (gen !== openCtiGeneration.current) return
      if (openCtiSelectedRef.current?.name !== dest.name) return
      setOpenCtiPreview(p)
    } catch (e) {
      if (gen !== openCtiGeneration.current) return
      if (openCtiSelectedRef.current?.name !== dest.name) return
      setOpenCtiError(describeExportError(parseExportError(e)))
    }
  }

  const handleOpenCtiExport = async () => {
    if (!openCtiPreview || !openCtiSelected) return
    // #1360: the dialog can outlive the state it was opened in — an edit behind the
    // modal (the 'r' key still reaches the page) marks the stored bundle stale.
    // The push sends the STORED bundle, so it follows the same rule as Review's
    // handleDownload: no export while freshness is not confirmed current.
    if (bundleStale || bundleStatusCheck !== 'ok') {
      setOpenCtiError('The stored bundle is not confirmed current — rebuild it (Finalize) before exporting.')
      setOpenCtiPreview(null)
      return
    }
    const gen = openCtiGeneration.current
    setOpenCtiExporting(true)
    setOpenCtiError(null)
    try {
      let r: ExportResult
      if (openCtiMode === 'draft') {
        // #1146 (ADR-0143): the mode travels in the body (ExportRequest.mode in
        // api/routes/export.py); req is called directly so the draft mode reaches
        // the route without changing api/client.ts.
        const body: { destination: string; bundle_sha256?: string; mode: OpenCtiExportMode } = {
          destination: openCtiSelected.name,
          mode: openCtiMode,
        }
        if (openCtiPreview.bundle_sha256) body.bundle_sha256 = openCtiPreview.bundle_sha256
        r = await req<ExportResult>(`/jobs/${encodeURIComponent(jobId ?? '')}/export/opencti`, {
          method: 'POST',
          body: JSON.stringify(body),
        })
      } else {
        r = await exportToOpenCti(jobId ?? '', openCtiSelected.name, openCtiPreview.bundle_sha256)
      }
      if (gen !== openCtiGeneration.current) return
      setOpenCtiExporting(false)
      setOpenCtiResult(r)
      setOpenCtiDraft(draftOfResult(r))
      // Keep the dialog open so the analyst can see the result and close it.
    } catch (e) {
      if (gen !== openCtiGeneration.current) return
      setOpenCtiExporting(false)
      const info = parseExportError(e)
      setOpenCtiError(describeExportError(info))
      // The bundle changed since the preview: clear the preview so the export
      // button becomes inactive and the analyst re-previews.  Only the 409
      // whose API detail is that very string clears it; the other 409s (TLP
      // above the destination max, an export already running) keep the preview.
      if (info.status === 409 && typeof info.detail === 'string' && info.detail.includes(BUNDLE_CHANGED_MARK)) {
        setOpenCtiPreview(null)
      }
    }
  }

  // Why the export button is disabled, or null when it is enabled.  Tailwind 4
  // does provide an `sr-only` class (index.css), but the explanation travels in
  // the button's accessible name (aria-label) and tooltip: an accessible name
  // reaches assistive technology whatever the visual treatment, and carrying it
  // that way needs no CSS at all (#1142, corrections-2 option 2).
  const exportNote =
    bundleValidation === 'validated' ? null
      : bundleValidation === 'unverified'
        ? 'The bundle has no recorded STIX 2.1 validation verdict. Revalidate before exporting.'
        : bundleValidation === 'unknown' || bundleValidation == null
          ? 'No validation verdict was recorded for this bundle. Revalidate before exporting.'
          : 'The bundle was refused by the STIX 2.1 schemas. Rebuild it before exporting.'

  // #1146 (ADR-0143): the Export button says clearly where the bundle goes.
  const exportTargetNote = openCtiMode === 'draft'
    ? 'Export to OpenCTI — sent to a DRAFT workspace of the destination: nothing enters its knowledge base until the draft is validated there (needs OpenCTI >= 6.6.0; older destinations refuse the export).'
    : 'Export the validated STIX bundle to an administered OpenCTI destination, directly into its knowledge base.'

  // ── Secondary actions (#1276) ────────────────────────────────────────────
  const pageActions: SecondaryAction[] = [
    { key: 'graph', onClick: onGraph, label: <><GitGraph size={14} />Graph</> },
    { key: 'coverage', onClick: onCoverage, title: "Sigma detection coverage for this report's techniques",
      label: <><ShieldCheck size={14} />Coverage</> },
  ]
  if (jobId) pageActions.push({ key: 'related', to: `/related/${encodeURIComponent(jobId)}`, label: 'Related reports' })
  // #690/#687: rerun this report as a child job, or diff its bundle
  // against another report's.  onRerun is only passed for an analyst.
  if (onRerun) {
    pageActions.push({ key: 'rerun', onClick: onRerun, title: 'Re-run this report as a new job (the original stays consultable)',
      label: <><RotateCcw size={14} />Relancer</> })
  }
  if (onCompare) {
    pageActions.push({ key: 'compare', onClick: onCompare, title: "Diff this report's bundle against another report's (semantic match, A → B)",
      label: <><GitCompareArrows size={14} />Comparer</> })
  }
  // Readable summary of the report (ADR-0114): a read, so a reader sees
  // the buttons too. Markdown downloads; HTML opens printable.
  pageActions.push(
    { key: 'summary-md', onClick: onDownloadSummary,
      title: 'Download a readable Markdown summary of this report: identity and TLP, provenance, review state, what ships in the bundle, coverage limits.',
      label: <><FileText size={14} />Summary · MD</> },
    { key: 'summary-html', onClick: onPrintSummary,
      title: 'Open the printable HTML summary of this report in a new tab (Ctrl+P to print).',
      label: <><Printer size={14} />Summary · HTML</> },
  )

  const sigmaAction: SecondaryAction | null = readOnly ? null : {
    key: 'sigma',
    onClick: onDownloadSigma,
    disabled: sigmaRuleCount === 0 || sigmaDownloading,
    title: sigmaDownloading
      ? 'Building the detection-rule archive — this can take a moment for large reports…'
      : sigmaRuleCount === 0
        ? 'No detection rules match this report’s techniques yet.'
        : `Download all ${sigmaRuleCount} detected rule${sigmaRuleCount === 1 ? '' : 's'} as a ZIP. `
          + 'Use the Coverage page to pick a subset.',
    label: sigmaDownloading ? (
      <>
        <Loader2 size={14} className="bundle-status-spin" />
        Preparing…
      </>
    ) : (
      <>
        <FileCode size={14} />
        Detection rules{sigmaRuleCount > 0 ? ` · ${sigmaRuleCount}` : ''}
      </>
    ),
  }

  const revalidateAction: SecondaryAction | null =
    !readOnly && bundleValidation === 'unknown' && onRevalidate ? {
      key: 'revalidate',
      onClick: onRevalidate,
      disabled: revalidating,
      title: 'Rebuild the bundle and validate it again, instead of downloading one with no recorded verdict.',
      label: <>{revalidating ? <Loader2 size={14} className="bundle-status-spin" /> : null}Revalidate</>,
    } : null

  const renderAction = (action: SecondaryAction, className: string, after?: () => void) =>
    action.to ? (
      <Link key={action.key} className={className} to={action.to} onClick={after}>{action.label}</Link>
    ) : (
      <button
        key={action.key}
        type="button"
        className={className}
        title={action.title}
        disabled={action.disabled}
        onClick={() => { after?.(); action.onClick?.() }}
      >
        {action.label}
      </button>
    )

  return (
    <>
      <header className="top-chrome">
      <button className="back" onClick={onBack} aria-label="Back to dashboard">
        <ArrowLeft size={16} />
      </button>

      <nav className="breadcrumb" aria-label="Breadcrumb">
        <button type="button" className="crumb-dim crumb-link" onClick={onBack}>Dashboard</button>
        <span className="crumb-sep">›</span>
        <span className="crumb-dim">{status ? JOB_STATUS_LABEL[status] : 'Reports'}</span>
        <span className="crumb-sep">›</span>
        <span className="crumb-strong" title={title}>{title}</span>
      </nav>

      <div className="top-actions">
        <span className="kbd-hint">
          Press <kbd>?</kbd> for shortcuts
        </span>

        <button
          className="theme-toggle"
          onClick={toggleDark}
          title={isDark ? `Switch to ${THEME_LABELS[lightTheme]}` : 'Switch to Dark'}
          aria-label="Toggle theme"
        >
          <span className={`theme-knob ${isDark ? 'dark' : 'warm'}`}>
            {isDark ? (
              <svg width="13" height="13" viewBox="0 0 24 24" fill="currentColor">
                <path d="M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z" />
              </svg>
            ) : (
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round">
                <circle cx="12" cy="12" r="4" />
                <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
              </svg>
            )}
          </span>
          <span className="theme-toggle-label">{themeLabel(theme, accentKey)}</span>
        </button>

        {/* #1276: the secondary actions carry .top-action-secondary and fold
            away below 1400 px (index.css), where "More actions" holds them;
            the primary CTAs never do. */}
        <div
          ref={moreRef}
          className="top-action-more"
          onBlur={event => {
            if (event.relatedTarget && !event.currentTarget.contains(event.relatedTarget)) setMoreOpen(false)
          }}
          onKeyDown={event => {
            if (event.key === 'Escape' && moreOpen) {
              event.stopPropagation()
              closeMore()
            }
          }}
        >
          <button
            ref={moreToggle}
            type="button"
            className="btn-ghost"
            aria-haspopup="dialog"
            aria-expanded={moreOpen}
            onClick={() => { moreToggle.current?.focus(); setMoreOpen(open => !open) }}
          >
            <Ellipsis size={14} />
            More actions
          </button>
          {moreOpen && (
            <div className="top-more-panel" role="dialog" aria-label="More actions" tabIndex={-1}>
              {pageActions.map(action => renderAction(action, 'btn-ghost', closeMore))}
              {onDownloadNavigator && (Object.keys(NAVIGATOR_DOMAINS) as NavigatorDomain[]).map(domain =>
                renderAction({
                  key: domain,
                  disabled: navigatorDownloading,
                  onClick: () => onDownloadNavigator(domain),
                  label: <><Download size={14} />Navigator layer · {NAVIGATOR_DOMAINS[domain]}</>,
                }, 'btn-ghost', closeMore))}
              {sigmaAction && renderAction(sigmaAction, 'btn-ghost', closeMore)}
              {revalidateAction && renderAction(revalidateAction, 'btn-ghost', closeMore)}
            </div>
          )}
        </div>

        {pageActions.map(action => renderAction(action, 'btn-ghost top-action-secondary'))}
        {onDownloadNavigator && <div style={{ position: 'relative' }} onBlur={event => {
          if (!event.currentTarget.contains(event.relatedTarget)) setNavigatorOpen(false)
        }} onKeyDown={event => {
          if (event.key === 'Escape' && navigatorOpen) {
            event.stopPropagation()
            navigatorToggle.current?.focus()
            setNavigatorOpen(false)
          }
        }}>
          <button ref={navigatorToggle} type="button" className="btn-ghost top-action-secondary" aria-expanded={navigatorOpen}
                  disabled={navigatorDownloading}
                  onClick={() => setNavigatorOpen(open => !open)}>
            <Download size={14} />
            Navigator layer
          </button>
          {navigatorOpen && (
            <div style={{ position: 'absolute', top: '100%', right: 0, zIndex: 2, display: 'grid',
                          background: 'var(--bg-elev)', border: '1px solid var(--rule)' }}>
              {(Object.keys(NAVIGATOR_DOMAINS) as NavigatorDomain[]).map(domain => (
                <button key={domain} type="button" className="btn-ghost" disabled={navigatorDownloading} onClick={() => {
                  navigatorToggle.current?.focus()
                  setNavigatorOpen(false)
                  onDownloadNavigator(domain)
                }}>
                  {NAVIGATOR_DOMAINS[domain]}
                </button>
              ))}
            </div>
          )}
        </div>}

        {/* ── Bundle status indicator ─────────────────────────────────────── */}
        {autoFinalizing ? (
          <span
            className="bundle-status bundle-status-syncing"
            title="Regenerating STIX bundle in the background…"
          >
            <span className="bundle-status-spin">↻</span>
            Syncing
          </span>
        ) : bundleStatusCheck === 'checking' ? (
          <span
            className="bundle-status bundle-status-syncing"
            title="Asking the server whether the stored bundle matches the current review…"
          >
            <span className="bundle-status-spin">↻</span>
            Checking bundle…
          </span>
        ) : bundleStatusCheck === 'error' ? (
          <span
            className="bundle-status bundle-status-stale"
            title="The bundle-status request failed — the bundle's freshness is unconfirmed, so it is not shown as current and not downloaded until a check succeeds."
          >
            ⚠ Bundle status unknown
          </span>
        ) : bundleStale ? (
          <span
            className="bundle-status bundle-status-stale"
            title="The bundle is out of date. It will update automatically, or click Finalize."
          >
            ⚠ Bundle outdated
          </span>
        ) : (
          <span
            className="bundle-status bundle-status-ok"
            title="The STIX bundle reflects all current accepted entities and relationships."
          >
            ✓ Bundle current
          </span>
        )}

        {sigmaAction && renderAction(sigmaAction, 'btn-ghost top-action-secondary')}

        {/* ── Validation verdict of the stored bundle (ADR-0111, #930) ────── */}
        {bundleValidation ? (
          <span
            className={`bundle-status ${bundleValidation === 'validated' ? 'bundle-status-ok' : 'bundle-status-stale'}`}
            title={
              bundleValidation === 'validated'
                ? 'Stage 5 validated this bundle against the STIX 2.1 JSON schemas.'
                : bundleValidation === 'unverified'
                  ? 'The STIX 2.1 JSON schemas were missing at validation time: only the stix2 library checked this bundle. The verdict also travels in the file (x_ctiparsor_validation).'
                  : bundleValidation === 'unknown'
                    ? 'No verdict was recorded for this bundle (built before verdicts were stored). The downloaded file is stamped "unknown". Revalidate to judge it now.'
                    : 'Stage 5 refused this bundle: it is not served (409). Rebuild it to clear the refusal.'
            }
          >
            {bundleValidation === 'validated' ? <BadgeCheck size={13} /> : <BadgeAlert size={13} />}
            {bundleValidation === 'validated' ? 'Validated' : bundleValidation === 'unverified' ? 'Unverified' : bundleValidation === 'unknown' ? 'Unknown' : 'Refused'}
          </span>
        ) : null}
        {revalidateAction && renderAction(revalidateAction, 'btn-ghost top-action-secondary')}

        {reviewCompleted ? (
          <>
            <button
              className="btn-primary"
              onClick={() => onDownload()}
              title="Download the finalized STIX 2.1 bundle for this report (every element that ships, reviewed or not)."
            >
              <Download size={14} />
              Download STIX
            </button>
            {!readOnly && (
              <>
                {/* #1146 (ADR-0143): the mode is chosen here, per export, and shown —
                    Base (knowledge base) or Brouillon (draft workspace). */}
                <span role="group" aria-label="OpenCTI export mode" title="Where the export goes: Base writes directly into the destination's knowledge base; Brouillon sends it to a draft workspace first (validated in OpenCTI before it enters the base).">
                  <button
                    type="button"
                    className="btn-ghost"
                    aria-pressed={openCtiMode === 'direct'}
                    style={openCtiMode === 'direct' ? { fontWeight: 700, boxShadow: 'inset 0 0 0 1px currentColor' } : undefined}
                    onClick={() => setOpenCtiMode('direct')}
                  >
                    Base
                  </button>
                  <button
                    type="button"
                    className="btn-ghost"
                    aria-pressed={openCtiMode === 'draft'}
                    style={openCtiMode === 'draft' ? { fontWeight: 700, boxShadow: 'inset 0 0 0 1px currentColor' } : undefined}
                    onClick={() => setOpenCtiMode('draft')}
                  >
                    Brouillon
                  </button>
                </span>
                <button
                  className="btn-ghost"
                  onClick={handleOpenCtiOpen}
                  disabled={exportNote != null}
                  aria-label={exportNote != null ? `Export to OpenCTI — ${exportNote}` : `Export to OpenCTI — ${openCtiMode === 'draft' ? 'draft workspace' : 'knowledge base'}`}
                  title={exportNote ?? exportTargetNote}
                >
                  <Upload size={14} />
                  Export to OpenCTI{openCtiMode === 'draft' ? ' · brouillon' : ''}
                </button>
                {openCtiDraft && (
                  <span
                    className="bundle-status bundle-status-ok"
                    title={`The last export went to the OpenCTI draft workspace “${openCtiDraft.name}” (id ${openCtiDraft.id}): nothing is in the knowledge base until that draft is validated in OpenCTI.`}
                  >
                    {openCtiDraft.url
                      ? <a href={openCtiDraft.url} target="_blank" rel="noreferrer">Brouillon · {openCtiDraft.name}</a>
                      : <>Brouillon · {openCtiDraft.name}</>}
                  </span>
                )}
              </>
            )}
            <button
              className="btn-ghost"
              onClick={() => onDownload('reviewed_only')}
              title={
                `Download the STIX 2.1 bundle with accepted elements only, whether an analyst or the auto-accept policy accepted them (ADR-0111). ` +
                (acceptedUnread > 0 ? `${acceptedUnread} were accepted automatically and nobody has read them. ` : '') +
                (unreviewed && (unreviewed.entities > 0 || unreviewed.relationships > 0)
                  ? `${unreviewed.entities} entities and ${unreviewed.relationships} relationships are still pending and will be left out.`
                  : 'No element is pending.')
              }
            >
              <Download size={14} />
              Accepted only{unreviewed && (unreviewed.entities > 0 || unreviewed.relationships > 0)
                ? ` · ${unreviewed.entities + unreviewed.relationships} pending left out`
                : ''}
            </button>
            <button
              className="btn-ghost"
              onClick={() => onDownload('human_only')}
              title={
                'Download the STIX 2.1 bundle with only what an analyst accepted, plus the objects of your own STIX bundle. ' +
                'Nothing accepted automatically or inferred is in it: it is empty until someone reviews the report.'
              }
            >
              <Download size={14} />
              Human-reviewed only
            </button>
            {onDownloadSigned && (
              <button
                className="btn-ghost"
                onClick={onDownloadSigned}
                title="Download the STIX bundle with its signature, in a ZIP. The signature proves where the file comes from and that nobody changed it, not that the extraction is right."
              >
                <Download size={14} />
                Signed
              </button>
            )}
          </>
        ) : readOnly ? null : (
          <button
            className="btn-primary"
            onClick={onFinalize}
            disabled={finalizing}
            title={pendingCount > 0
              ? `${pendingCount} entities still unreviewed — they will be included in the bundle. Click to complete the review and generate the final STIX file.`
              : 'Generate the final STIX 2.1 bundle and mark this report as completed.'
            }
          >
            {finalizing
              ? 'Completing…'
              : pendingCount > 0
                ? `Complete Review · ${pendingCount} unreviewed`
                : 'Complete Review'}
          </button>
        )}
      </div>
    </header>
    {openCtiOpen && (
      <OpenCtiExportDialog
        jobId={jobId ?? ''}
        destinations={openCtiDestinations}
        selected={openCtiSelected}
        preview={openCtiPreview}
        exporting={openCtiExporting}
        error={openCtiError}
        result={openCtiResult}
        listError={openCtiListError}
        listLoading={openCtiListLoading}
        restoreFocus={openCtiRestoreFocus.current as unknown as HTMLElement | null}
        onClose={handleOpenCtiClose}
        onSelect={handleOpenCtiSelect}
        onPreview={handleOpenCtiPreview}
        onExport={handleOpenCtiExport}
      />
    )}
  </>
)}
