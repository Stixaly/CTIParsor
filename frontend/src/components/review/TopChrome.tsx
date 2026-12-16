import { useRef, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { ArrowLeft, GitGraph, ShieldCheck, Download, FileCode, FileText, Loader2, Printer, BadgeCheck, BadgeAlert, RotateCcw, GitCompareArrows } from 'lucide-react'
import { NAVIGATOR_DOMAINS, type NavigatorDomain } from '../../api/client'
import { useAppTheme, themeLabel, THEME_LABELS } from '../../context/ThemeContext'
import { JOB_STATUS_LABEL } from '../jobStatus'
import { useReadOnly } from './readOnly'
import type { BundleValidation, ExportMode, JobStatus } from '../../types'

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
  /** Rebuild and re-judge the bundle (quick finalize) — offered when the
   *  verdict is `unknown` (#930). */
  onRevalidate?: () => void
  revalidating?: boolean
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
  /** True after a successful finalize, until the next mutation. When true the
   *  primary button is "Download STIX"; otherwise it is "Complete Review". */
  reviewCompleted: boolean
  /** True while any entity/relationship mutation has fired but the bundle
   *  has not yet been regenerated. */
  bundleStale: boolean
  /** True while the background quick-finalize API call is in-flight. */
  autoFinalizing: boolean
  /** #690: open the rerun dialog (analyst only — the button is hidden for a reader). */
  onRerun?: () => void
  /** #687: open the compare view against another report. */
  onCompare?: () => void
}

export default function TopChrome({
  title, status, pendingCount, finalizing,
  onBack, onGraph, onCoverage, onFinalize, onDownload, onDownloadSummary, onPrintSummary,
  onDownloadNavigator, navigatorDownloading, onDownloadSigma,
  sigmaRuleCount, sigmaDownloading, reviewCompleted,
  bundleStale, autoFinalizing,
  bundleValidation, unreviewed, onRevalidate, revalidating,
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

  return (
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

        <button className="btn-ghost" onClick={onGraph}>
          <GitGraph size={14} />
          Graph
        </button>

        <button className="btn-ghost" onClick={onCoverage} title="Sigma detection coverage for this report's techniques">
          <ShieldCheck size={14} />
          Coverage
        </button>
        {jobId && <Link className="btn-ghost" to={`/related/${encodeURIComponent(jobId)}`}>Related reports</Link>}

        {/* #690/#687: rerun this report as a child job, or diff its bundle
            against another report's.  onRerun is only passed for an analyst. */}
        {onRerun && (
          <button className="btn-ghost" onClick={onRerun}
                  title="Re-run this report as a new job (the original stays consultable)">
            <RotateCcw size={14} />
            Relancer
          </button>
        )}
        {onCompare && (
          <button className="btn-ghost" onClick={onCompare}
                  title="Diff this report's bundle against another report's (semantic match, A → B)">
            <GitCompareArrows size={14} />
            Comparer
          </button>
        )}

        {/* Readable summary of the report (ADR-0114): a read, so a reader sees
            the buttons too. Markdown downloads; HTML opens printable. */}
        <button
          className="btn-ghost"
          onClick={onDownloadSummary}
          title="Download a readable Markdown summary of this report: identity and TLP, provenance, review state, what ships in the bundle, coverage limits."
        >
          <FileText size={14} />
          Summary · MD
        </button>
        <button
          className="btn-ghost"
          onClick={onPrintSummary}
          title="Open the printable HTML summary of this report in a new tab (Ctrl+P to print)."
        >
          <Printer size={14} />
          Summary · HTML
        </button>
        {onDownloadNavigator && <div style={{ position: 'relative' }} onBlur={event => {
          if (!event.currentTarget.contains(event.relatedTarget)) setNavigatorOpen(false)
        }} onKeyDown={event => {
          if (event.key === 'Escape' && navigatorOpen) {
            event.stopPropagation()
            navigatorToggle.current?.focus()
            setNavigatorOpen(false)
          }
        }}>
          <button ref={navigatorToggle} type="button" className="btn-ghost" aria-expanded={navigatorOpen}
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

        {!readOnly && <button
          className="btn-ghost"
          onClick={onDownloadSigma}
          disabled={sigmaRuleCount === 0 || sigmaDownloading}
          title={sigmaDownloading
            ? 'Building the detection-rule archive — this can take a moment for large reports…'
            : sigmaRuleCount === 0
              ? 'No detection rules match this report’s techniques yet.'
              : `Download all ${sigmaRuleCount} detected rule${sigmaRuleCount === 1 ? '' : 's'} as a ZIP. `
                + 'Use the Coverage page to pick a subset.'
          }
        >
          {sigmaDownloading ? (
            <>
              <Loader2 size={14} className="bundle-status-spin" />
              Preparing…
            </>
          ) : (
            <>
              <FileCode size={14} />
              Detection rules{sigmaRuleCount > 0 ? ` · ${sigmaRuleCount}` : ''}
            </>
          )}
        </button>}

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
        {bundleValidation === 'unknown' && onRevalidate ? (
          <button
            className="btn-ghost"
            onClick={onRevalidate}
            disabled={revalidating}
            title="Rebuild the bundle and validate it again, instead of downloading one with no recorded verdict."
          >
            {revalidating ? <Loader2 size={14} className="bundle-status-spin" /> : null}
            Revalidate
          </button>
        ) : null}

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
            <button
              className="btn-ghost"
              onClick={() => onDownload('reviewed_only')}
              title={
                `Download the STIX 2.1 bundle with reviewed elements only (ADR-0111). ` +
                (unreviewed && (unreviewed.entities > 0 || unreviewed.relationships > 0)
                  ? `${unreviewed.entities} entities and ${unreviewed.relationships} relationships are not reviewed yet and will be left out.`
                  : 'Every shipped element has been reviewed.')
              }
            >
              <Download size={14} />
              Reviewed only{unreviewed && (unreviewed.entities > 0 || unreviewed.relationships > 0)
                ? ` · ${unreviewed.entities + unreviewed.relationships} unreviewed left out`
                : ''}
            </button>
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
  )
}
