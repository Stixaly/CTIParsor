// Modal shown while a job runs: the five pipeline stages and the partial graph the
// stream fills in. The data comes from useSSE, which follows the job's progress
// stream. Tab focus stays inside the dialog, and returns to returnFocusTo on close.

import { X, Loader2, CheckCircle2, AlertCircle, Ban, Clock } from 'lucide-react'
import { useSSE } from '../hooks/useSSE'
import { useEffect, useId, useMemo, useRef, type RefObject } from 'react'
import GraphCanvas, { type GraphCanvasHandle } from './graph/GraphCanvas'
import { buildGraphData } from './graph/buildGraphData'
import type { Entity, PartialGraphEvent, Relationship } from '../types'
import { stageOrder } from '../types'

type PartialGraphNode = NonNullable<PartialGraphEvent['nodes']>[number]
type PartialGraphLink = NonNullable<PartialGraphEvent['links']>[number]

// The live graph shows every type it streams.
const NO_HIDDEN_TYPES = new Set<string>()

const STAGES = [
  { n: 1, label: 'Ingestion' },
  { n: 2, label: 'Extraction' },
  { n: 3, label: 'LLM Enrichment' },
  { n: 4, label: 'STIX Mapping' },
  { n: 5, label: 'Validation' },
]

// What Tab may reach inside the dialog.
const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), '
  + 'textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'

interface Props {
  jobId: string
  filename: string
  onClose: () => void
  /** Where the focus goes on close when the element that had it at the opening
   *  is gone: Create job closes with the new-report dialog. */
  returnFocusTo?: RefObject<HTMLElement | null>
}

export default function ProgressModal({ jobId, filename, onClose, returnFocusTo }: Props) {
  const { events, done, lost, partialGraphEvents, queued } = useSSE(jobId)

  // Accumulate streaming graph
  const { sNodes, sEdges, byId, deg, adj } = useMemo(() => {
    const nodeMap = new Map<string, PartialGraphNode>()
    const edgeMap = new Map<string, PartialGraphLink>()

    for (const e of partialGraphEvents) {
      for (const n of e.nodes || []) {
        if (!nodeMap.has(n.id)) nodeMap.set(n.id, n)
      }
      for (const l of e.links || []) {
        const key = `${l.source}-${l.type}-${l.target}`
        if (!edgeMap.has(key)) edgeMap.set(key, l)
      }
    }

    const gEntities = Array.from(nodeMap.values()).map((n): Entity => ({
      id: n.id,
      job_id: jobId,
      value: n.name,
      entity_type: n.type,
      context: '',
      confidence: 1.0,
      mitre_id: null,
      accepted: true,
      source: 'llm',
    }))

    const gRelationships = Array.from(edgeMap.values()).map((l): Relationship => ({
      id: `${l.source}-${l.type}-${l.target}`,
      job_id: jobId,
      source_value: l.source,
      relationship_type: l.type,
      target_value: l.target,
      confidence: 1.0,
      accepted: true,
      evidence_text: null,
    }))

    const layoutData = buildGraphData(gEntities, gRelationships)
    return { sNodes: layoutData.nodes, sEdges: layoutData.edges, ...layoutData }
  }, [partialGraphEvents, jobId])

  const graphRef = useRef<GraphCanvasHandle>(null)

  // A dialog (WCAG 2.4.3): the focus moves to its Close button when it opens
  // (Create job leaves it on a button that is gone); Tab and Shift+Tab stay
  // inside it; Escape closes it, as it closes the new-report dialog; on close
  // the focus goes back to the element that had it at the opening ("View
  // progress"), or to `returnFocusTo` when that element is gone.
  const titleId = useId()
  const dialogRef = useRef<HTMLDivElement>(null)
  const closeRef = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    const active = document.activeElement
    const opener = active instanceof HTMLElement && active !== document.body ? active : null
    const fallback = returnFocusTo?.current
    closeRef.current?.focus()
    return () => {
      const back = opener?.isConnected ? opener : fallback
      back?.focus()
    }
  }, [returnFocusTo])
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { onClose(); return }
      const dialog = dialogRef.current
      if (e.key !== 'Tab' || !dialog) return
      const focusable = Array.from(dialog.querySelectorAll<HTMLElement>(FOCUSABLE))
      const first = focusable[0]
      const last = focusable[focusable.length - 1]
      const inside = dialog.contains(document.activeElement)
      const leaving = !inside || document.activeElement === (e.shiftKey ? first : last)
      if (!leaving) return
      e.preventDefault()
      const target = e.shiftKey ? last : first
      target?.focus()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [onClose])

  // A sub-stage id ("1f") is placed on the 1..5 scale, so Ingestion stays ticked (#882).
  const completedStages = new Set(events.filter(e => e.stage).map(e => stageOrder(e.stage!)))
  const latest = events.filter(e => e.stage !== undefined).slice(-1)[0]
  const failed = events.some(e => e.status === 'failed')
  // #1150: the cancel route stores its done event as {"status": "cancelled"} — the
  // dialog must say so, never "Pipeline failed", and tick nothing green.
  const cancelled = events.some(e => e.status === 'cancelled')
  // #1527: the stream can also close before the job ends (its time limit, an expired
  // session), with a done event that carries the running status and an `error`. Only a
  // status that says the run succeeded is a success; any other end is an unknown outcome.
  const succeeded = done && !lost && !failed && !cancelled
    && events.some(e => e.status === 'for_review' || e.status === 'completed')
  // #1868: the job is in the worker queue and nothing has reported since. The worker says
  // "Processing started" when it takes the job, in an event with no stage number: any progress
  // event ends the wait, and the dialog then shows what it always did.
  const waiting = queued != null && !done && !lost && events.length === 0
  const currentStageN = stageOrder(latest?.stage ?? 0)

  // Latest event for a given stage (used for completed detail lines)
  const latestForStage = (n: number) =>
    [...events].reverse().find(e => e.stage === n)

  // All events for stage 3 — we want the latest running totals
  const latestStage3 = latestForStage(3)

  const getStageDetail = (n: number): string => {
    const ev = latestForStage(n)
    if (!ev) return ''

    if (n === 1) {
      return `${ev.chars?.toLocaleString() ?? '?'} chars → ${ev.chunks ?? '?'} chunks`
    }

    if (n === 2) {
      const parts: string[] = [`${ev.entities ?? 0} entities`]
      if (ev.gazetteer)     parts.push(`${ev.gazetteer} gazetteer`)
      if (ev.semantic_ttps) parts.push(`${ev.semantic_ttps} semantic TTPs`)
      if (ev.cyner)         parts.push(`${ev.cyner} CyNER`)
      if (ev.gliner)        parts.push(`${ev.gliner} GLiNER`)
      return parts.join(' · ')
    }

    if (n === 3) {
      const chunkPart = ev.total ? `chunk ${ev.chunk}/${ev.total}` : ''
      const entityParts: string[] = []
      if ((ev.malware ?? 0) > 0)        entityParts.push(`${ev.malware} malware`)
      if ((ev.actors  ?? 0) > 0)        entityParts.push(`${ev.actors} actors`)
      if ((ev.tools   ?? 0) > 0)        entityParts.push(`${ev.tools} tools`)
      if ((ev.relationships ?? 0) > 0)  entityParts.push(`${ev.relationships} rels`)
      return [chunkPart, entityParts.join(' · ')].filter(Boolean).join('  ·  ')
    }

    if (n === 4) return `${ev.objects ?? 0} STIX objects`
    if (n === 5) return ev.valid ? 'Valid ✓' : 'Validation warnings'
    return ''
  }

  // Live sub-detail shown while Stage 3 is active (entity accumulation ticker)
  const stage3Live = (() => {
    if (!latestStage3 || currentStageN !== 3) return null
    const parts: string[] = []
    if ((latestStage3.malware ?? 0) > 0)       parts.push(`${latestStage3.malware} malware`)
    if ((latestStage3.actors  ?? 0) > 0)       parts.push(`${latestStage3.actors} actors`)
    if ((latestStage3.tools   ?? 0) > 0)       parts.push(`${latestStage3.tools} tools`)
    if ((latestStage3.relationships ?? 0) > 0) parts.push(`${latestStage3.relationships} rels`)
    return parts.length ? parts.join(' · ') : null
  })()

  const hasGraph = sNodes.length > 0

  return (
    <div style={{
      position: 'fixed', inset: 0,
      background: 'rgba(0,0,0,0.55)',
      backdropFilter: 'blur(4px)',
      display: 'flex', alignItems: 'center', justifyContent: 'center',
      zIndex: 100,
      padding: '24px',
    }}>
      <div ref={dialogRef} role="dialog" aria-modal="true" aria-labelledby={titleId} style={{
        background: 'var(--bg-elev)',
        border: '1px solid var(--rule)',
        borderRadius: 16,
        boxShadow: 'var(--shadow-pop)',
        width: '100%',
        maxWidth: hasGraph ? 1000 : 420,
        display: 'flex',
        flexDirection: 'column',
        overflow: 'hidden',
        maxHeight: '90vh',
        transition: 'max-width 0.3s ease',
      }}>
        {/* Header — spans the dialog, so Close stays in its corner whatever
            the width.  It used to move into the graph pane once the graph
            appeared, and a narrow window pushed that pane (and the button)
            out of the clipped dialog. */}
        <div style={{
          display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', gap: 12,
          padding: '24px 24px 0', flexShrink: 0,
        }}>
          <div style={{ minWidth: 0 }}>
            <div id={titleId} style={{ fontSize: 15, fontWeight: 700, color: 'var(--ink)' }}>Processing report</div>
            <div style={{ fontSize: 12, color: 'var(--ink-3)', marginTop: 3, maxWidth: 320, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {filename}
            </div>
          </div>
          <button
            ref={closeRef}
            onClick={onClose}
            className="back"
            style={{ width: 28, height: 28, flexShrink: 0 }}
            title={done ? 'Close' : 'Dismiss — pipeline continues in background'}
          >
            <X size={15} />
          </button>
        </div>

        {/* Progress beside the live graph; stacked below 760 px (.pm-body). */}
        <div className={`pm-body ${hasGraph ? 'has-graph' : ''}`}>
        {/* Left side: Progress */}
        <div className="pm-progress" style={{
          padding: '20px 24px 20px',
          display: 'flex',
          flexDirection: 'column',
        }}>

          {/* Stage list */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12, flex: 1, overflowY: 'auto' }}>
            {STAGES.map(stage => {
              // Finished only on success: the stage a failed, lost, cancelled (#1150) or
              // unknown (#1527) run was in is not known to be complete, and must not be
              // ticked green (#347, #293).
              const isComplete = completedStages.has(stage.n) && (succeeded || currentStageN > stage.n)
              const isActive   = !done && currentStageN === stage.n
              const detail = getStageDetail(stage.n)

              return (
                <div key={stage.n} style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
                  <div style={{ width: 22, height: 22, flexShrink: 0, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                    {isComplete ? (
                      <CheckCircle2 size={18} style={{ color: 'var(--ok)' }} />
                    ) : isActive ? (
                      <Loader2 size={18} className="animate-spin" style={{ color: 'var(--accent)' }} />
                    ) : (
                      <div style={{ width: 14, height: 14, borderRadius: '50%', border: '2px solid var(--rule)' }} />
                    )}
                  </div>
                  <div style={{ flex: 1 }}>
                    <div style={{
                      fontSize: 13,
                      fontWeight: isActive ? 600 : 400,
                      color: isComplete ? 'var(--ink)' : isActive ? 'var(--accent)' : 'var(--ink-4)',
                    }}>
                      Stage {stage.n} — {stage.label}
                    </div>
                    {isComplete && detail && (
                      <div style={{ fontSize: 11, color: 'var(--ink-3)', marginTop: 2, fontFamily: "'JetBrains Mono', monospace" }}>
                        {detail}
                      </div>
                    )}
                    {isActive && detail && (
                      <div style={{ fontSize: 11, color: 'var(--accent)', marginTop: 2, fontFamily: "'JetBrains Mono', monospace" }}>
                        {detail}
                      </div>
                    )}
                    {isActive && stage.n === 3 && stage3Live && (
                      <div style={{ fontSize: 10.5, color: 'var(--ink-3)', marginTop: 2, fontFamily: "'JetBrains Mono', monospace" }}>
                        {stage3Live}
                      </div>
                    )}
                  </div>
                </div>
              )
            })}
          </div>

          {/* Footer status */}
          <div style={{ marginTop: 18, paddingTop: 14, borderTop: '1px solid var(--rule)' }}>
            {failed ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, color: 'var(--no)' }}>
                <AlertCircle size={15} />
                Pipeline failed — check server logs
              </div>
            ) : cancelled ? (
              <div role="status" style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, color: 'var(--ink-2)' }}>
                <Ban size={15} />
                Cancelled — the run stopped, the source document is kept
              </div>
            ) : lost ? (
              <div role="status" style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, color: 'var(--warn)' }}>
                <AlertCircle size={15} />
                Lost the connection to the progress stream — the job may still be running; check its status in the reports list
              </div>
            ) : succeeded ? (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, color: 'var(--ok)' }}>
                <CheckCircle2 size={15} />
                Complete — ready for review
              </div>
            ) : done ? (
              <div role="status" style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, color: 'var(--warn)' }}>
                <AlertCircle size={15} />
                Progress updates stopped before the result — the job may still be running; check its status in the reports list
              </div>
            ) : waiting ? (
              // The position is where the job stood when it was added, not where it stands now.
              <div role="status" style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, color: 'var(--ink-3)' }}>
                <Clock size={15} />
                {queued.position !== null
                  ? `Waiting in the queue (position ${queued.position} when it was added)`
                  : 'Waiting in the queue'}
              </div>
            ) : (
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, color: 'var(--ink-3)' }}>
                <Loader2 size={15} className="animate-spin" />
                Running pipeline…
              </div>
            )}
          </div>
        </div>

        {/* Right side: Graph Stream */}
        {hasGraph && (
          <div className="pm-graph">
            <div style={{ position: 'absolute', top: 16, left: 16, zIndex: 10, display: 'flex', gap: 8, alignItems: 'center', background: 'var(--bg)', border: '1px solid var(--rule)', padding: '4px 10px', borderRadius: 16, fontSize: 12, fontWeight: 500 }}>
              <div style={{ width: 8, height: 8, borderRadius: '50%', background: 'var(--accent)', animation: 'livePulse 2s ease-in-out infinite' }} />
              Live Extractor
            </div>
            <GraphCanvas
              ref={graphRef}
              nodes={sNodes}
              edges={sEdges}
              byId={byId}
              deg={deg}
              adj={adj}
              layout="force"
              hiddenTypes={NO_HIDDEN_TYPES}
              selectedId={null}
              hoverId={null}
              showLabels={true}
              onSelect={() => {}}
              onHover={() => {}}
              focusSignal={null}
            />
          </div>
        )}
        </div>
      </div>
    </div>
  )
}
