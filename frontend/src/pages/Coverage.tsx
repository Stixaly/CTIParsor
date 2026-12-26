// Detection coverage of one job (route /coverage/:jobId, full window): the report's
// ATT&CK techniques with their rules by format, the rule selection (useRuleSelection)
// and the export panel. A promoted rule has no technique of the report, so it sits
// under the PROMOTED_GROUP pseudo-technique.

import { useMemo, useState } from 'react'

import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from 'react-router-dom'

import {
  fetchBundle,
  fetchCoverageReportRules,
  fetchDetectionProposals,
  fetchJob,
  lookupRules,
} from '../api/client'
import {
  COVERAGE_LABEL,
  coverageColor,
  FORMAT_STYLE,
  formatLine,
  formatSoft,
} from '../components/review/tokens'
import { isRecord } from '../components/graph/buildGraphData'
import { useAttackIndex } from '../hooks/useAttackIndex'
import { useCoverage } from '../hooks/useCoverage'
import { useRuleSelection } from '../hooks/useRuleSelection'
import type { SelectableRule } from '../hooks/useRuleSelection'
import type { ProposalMatch, RuleLookupEntry } from '../types'
import { DETECTION_FORMATS } from '../types'
import DrillInStrip from '../components/coverage/DrillInStrip'
import FormatBoard from '../components/coverage/FormatBoard'
import TriCheckbox from '../components/coverage/TriCheckbox'
import CoverageExportPanel from '../components/coverage/CoverageExportPanel'
import { usePromotedRules } from '../hooks/usePromotedRules'
import EvidenceGateBanner, { EvidenceGateError } from '../components/coverage/EvidenceGateBanner'
import type { TechEntry } from '../components/coverage/model'
import { TACTIC_LABEL, TACTIC_ORDER, techniqueColumns } from '../components/coverage/tactics'
import type { TechMeta } from '../components/coverage/tactics'

/** Pseudo-technique for rules promoted from the Proposed-detections panel. They
 *  carry none of the report's techniques — that is why the coverage set missed
 *  them — so they need a bucket of their own rather than a real technique id. */
const PROMOTED_GROUP = '(promoted)'

/** The server answers 413 to a /rules/lookup of more ids than this (#878). */
const LOOKUP_BATCH = 500

export default function Coverage() {
  const { jobId } = useParams<{ jobId: string }>()
  const { data: job } = useQuery({
    queryKey: ['job', jobId],
    queryFn: () => fetchJob(jobId!),
    enabled: !!jobId,
  })
  const { data: coverage, isLoading, isError } = useCoverage(jobId)

  // #1098.2 — the report declares the ATT&CK release it was built with in its run
  // manifest (run_config.manifest.attack.release, the same manifest.attack.release
  // the Navigator layer records, #703).  Its coverage is joined to that release's
  // data, not to whatever track the API runs now: a technique or parent that
  // exists only in the report's track would otherwise be misplaced or dropped.
  // The API serves the index of the release it runs, so when the report declares
  // another release, the names and tactics are read off the report's own STIX bundle
  // — its attack-patterns were written from that release.
  const reportRelease = useMemo(() => {
    const manifest = job?.run_config?.manifest as { attack?: { release?: unknown } } | undefined
    const release = manifest?.attack?.release
    return typeof release === 'string' && /^[0-9]+(?:\.[0-9]+)*$/.test(release) ? release : null
  }, [job])
  // The ATT&CK index of the release the API runs (ADR-0087) → technique →
  // name + domain + tactics.  Until it arrives, or if it fails, names degrade
  // to ids and every technique sits under Other — unless the report declares
  // another release: then its own bundle is the source, even when the running
  // index cannot be loaded to compare against.
  const { data: attack, isError: attackFailed } = useAttackIndex()
  const indexIsReportRelease = !reportRelease
    || (!attackFailed && (!attack?.release || attack.release === reportRelease))
  const { data: bundle, isError: bundleFailed } = useQuery({
    queryKey: ['bundle', jobId],
    queryFn: () => fetchBundle(jobId!),
    enabled: !!jobId && !indexIsReportRelease,
    retry: false,
  })
  const meta = useMemo(() => {
    const m: Record<string, TechMeta> = {}
    // The report's own attack-patterns first (its release); the running index fills
    // the gaps, and is the only source when it is the report's release.
    if (bundle) {
      // A malformed entry (null, a string, no objects array) is skipped, not read (#1641).
      for (const o of Array.isArray(bundle.objects) ? bundle.objects : []) {
        if (!isRecord(o) || o.type !== 'attack-pattern') continue
        const id = typeof o.x_mitre_id === 'string' ? o.x_mitre_id.toUpperCase() : null
        if (!id) continue
        const phases = Array.isArray(o.kill_chain_phases) ? o.kill_chain_phases as unknown[] : []
        const domains = Array.isArray(o.x_mitre_domains) ? o.x_mitre_domains as unknown[] : []
        const tactics = phases
          .map(p => (typeof p === 'object' && p !== null ? (p as Record<string, unknown>).phase_name : null))
          .filter((t): t is string => typeof t === 'string' && t.length > 0)
        m[id] ??= {
          name: typeof o.name === 'string' && o.name ? o.name : id,
          domain: typeof domains[0] === 'string' ? domains[0] : '',
          tactics,
        }
      }
    }
    for (const t of attack?.techniques ?? []) {
      if (t.id) m[t.id.toUpperCase()] ??= { name: t.name ?? t.id, domain: t.domain, tactics: t.tactics ?? [] }
    }
    return m
  }, [attack, bundle])

  // A failed load says so, with a Retry, and draws no figure (#877).
  const {
    data: reportRules, isError: rulesFailed, error: rulesError, refetch: refetchRules,
  } = useQuery({
    queryKey: ['coverage-report-rules', jobId],
    queryFn: () => fetchCoverageReportRules(jobId!),
    enabled: !!jobId,
  })
  // Evidence enrichment for the drill-in chips: the strongest proposal match per
  // rule id. Optional — the strip renders without it.
  const { data: proposals } = useQuery({
    queryKey: ['detection-proposals', jobId, 1000],
    queryFn: () => fetchDetectionProposals(jobId!, 1000),
    enabled: !!jobId,
  })

  // Flatten rules: a single rule may cover MULTIPLE techniques, so it must
  // become ONE selection entry (deduped by id) while each technique keeps a
  // reference to it.
  const { rules, rulesById, techRuleIds } = useMemo(() => {
    const byId = new Map<string, SelectableRule>()
    const techRuleIds = new Map<string, string[]>()
    for (const g of reportRules?.techniques ?? []) {
      const ids: string[] = []
      for (const r of g.rules) {
        ids.push(r.id)
        const seen = byId.get(r.id)
        if (seen) { seen.techniques.push(g.technique_id) }
        else {
          byId.set(r.id, {
            id: r.id, format: r.format, corpus: r.corpus,
            license: r.license ?? 'unknown', severity: r.severity ?? 'unknown',
            title: r.title || r.id, bytes: r.bytes ?? 0,
            techniques: [g.technique_id],
          })
        }
      }
      techRuleIds.set(g.technique_id, ids)
    }
    return { rules: [...byId.values()], rulesById: byId, techRuleIds }
  }, [reportRules])

  // Rules promoted from the Review "Proposed detections" panel. They are by
  // construction OUTSIDE the coverage set — 199 of 200 proposals on one real
  // report — so their metadata has to be fetched by id rather than read off
  // `/coverage/rules`.
  const promoted = usePromotedRules(jobId)
  const promotedIds = useMemo(
    () => [...promoted.promoted].filter(id => !rulesById.has(id)),
    [promoted.promoted, rulesById],
  )
  // Batched: one lookup answers at most LOOKUP_BATCH ids (#878). Not before the
  // report's rules are in: until then every promoted id counts as outside the set.
  const { data: promotedMeta, isSuccess: promotedLoaded, isError: promotedFailed } = useQuery({
    queryKey: ['promoted-rules', jobId, promotedIds.join(',')],
    queryFn: async () => {
      const rules: RuleLookupEntry[] = []
      for (let i = 0; i < promotedIds.length; i += LOOKUP_BATCH) {
        const part = await lookupRules(promotedIds.slice(i, i + LOOKUP_BATCH))
        rules.push(...part.rules)
      }
      return { rules }
    },
    enabled: !!reportRules && promotedIds.length > 0,
  })

  // One selection set over coverage rules AND promoted ones, so the export and
  // every count include both.
  const allRules = useMemo<SelectableRule[]>(() => {
    const extra: SelectableRule[] = (promotedMeta?.rules ?? [])
      .filter(r => !rulesById.has(r.id))
      .map(r => ({
        id: r.id, format: r.format, corpus: r.corpus,
        license: r.license, severity: r.severity,
        title: r.title || r.id, bytes: r.bytes,
        techniques: [PROMOTED_GROUP],
      }))
    return extra.length ? [...rules, ...extra] : rules
  }, [rules, rulesById, promotedMeta])

  // The inventory is complete once both sources answered: pruning exclusions
  // against the coverage rules alone erased the stored exclusion of every
  // promoted rule whose metadata had not arrived yet (#285).
  const inventoryComplete = !!reportRules && (promotedIds.length === 0 || promotedLoaded)
  const selection = useRuleSelection(jobId, allRules, inventoryComplete)

  // Every rule the export can hold, promoted ones included: the panel's
  // per-corpus counts, licences and archive preview look rules up here (#344).
  const allRulesById = useMemo(() => new Map(allRules.map(r => [r.id, r])), [allRules])

  // One TechEntry per coverage cell, in cell order (already sorted by score
  // desc on the API side). Only an enterprise technique gets tactic columns;
  // mobile, ICS and CAPEC ones go to Other, as in the phase band.
  const techs = useMemo<TechEntry[]>(() => {
    const out: TechEntry[] = []
    for (const cell of coverage?.cells ?? []) {
      const id = cell.technique_id
      const ruleIds = techRuleIds.get(id) ?? []
      const byFormat: Record<string, string[]> = {
        sigma: [], suricata: [], yara: [],
      }
      for (const rid of ruleIds) {
        const f = rulesById.get(rid)?.format
        if (f && f in byFormat) byFormat[f].push(rid)
      }
      out.push({
        id,
        name: meta[id]?.name ?? id,
        tactics: techniqueColumns(meta[id]),
        score: cell.score,
        ruleIds,
        byFormat: byFormat as TechEntry['byFormat'],
      })
    }
    return out
  }, [coverage, meta, techRuleIds, rulesById])

  const techsById = useMemo(() => new Map(techs.map(t => [t.id, t])), [techs])

  // Group techniques by tactic (kill-chain order) for the matrix columns.
  const columns = useMemo(() => {
    const byTactic: Record<string, TechEntry[]> = {}
    for (const t of techs) {
      for (const tac of t.tactics) {
        const key = TACTIC_ORDER.includes(tac) ? tac : 'other'
        ;(byTactic[key] ??= []).push(t)
      }
    }
    return [...TACTIC_ORDER, 'other']
      .filter(t => byTactic[t]?.length)
      .map(t => ({ tactic: t, label: TACTIC_LABEL[t] ?? t, techs: byTactic[t] }))
  }, [techs])

  // Strongest proposal match per rule id (matches arrive sorted by weight desc).
  const evidence = useMemo(() => {
    const m = new Map<string, ProposalMatch>()
    for (const p of proposals?.proposals ?? []) {
      if (p.matches.length > 0) m.set(p.id, p.matches[0])
    }
    return m
  }, [proposals])

  // ADR-0030 gate figures. `(untagged)` is the group of rules reached by evidence
  // alone — no YARA rule carries an ATT&CK tag, so that group is their only route.
  const gate = useMemo(() => {
    const untagged = (reportRules?.techniques ?? [])
      .find(g => g.technique_id === '(untagged)')?.rules.length ?? 0
    // Counted over DISTINCT ids: one rule can sit under several techniques and
    // would otherwise be counted once per group.
    const corroboratedIds = new Set<string>()
    // Rules admitted ONLY by a brand/title match — no literal value at all.
    const brandOnlyIds = new Set<string>()
    for (const g of reportRules?.techniques ?? []) {
      for (const r of g.rules) {
        if (r.evidence_count >= 2) corroboratedIds.add(r.id)
        if (r.title_count > 0 && r.matches.every(m => m.kind === 'title')) {
          brandOnlyIds.add(r.id)
        }
      }
    }
    return {
      ruleTotal: reportRules?.rule_total ?? 0,
      tagTotal: reportRules?.tag_total ?? 0,
      untagged,
      corroborated: corroboratedIds.size,
      brand: brandOnlyIds.size,
    }
  }, [reportRules])

  const [drillId, setDrillId] = useState<string | null>(null)
  // Default to the first (highest-scoring) technique once coverage arrives.
  const drillTech = (drillId ? techsById.get(drillId) : undefined) ?? techs[0] ?? null

  if (!jobId) return null

  return (
    <div className="cov-page" style={{ padding: '20px 28px', maxWidth: '100%', color: 'var(--ink)' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 14, marginBottom: 8 }}>
        <Link to={`/review/${jobId}`} className="link">← Review</Link>
        <Link to={`/graph/${jobId}`} className="link">Graph</Link>
        <h1 style={{ fontSize: 18, margin: 0 }}>Detection Coverage</h1>
        {job && <span style={{ color: 'var(--ink-3)', fontSize: 13 }}>{job.original_filename}</span>}
        {(() => {
          // The release the coverage was actually joined against: the one the
          // report declares when its own bundle supplied the data (#1098.2),
          // else the API's running one — a bundle that failed to load leaves the
          // running index as the real source, and the label says so.
          const joinedRelease = reportRelease && !bundleFailed ? reportRelease : attack?.release ?? null
          const mismatch = !!(reportRelease && !bundleFailed && attack?.release && reportRelease !== attack.release)
          return joinedRelease && (
            <span
              style={{ color: 'var(--ink-3)', fontSize: 12 }}
              title={mismatch
                ? `The report was built with ATT&CK ${reportRelease}; its technique names and tactics come from its own bundle. The API now runs ${attack?.release}.`
                : 'Technique names and tactics come from this ATT&CK release: the one the API runs (ATTACK_RELEASE)'}
            >
              ATT&CK {joinedRelease}
            </span>
          )
        })()}
      </div>

      <div style={{
        background: 'var(--accent-soft)', color: 'var(--ink-2)', borderRadius: 8,
        padding: '8px 12px', fontSize: 12.5, marginBottom: 14,
      }}>
        <strong>Readiness, not validation.</strong> Cells show whether (and from how many
        independent rule corpora) a detection exists for each extracted technique — not that
        a rule was tested against live telemetry.
      </div>

      <div style={{ marginBottom: 14 }}>
        {reportRules ? (
          <EvidenceGateBanner
            ruleTotal={gate.ruleTotal}
            tagTotal={gate.tagTotal}
            untaggedCount={gate.untagged}
            corroboratedCount={gate.corroborated}
            brandCount={gate.brand}
          />
        ) : rulesFailed && (
          <EvidenceGateError error={rulesError} onRetry={() => refetchRules()} />
        )}
      </div>

      {techs.length > 0 && (
        <FormatBoard techs={techs} rules={allRules} selection={selection} />
      )}

      {isLoading && <p style={{ color: 'var(--ink-3)' }}>Computing coverage…</p>}
      {isError && <p style={{ color: 'var(--no)' }}>Could not load coverage.</p>}
      {coverage && coverage.techniques_total === 0 && (
        <p style={{ color: 'var(--ink-3)' }}>No ATT&CK techniques were extracted from this report.</p>
      )}

      {coverage && coverage.techniques_total > 0 && (
        // Tactic columns wrap onto rows as the width allows (auto-fill keeps
        // them ≥ 196 px, unstretched on a wide screen).  In one scrolling row
        // the columns past the right edge were easy to miss: the scrollbar sat
        // under the tallest column, far below the visible cards.
        <div style={{
          display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(196px, 1fr))',
          gap: '16px 10px', alignItems: 'start', paddingBottom: 12,
        }}>
          {columns.map(({ tactic, label, techs: colTechs }) => {
            // Union of rule ids across the column (a rule under two techniques
            // of the same tactic counts once).
            const colIds = [...new Set(colTechs.flatMap(t => t.ruleIds))]
            const colSel = selection.selectedOf(colIds)
            return (
              <div key={tactic} style={{ minWidth: 0 }}>
                <div
                  onClick={() => selection.toggleScope(colIds)}
                  style={{
                    display: 'flex', alignItems: 'center', gap: 6,
                    padding: '3px 4px 5px', borderBottom: '1px solid var(--rule)',
                    marginBottom: 6, cursor: 'pointer',
                  }}
                >
                  <TriCheckbox
                    sel={colSel}
                    total={colIds.length}
                    size={14}
                    onToggle={() => selection.toggleScope(colIds)}
                  />
                  <span style={{
                    fontSize: 11, fontWeight: 600, textTransform: 'uppercase',
                    letterSpacing: '0.3px', color: 'var(--ink-3)',
                  }}>{label}</span>
                  <span style={{
                    fontFamily: '"JetBrains Mono",monospace', fontSize: 10, color: 'var(--ink-4)',
                    marginLeft: 'auto',
                  }}>{colIds.length ? `${colSel}/${colIds.length}` : '—'}</span>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                  {colTechs.map(t => {
                    const cc = coverageColor(t.score)
                    const tSel = selection.selectedOf(t.ruleIds)
                    const present = DETECTION_FORMATS
                      .filter(f => t.byFormat[f].length > 0)
                      .map(f => `${FORMAT_STYLE[f].label} ${t.byFormat[f].length}`)
                    const cellTitle = present.length
                      ? `${COVERAGE_LABEL[t.score]} · ${present.join(' · ')}`
                      : `${COVERAGE_LABEL[t.score]} · no rule in any format`
                    return (
                      <div
                        key={t.id}
                        onClick={() => setDrillId(t.id)}
                        title={cellTitle}
                        style={{
                          background: cc.background, color: cc.color,
                          border: `1px solid ${cc.border}`,
                          outline: drillTech?.id === t.id ? '2px solid var(--accent)' : 'none',
                          borderRadius: 5, padding: '5px 7px',
                          display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer',
                        }}
                      >
                        <TriCheckbox
                          sel={tSel}
                          total={t.ruleIds.length}
                          size={14}
                          title={t.ruleIds.length
                            ? `${tSel} of ${t.ruleIds.length} rules selected`
                            : 'No rules to select'}
                          onToggle={() => selection.toggleScope(t.ruleIds)}
                        />
                        <span style={{
                          fontFamily: '"JetBrains Mono",monospace', fontSize: 10.5, fontWeight: 600,
                          flexShrink: 0,
                        }}>{t.id}</span>
                        <span style={{
                          fontSize: 11, lineHeight: 1.2, minWidth: 0,
                          overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                        }}>{t.name}</span>
                        <span style={{
                          display: 'flex', gap: 2, marginLeft: 'auto', flexShrink: 0,
                        }}>
                          {DETECTION_FORMATS.map(f => {
                            const has = t.byFormat[f].length > 0
                            const anySel = has && selection.selectedOf(t.byFormat[f]) > 0
                            return (
                              <span
                                key={f}
                                title={`${FORMAT_STYLE[f].label}: ${t.byFormat[f].length} rule(s)`}
                                style={{
                                  width: 5, height: 14, borderRadius: 1.5,
                                  background: anySel ? formatLine(f) : has ? formatSoft(f) : 'transparent',
                                  border: `1px solid ${has ? formatLine(f) : 'var(--rule)'}`,
                                }}
                              />
                            )
                          })}
                        </span>
                      </div>
                    )
                  })}
                </div>
              </div>
            )
          })}
        </div>
      )}

      {/* Neither the drill-in nor the export is drawn without the report's rules (#877). */}
      {!reportRules
        ? (rulesFailed ? null : <p style={{ color: 'var(--ink-3)' }}>Loading rules…</p>)
        : (
          <>
            <DrillInStrip
              tech={drillTech}
              selection={selection}
              rulesById={rulesById}
              evidence={evidence}
            />
            {/* hasPromoted comes from the promotions themselves, not from the metadata
                that has arrived: while the lookup is pending the plain GET must already
                be off, or the archive silently lacks the promoted rules (#486). */}
            <CoverageExportPanel
              jobId={jobId}
              reportName={job?.original_filename ?? ''}
              columns={columns}
              rules={allRules}
              rulesById={allRulesById}
              selection={selection}
              hasPromoted={promotedIds.length > 0}
              inventoryComplete={inventoryComplete}
              inventoryFailed={promotedIds.length > 0 && promotedFailed}
            />
          </>
        )}
    </div>
  )
}
