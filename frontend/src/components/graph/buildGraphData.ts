/**
 * Pure derivation of graph data (nodes, edges, adjacency, counts) from the
 * raw entities + relationships the API returns.
 *
 * Extracted from Graph.tsx so it can be unit-tested without rendering React.
 *
 * Relationships reference entities by VALUE (source_value / target_value), not
 * by id — mirroring the STIX bundle's by-value relationship model.  We build a
 * value→entityId map; edges whose endpoints don't resolve are skipped and
 * counted in `unmatchedCount`.
 */
import type {
  BundleLedger, Entity, LedgerEntity, LedgerObjectInfo, LedgerRelationship, LedgerRemoval, LedgerWithheld,
  Relationship,
} from '../../types'
import type { GraphNode, GraphEdge } from './graphLayout'

export interface GraphData {
  nodes: GraphNode[]
  edges: GraphEdge[]
  byId: Map<string, GraphNode>
  deg: Record<string, number>
  adj: Record<string, Set<string>>
  typeCounts: Record<string, number>
  unmatchedCount: number
  /** Review graph with a ledger: what the stored bundle did with each
   *  relationship row, by row id (ADR-0061).  Absent rows were not in the
   *  build (added since, or no ledger). */
  fate?: Map<string, LedgerRelationship>
  /** value key (trimmed, lower-cased) → the visible nodes sharing it, when more
   *  than one does (#1251).  Edges resolve by value with last-writer-wins, so
   *  with a shared value all the links land on one node and the others look
   *  orphaned: the UI marks these homonym nodes. */
  sharedValues?: Map<string, GraphNode[]>
}

/** Groups nodes by value key (trimmed, lower-cased) and keeps only the keys
 *  shared by more than one node — the homonyms whose by-value edges are
 *  ambiguous (#1251). */
export function findSharedValues(nodes: readonly GraphNode[]): Map<string, GraphNode[]> {
  const byValue = new Map<string, GraphNode[]>()
  for (const n of nodes) {
    const k = n.name.trim().toLowerCase()
    const arr = byValue.get(k)
    if (arr) arr.push(n)
    else byValue.set(k, [n])
  }
  const shared = new Map<string, GraphNode[]>()
  for (const [k, arr] of byValue) {
    if (arr.length > 1) shared.set(k, arr)
  }
  return shared
}

const relKey = (s: string, v: string, t: string) =>
  `${s.trim().toLowerCase()}\u0000${v.trim().toLowerCase()}\u0000${t.trim().toLowerCase()}`

export const isRecord = (x: unknown): x is Record<string, unknown> =>
  typeof x === 'object' && x !== null && !Array.isArray(x)

export const asArray = <T = unknown>(v: unknown): T[] =>
  Array.isArray(v) ? (v as T[]) : []

export const asObjectArray = <T>(v: unknown): T[] =>
  asArray(v).filter(isRecord) as unknown as T[]

/** Own-property lookup on plain dictionaries so prototype keys never leak. */
export const ownGet = <T>(table: Record<string, T>, key: string): T | undefined =>
  Object.prototype.hasOwnProperty.call(table, key) ? table[key] : undefined

export const optStr = (v: unknown): string | undefined =>
  typeof v === 'string' ? v : undefined

/** Convert untrusted values to string without throwing on `{ toString: 1 }` or null-prototype objects. */
export function safeText(v: unknown, fallback = ''): string {
  if (typeof v === 'string') return v
  if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint') return String(v)
  if (v == null) return fallback
  try {
    return String(v)
  } catch {
    return fallback
  }
}

/** Filter untrusted review entities to records with required string fields. */
export const filterEntities = (rawEntities: unknown): Entity[] =>
  asArray(rawEntities)
    .filter(
      (e): e is Entity => isRecord(e) && typeof e.id === 'string' && typeof e.value === 'string' && typeof e.entity_type === 'string',
    )
    .map(e => ({
      ...e,
      job_id: optStr(e.job_id) ?? '',
      context: optStr(e.context) ?? '',
      source: optStr(e.source) ?? '',
      mitre_id: optStr(e.mitre_id) ?? null,
      confidence: typeof e.confidence === 'number' && Number.isFinite(e.confidence) ? e.confidence : 0,
      accepted: typeof e.accepted === 'boolean' || e.accepted == null ? e.accepted : null,
      held_reason: optStr(e.held_reason) ?? null,
      baseline_stix_id: optStr(e.baseline_stix_id) ?? null,
    }))

/** Filter untrusted review relationships to records with required string fields. */
export const filterRelations = (rawRelations: unknown): Relationship[] =>
  asArray(rawRelations)
    .filter(
      (r): r is Relationship =>
        isRecord(r)
        && typeof r.id === 'string'
        && typeof r.source_value === 'string'
        && typeof r.relationship_type === 'string'
        && typeof r.target_value === 'string',
    )
    .map(r => ({
      ...r,
      job_id: optStr(r.job_id) ?? '',
      evidence_text: optStr(r.evidence_text) ?? null,
      confidence: typeof r.confidence === 'number' && Number.isFinite(r.confidence) ? r.confidence : 0,
      accepted: typeof r.accepted === 'boolean' || r.accepted == null ? r.accepted : null,
      start_time: optStr(r.start_time) ?? null,
      stop_time: optStr(r.stop_time) ?? null,
      held_reason: optStr(r.held_reason) ?? null,
      baseline_stix_id: optStr(r.baseline_stix_id) ?? null,
    }))

/** Normalize one ledger relationship entry from untrusted JSON, or null if unusable. */
export function normalizeLedgerRel(raw: unknown): LedgerRelationship | null {
  if (!isRecord(raw)) return null
  if (
    typeof raw.source_value !== 'string'
    || typeof raw.relationship_type !== 'string'
    || typeof raw.target_value !== 'string'
  ) {
    return null
  }
  const changes: LedgerRelationship['changes'] = []
  for (const c of asArray(raw.changes)) {
    if (!isRecord(c) || typeof c.kind !== 'string' || typeof c.from !== 'string' || typeof c.to !== 'string') continue
    if (c.kind !== 'verb' && c.kind !== 'reroute' && c.kind !== 'direction') continue
    changes.push({
      kind: c.kind,
      from: c.from,
      to: c.to,
      reason: optStr(c.reason),
      ...(c.end === 'source' || c.end === 'target' ? { end: c.end } : {}),
    })
  }
  let times: LedgerRelationship['times']
  if (raw.times !== undefined) {
    times = []
    for (const t of asArray(raw.times)) {
      if (!isRecord(t) || typeof t.role !== 'string') continue
      times.push({
        kind: 'time',
        id: optStr(t.id) ?? '',
        role: t.role as NonNullable<LedgerRelationship['times']>[number]['role'],
        value: optStr(t.value),
        precision: optStr(t.precision),
        status: (optStr(t.status) ?? 'unresolved') as NonNullable<LedgerRelationship['times']>[number]['status'],
        outcome: (optStr(t.outcome) ?? 'withheld') as NonNullable<LedgerRelationship['times']>[number]['outcome'],
        reason: optStr(t.reason),
        ...(t.field === 'start_time' || t.field === 'stop_time' ? { field: t.field } : {}),
      })
    }
  }
  return {
    ...(raw as unknown as LedgerRelationship),
    outcome: (optStr(raw.outcome) ?? 'emitted') as LedgerRelationship['outcome'],
    stix_id: optStr(raw.stix_id),
    final_type: optStr(raw.final_type),
    source_ref: optStr(raw.source_ref),
    target_ref: optStr(raw.target_ref),
    reason: optStr(raw.reason),
    merged_with: optStr(raw.merged_with),
    stix_ref: optStr(raw.stix_ref),
    detail: optStr(raw.detail),
    changes,
    ...(times !== undefined ? { times } : {}),
  }
}

/** Normalize an untrusted mapping ledger so every collection is an array of valid records. */
export function normalizeLedger(raw: unknown): BundleLedger | null {
  if (!isRecord(raw)) return null
  const objects: Record<string, LedgerObjectInfo> = {}
  if (isRecord(raw.objects)) {
    for (const [id, info] of Object.entries(raw.objects)) {
      if (isRecord(info)) {
        const { origin: rawOrigin, ...rest } = info
        const origin = typeof rawOrigin === 'string' && rawOrigin.length > 0 ? rawOrigin : undefined
        Object.defineProperty(objects, id, {
          value: { ...rest, ...(origin !== undefined ? { origin } : {}) } as LedgerObjectInfo,
          enumerable: true,
          writable: true,
          configurable: true,
        })
      }
    }
  }
  return {
    version: typeof raw.version === 'number' && Number.isFinite(raw.version) ? raw.version : 1,
    objects,
    entities: asObjectArray<LedgerEntity>(raw.entities)
      .filter(e => typeof e.entity_type === 'string' && typeof e.value === 'string')
      .map(e => ({
        ...e,
        outcome: (optStr(e.outcome) ?? 'emitted') as LedgerEntity['outcome'],
        stix_id: optStr(e.stix_id),
        stix_type: optStr(e.stix_type),
        stix_name: optStr(e.stix_name),
        reason: optStr(e.reason),
        input: optStr(e.input),
        mitre_id: optStr(e.mitre_id),
        written: optStr(e.written),
        replaced_by: optStr(e.replaced_by),
        attack_release: optStr(e.attack_release),
      })),
    relationships: asArray(raw.relationships)
      .map(normalizeLedgerRel)
      .filter((l): l is LedgerRelationship => l !== null),
    removed: asObjectArray<LedgerRemoval>(raw.removed)
      .filter(r => typeof r.stix_id === 'string' && typeof r.reason === 'string')
      .map(r => ({
        ...r,
        kind: (r.kind === 'object' || r.kind === 'relationship' || r.kind === 'baseline' ? r.kind : 'object'),
        replaced_by: optStr(r.replaced_by),
        name: optStr(r.name),
        error: optStr(r.error),
      })),
    ...(raw.withheld !== undefined
      ? {
          withheld: asObjectArray<LedgerWithheld>(raw.withheld)
            .filter(w => typeof w.source_ref === 'string' && typeof w.target_ref === 'string' && typeof w.relationship_type === 'string')
            .map(w => ({
              ...w,
              origin: optStr(w.origin),
              rule: optStr(w.rule),
              reason: optStr(w.reason),
            })),
        }
      : {}),
  }
}

export function buildGraphData(
  rawEntities: Entity[],
  rawRelations: Relationship[],
  ledger?: BundleLedger | null,
): GraphData {
  const safeLedger = normalizeLedger(ledger)
  // Ledger entries by row value, so each drawn row can say whether it ships.
  // Several entries can share a key (duplicate rows); one that shipped wins.
  const ledgerByKey = new Map<string, LedgerRelationship>()
  for (const l of safeLedger?.relationships ?? []) {
    const k = relKey(l.source_value, l.relationship_type, l.target_value)
    const prev = ledgerByKey.get(k)
    if (!prev || (prev.outcome === 'dropped' && l.outcome !== 'dropped')) ledgerByKey.set(k, l)
  }
  const fate = safeLedger ? new Map<string, LedgerRelationship>() : undefined

  const safeEntities = filterEntities(rawEntities)
  const safeRelations = filterRelations(rawRelations)

  // Show only non-rejected entities.
  const visible = safeEntities.filter(e => e.accepted !== false)

  // value (trimmed, lowercase) → entity id.  Last writer wins on duplicate values, the
  // same ambiguity the backend has when resolving relationships by value.
  const valueToId = new Map<string, string>()
  visible.forEach(e => valueToId.set(e.value.trim().toLowerCase(), e.id))

  const nodes: GraphNode[] = visible.map(e => ({
    id: e.id, type: e.entity_type, name: e.value,
    confidence: e.confidence, source: e.source,
    mitre_id: e.mitre_id, context: e.context ?? '',
    accepted: e.accepted,
  }))
  const byId = new Map(nodes.map(n => [n.id, n]))

  // Degree map (initialised to 0 for every node). Null-prototype avoids __proto__ collisions.
  const deg: Record<string, number> = Object.create(null) as Record<string, number>
  nodes.forEach(n => { deg[n.id] = 0 })

  // Resolve edges by value → id; skip + count unresolved endpoints.
  // Rejected edges stay in `edges` (the link editor lists them, so they can be
  // reset) but not in `deg` / `adj`: those size the nodes, drive the layouts
  // and the neighbour highlight, and a link that is no longer drawn must not.
  let unmatchedCount = 0
  const edges: GraphEdge[] = []
  const adj: Record<string, Set<string>> = Object.create(null) as Record<string, Set<string>>
  nodes.forEach(n => { adj[n.id] = new Set() })
  safeRelations.forEach(r => {
    const srcId = valueToId.get(r.source_value.trim().toLowerCase())
    const tgtId = valueToId.get(r.target_value.trim().toLowerCase())
    if (!srcId || !tgtId) { unmatchedCount++; return }
    const l = ledgerByKey.get(relKey(r.source_value, r.relationship_type, r.target_value))
    if (l && fate) fate.set(r.id, l)
    edges.push({
      id: r.id, source: srcId, target: tgtId,
      rel: r.relationship_type,
      confidence: r.confidence,
      accepted: r.accepted,
      evidence: r.evidence_text ?? '',
      ...(l?.outcome === 'dropped' ? { kind: 'dropped' as const } : {}),
      ...(l && l.outcome !== 'dropped' && l.changes.length > 0 ? { changed: true } : {}),
    })
    if (r.accepted === false) return
    deg[srcId] = (deg[srcId] || 0) + 1
    deg[tgtId] = (deg[tgtId] || 0) + 1
    adj[srcId]?.add(tgtId)
    adj[tgtId]?.add(srcId)
  })

  // Per-type node counts for the legend.
  const typeCounts: Record<string, number> = Object.create(null) as Record<string, number>
  nodes.forEach(n => { typeCounts[n.type] = (typeCounts[n.type] || 0) + 1 })

  // Homonyms: several visible nodes with the same value key (#1251) — the
  // by-value edge resolution above picked one of them (last writer wins).
  const sharedValues = findSharedValues(nodes)

  return { nodes, edges, byId, deg, adj, typeCounts, unmatchedCount, fate, sharedValues }
}
