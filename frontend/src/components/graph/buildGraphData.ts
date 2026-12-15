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
}

const relKey = (s: string, v: string, t: string) =>
  `${s.trim().toLowerCase()}\u0000${v.trim().toLowerCase()}\u0000${t.trim().toLowerCase()}`

export const isRecord = (x: unknown): x is Record<string, unknown> =>
  typeof x === 'object' && x !== null && !Array.isArray(x)

export const asArray = <T = unknown>(v: unknown): T[] =>
  Array.isArray(v) ? (v as T[]) : []

export const asObjectArray = <T>(v: unknown): T[] =>
  asArray(v).filter(isRecord) as unknown as T[]

/** Filter untrusted review entities to records with required string fields. */
export const filterEntities = (rawEntities: unknown): Entity[] =>
  asArray(rawEntities).filter(
    (e): e is Entity => isRecord(e) && typeof e.id === 'string' && typeof e.value === 'string' && typeof e.entity_type === 'string',
  )

/** Filter untrusted review relationships to records with required string fields. */
export const filterRelations = (rawRelations: unknown): Relationship[] =>
  asArray(rawRelations).filter(
    (r): r is Relationship =>
      isRecord(r)
      && typeof r.id === 'string'
      && typeof r.source_value === 'string'
      && typeof r.relationship_type === 'string'
      && typeof r.target_value === 'string',
  )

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
  const changes = asObjectArray<LedgerRelationship['changes'][number]>(raw.changes)
  const times = raw.times !== undefined
    ? asObjectArray<NonNullable<LedgerRelationship['times']>[number]>(raw.times)
    : undefined
  return {
    ...(raw as unknown as LedgerRelationship),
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
        Object.defineProperty(objects, id, {
          value: info as LedgerObjectInfo,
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
    entities: asObjectArray<LedgerEntity>(raw.entities).filter(
      e => typeof e.entity_type === 'string' && typeof e.value === 'string',
    ),
    relationships: asArray(raw.relationships)
      .map(normalizeLedgerRel)
      .filter((l): l is LedgerRelationship => l !== null),
    removed: asObjectArray<LedgerRemoval>(raw.removed).filter(
      r => typeof r.stix_id === 'string' && typeof r.reason === 'string',
    ),
    ...(raw.withheld !== undefined
      ? {
          withheld: asObjectArray<LedgerWithheld>(raw.withheld).filter(
            w => typeof w.source_ref === 'string' && typeof w.target_ref === 'string' && typeof w.relationship_type === 'string',
          ),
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

  return { nodes, edges, byId, deg, adj, typeCounts, unmatchedCount, fate }
}
