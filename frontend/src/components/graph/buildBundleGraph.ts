/**
 * Graph data for the bundle view (ADR-0061): the STIX bundle that ships, plus
 * every review row that does not ship as drawn.
 *
 * Nodes are the bundle's objects (the report, author identity, markings and the
 * embedded source document are listed apart as bundle metadata).  Edges are its
 * SROs, each classified by why it exists, plus the objects' own *_ref
 * properties.  Review rows the bundle dropped are added as ghost nodes and
 * edges so the analyst sees them where they would have been; everything Stage 4
 * rewrote, merged or removed is listed in `diff`, and review changes the stored
 * bundle predates in `stale`.
 *
 * Joins between review rows and the ledger go by value, the way Stage 4 itself
 * receives them: relationships by (source, verb, target), entities by
 * (type, value), all case-insensitive.  A row an enrich job imported from the
 * analyst's STIX bundle (ADR-0090) is no Stage 4 input: it joins the object it
 * came from by `baseline_stix_id`.
 */
import type {
  BundleLedger, Entity, LedgerEntity, LedgerObjectInfo, LedgerRelationship, Relationship,
  StixBundle, StixObject,
} from '../../types'
import type { EdgeKind, GraphEdge, GraphNode } from './graphLayout'
import { asArray, filterEntities, filterRelations, isRecord, normalizeLedger, type GraphData } from './buildGraphData'
import { isImported } from '../../types'
import { edgeKindOf, isFromBaseline, isRenamed } from './provenance'
import { typeLabel } from '../review/tokens'

export interface BundleNodeInfo {
  /** null for a ghost node (a review entity that is not in the bundle). */
  object: StixObject | null
  origin: string
  originInfo: Record<string, unknown>
  /** Review entities that became, or were merged into, this object. */
  rows: Array<{ entity: Entity; ledger: LedgerEntity }>
  /** Ghost only: ledger reason code, or 'not_in_build' for a row added since. */
  ghostReason?: string
}

export interface BundleEdgeInfo {
  /** null for a ghost edge or an embedded reference. */
  sro: StixObject | null
  origin: string
  /** Review relationships behind this edge (emitted into it, or merged into it). */
  rows: Array<{ rel: Relationship | null; ledger: LedgerRelationship }>
  /** Embedded reference: the property it comes from. */
  property?: string
}

export type DiffKind = 'dropped' | 'changed' | 'merged' | 'removed' | 'stale'

export interface DiffItem {
  kind: DiffKind
  subject: 'relationship' | 'entity' | 'object'
  title: string
  /** Reason code (see provenance.ts); 'added_since_build' / 'removed_since_build' for stale. */
  reason?: string
  nodeId?: string
  edgeId?: string
  ledgerRel?: LedgerRelationship
  ledgerEntity?: LedgerEntity
  /** The compiler's message for a quoted detection rule left out (ADR-0067). */
  error?: string
}

export interface BundleGraphData extends GraphData {
  nodeInfo: Map<string, BundleNodeInfo>
  edgeInfo: Map<string, BundleEdgeInfo>
  kindCounts: Partial<Record<EdgeKind, number>>
  /** Report, author identity, markings, embedded source document. */
  meta: StixObject[]
  diff: DiffItem[]
  hasLedger: boolean
  skippedObjects: number
  /** Review entity row id -> synthetic ghost node id actually assigned (never collides). */
  ghostEntityIds: Map<string, string>
}

/** True when x is a non-array object with non-empty string id and type. */
export function isStixObject(x: unknown): x is StixObject {
  if (!isRecord(x)) return false
  return typeof x.id === 'string' && x.id.trim().length > 0
    && typeof x.type === 'string' && x.type.trim().length > 0
}

const norm = (s: string) => s.trim().toLowerCase()
const relKey = (s: string, v: string, t: string) => `${norm(s)}\u0000${norm(v)}\u0000${norm(t)}`
const entKey = (type: string, value: string) => `${type}\u0000${norm(value)}`

const META_TYPES = new Set(['report', 'marking-definition', 'extension-definition', 'language-content'])
const META_ORIGINS = new Set(['report', 'author_identity', 'marking', 'source_artifact'])
// Reference properties that are bundle bookkeeping, not facts about the object.
const NON_FACT_REFS = new Set(['created_by_ref', 'object_marking_refs', 'object_refs', 'granular_markings'])

const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v : null)

function pushToMap<K, V>(map: Map<K, V[]>, key: K, item: V): void {
  const list = map.get(key)
  if (list) list.push(item)
  else map.set(key, [item])
}

/** A readable label for any STIX object. */
export function stixLabel(o: StixObject): string {
  if (!isRecord(o)) return ''
  switch (o.type) {
    case 'file': {
      const h = isRecord(o.hashes) ? Object.values(o.hashes)[0] : undefined
      return str(o.name) ?? str(h) ?? 'file'
    }
    case 'autonomous-system':
      return typeof o.number === 'number' && Number.isFinite(o.number) ? `AS${o.number}` : str(o.name) ?? 'AS'
    case 'windows-registry-key': return str(o.key) ?? 'registry key'
    case 'process':              return str(o.command_line) ?? 'process'
    case 'user-account':         return str(o.user_id) ?? str(o.account_login) ?? 'account'
    case 'indicator':            return str(o.name) ?? str(o.pattern) ?? 'indicator'
    case 'location':             return str(o.name) ?? str(o.country) ?? 'location'
    case 'artifact':             return 'Source document'
  }
  const typeStr = typeof o.type === 'string' ? o.type : 'object'
  const idSuffix = typeof o.id === 'string' ? o.id.slice(-6) : ''
  return str(o.name) ?? str(o.value) ?? `${typeStr} ${idSuffix}`
}

function externalId(o: StixObject): string | null {
  const refs = asArray(o.external_references)
  for (const r of refs) {
    if (!isRecord(r)) continue
    const extId = str(r.external_id)
    if (typeof r.source_name === 'string' && ['mitre-attack', 'capec', 'cve'].includes(r.source_name) && extId) {
      return extId
    }
  }
  return null
}

/** Origin of an SRO when there is no ledger: its own provenance properties. */
function originFromProps(o: StixObject): string {
  const rule = str(o.x_inference_rule)
  if (rule?.startsWith('attack-reference')) return 'completion_reference'
  if (rule?.startsWith('transitive')) return 'completion_transitive'
  if (rule === 'long-distance') return 'completion_long_distance'
  if (str(o.x_policy_rule)) return 'policy_pin'
  return 'unknown'
}

export function buildBundleGraph(
  bundle: StixBundle | null | undefined,
  ledger: BundleLedger | null | undefined,
  rawEntities: Entity[],
  rawRelations: Relationship[],
): BundleGraphData {
  // Filter malformed entries before any property access and keep the last valid
  // version per STIX id in bundle order; discarded versions do not count as skipped.
  const rawObjects = isRecord(bundle) ? asArray<unknown>(bundle.objects) : []
  let skippedObjects = 0
  const byStixId = new Map<string, StixObject>()
  for (const raw of rawObjects) {
    if (!isStixObject(raw)) {
      skippedObjects++
      continue
    }
    byStixId.set(raw.id, raw)
  }
  const objects = Array.from(byStixId.values())
  const usedIds = new Set<string>(byStixId.keys())
  const reserveId = (base: string): string => {
    let candidate = base
    for (let n = 1; usedIds.has(candidate); n++) candidate = `${base}#${n}`
    usedIds.add(candidate)
    return candidate
  }
  const ghostEntityIds = new Map<string, string>()

  const safeLedger = normalizeLedger(ledger)
  const hasLedger = safeLedger !== null
  const originMap = new Map<string, LedgerObjectInfo>()
  if (safeLedger) {
    for (const [id, info] of Object.entries(safeLedger.objects)) {
      originMap.set(id, info)
    }
  }
  const originOf = (id: string): string | undefined => {
    const o = originMap.get(id)?.origin
    return typeof o === 'string' && o.length > 0 ? o : undefined
  }

  // The author identity is every other object's created_by_ref.
  const authorIds = new Set(
    objects.map(o => o.created_by_ref).filter((x): x is string => typeof x === 'string' && x.length > 0),
  )
  const isMeta = (o: StixObject) => {
    const orig = originOf(o.id)
    return META_TYPES.has(o.type) || (!!orig && META_ORIGINS.has(orig)) || authorIds.has(o.id)
      || o.type === 'artifact'
  }

  const meta = objects.filter(o => o.type !== 'relationship' && isMeta(o))

  // ── Nodes: the bundle's objects ──────────────────────────────────────────
  const nodes: GraphNode[] = []
  const nodeInfo = new Map<string, BundleNodeInfo>()
  for (const o of objects) {
    if (o.type === 'relationship' || isMeta(o)) continue
    const info = originMap.get(o.id)
    const origin = originOf(o.id) ?? 'unknown'
    nodes.push({
      id: o.id, type: o.type, name: stixLabel(o),
      confidence: typeof o.confidence === 'number' && Number.isFinite(o.confidence) ? o.confidence / 100 : 1,
      source: origin, mitre_id: externalId(o),
      context: str(o.description) ?? '', accepted: true,
      // Supplied by the analyst's STIX bundle, not built here (ADR-0090).
      baseline: isFromBaseline(origin),
    })
    const originInfo: Record<string, unknown> = { ...(info ?? {}) }
    delete originInfo.origin
    nodeInfo.set(o.id, { object: o, origin, originInfo, rows: [] })
  }
  const inBundle = (id: string | undefined): id is string => !!id && nodeInfo.has(id)

  const diff: DiffItem[] = []

  const safeEntities = filterEntities(rawEntities)
  const safeRelations = filterRelations(rawRelations)

  // ── Review entities → the object each became, or a ghost ────────────────
  const rawLedgerEntities = safeLedger?.entities ?? []
  const ledgerEntities = new Map<string, LedgerEntity[]>()
  const baselineMatchByStix = new Map<string, string>()
  for (const e of rawLedgerEntities) {
    pushToMap(ledgerEntities, entKey(e.entity_type, e.value), e)
    if (e.reason === 'baseline_match' && typeof e.stix_id === 'string' && !baselineMatchByStix.has(e.stix_id)) {
      baselineMatchByStix.set(e.stix_id, e.value)
    }
  }
  // value → node, for placing ghost edges: bundle objects first, then ghosts.
  const valueToNode = new Map<string, string>()
  for (const e of rawLedgerEntities) {
    if (typeof e.stix_id === 'string' && inBundle(e.stix_id) && !valueToNode.has(norm(e.value))) {
      valueToNode.set(norm(e.value), e.stix_id)
    }
  }

  const live = safeEntities.filter(e => e.accepted !== false)
  const liveKeys = new Set(live.map(e => entKey(e.entity_type, e.value)))
  const liveBaselineIds = new Set(
    live.map(e => e.baseline_stix_id).filter((x): x is string => typeof x === 'string'),
  )
  const ghostValues = new Map<string, string>()

  // ADR-0090: an imported row ships as its bundle object, or left with the
  // reason the ledger's removals give; with neither, the bundle predates it.
  const rawRemoved = safeLedger?.removed ?? []
  const baselineLeft = new Map<string, string>()
  for (const r of rawRemoved) if (r.kind === 'baseline') baselineLeft.set(r.stix_id, r.reason)

  if (hasLedger) {
    // Review rows sharing a key (duplicates) are listed once.
    const seenRemovedEnts = new Set<string>()
    for (const ent of live) {
      const imported = isImported(ent.enrichment_status)
      const bsid = typeof ent.baseline_stix_id === 'string' ? ent.baseline_stix_id : undefined
      if (imported && inBundle(bsid)) {
        // The baseline object it ships as: the node of its value (dropped
        // edges to it are drawn) and of its row (the editor finds it) (#345).
        if (!valueToNode.has(norm(ent.value))) valueToNode.set(norm(ent.value), bsid)
        nodeInfo.get(bsid)!.rows.push({
          entity: ent,
          ledger: { value: ent.value, entity_type: ent.entity_type, outcome: 'emitted', stix_id: bsid },
        })
        continue
      }
      const entries = imported ? [] : ledgerEntities.get(entKey(ent.entity_type, ent.value)) ?? []
      const hit = entries.find(x => x.outcome !== 'dropped' && inBundle(typeof x.stix_id === 'string' ? x.stix_id : undefined))
      if (hit && typeof hit.stix_id === 'string') {
        nodeInfo.get(hit.stix_id)!.rows.push({ entity: ent, ledger: hit })
        if (hit.outcome === 'merged' || isRenamed(hit.reason)) {
          const into = nodeInfo.get(hit.stix_id)!.object
          diff.push({
            kind: 'merged', subject: 'entity', ledgerEntity: hit, reason: hit.reason,
            title: `${ent.value} → ${into ? stixLabel(into) : hit.stix_id}`, nodeId: hit.stix_id,
          })
        }
        continue
      }
      const dropped = entries.find(x => x.outcome === 'dropped')
      // An imported object the ledger removed is listed under "removed", not
      // drawn; re-accepted after a rejection, a rebuild would ship it again.
      const left = imported && bsid ? baselineLeft.get(bsid) : undefined
      if (left && left !== 'baseline_rejected') continue
      const reason = dropped?.reason ?? (entries.length === 0 ? 'added_since_build' : 'missing_from_bundle')
      const id = reserveId(`ghost:entity:${ent.id}`)
      if (!ghostEntityIds.has(ent.id)) ghostEntityIds.set(ent.id, id)
      nodes.push({
        id, type: ent.entity_type, name: ent.value, confidence: ent.confidence,
        source: ent.source, mitre_id: ent.mitre_id, context: ent.context ?? '',
        accepted: ent.accepted, ghost: true,
      })
      nodeInfo.set(id, {
        object: null, origin: 'ghost', originInfo: {},
        rows: dropped ? [{ entity: ent, ledger: dropped }] : [], ghostReason: reason,
      })
      if (!ghostValues.has(norm(ent.value))) ghostValues.set(norm(ent.value), id)
      diff.push({
        kind: entries.length === 0 ? 'stale' : 'dropped', subject: 'entity',
        ledgerEntity: dropped, reason, title: ent.value, nodeId: id,
      })
    }
    // Rejected since the build: the row's object may still ship.
    for (const ent of safeEntities) {
      if (ent.accepted !== false) continue
      if (isImported(ent.enrichment_status)) {
        const sid = typeof ent.baseline_stix_id === 'string' ? ent.baseline_stix_id : undefined
        if (inBundle(sid) && !liveBaselineIds.has(sid) && !seenRemovedEnts.has(sid)) {
          seenRemovedEnts.add(sid)
          diff.push({ kind: 'stale', subject: 'entity', reason: 'removed_since_build', title: ent.value, nodeId: sid })
        }
        continue
      }
      const k = entKey(ent.entity_type, ent.value)
      if (liveKeys.has(k) || seenRemovedEnts.has(k)) continue
      const hit = (ledgerEntities.get(k) ?? []).find(x => x.outcome !== 'dropped' && inBundle(typeof x.stix_id === 'string' ? x.stix_id : undefined))
      if (hit && typeof hit.stix_id === 'string' && nodeInfo.get(hit.stix_id)!.rows.length === 0) {
        seenRemovedEnts.add(k)
        diff.push({ kind: 'stale', subject: 'entity', reason: 'removed_since_build',
                    title: ent.value, nodeId: hit.stix_id, ledgerEntity: hit })
      }
    }
  }
  const nodeForValue = (v: string) => valueToNode.get(norm(v)) ?? ghostValues.get(norm(v))

  // ── Edges: the bundle's SROs ─────────────────────────────────────────────
  const dbRels = new Map<string, Relationship[]>()
  for (const r of safeRelations) {
    pushToMap(dbRels, relKey(r.source_value, r.relationship_type, r.target_value), r)
  }
  const liveRel = (l: LedgerRelationship) =>
    (dbRels.get(relKey(l.source_value, l.relationship_type, l.target_value)) ?? [])
      .find(r => r.accepted !== false) ?? null

  const ledgerRels = safeLedger?.relationships ?? []
  const ledgerByStix = new Map<string, LedgerRelationship[]>()
  for (const l of ledgerRels) {
    if (typeof l.stix_id === 'string' && l.stix_id) {
      pushToMap(ledgerByStix, l.stix_id, l)
    }
  }

  const edges: GraphEdge[] = []
  const edgeInfo = new Map<string, BundleEdgeInfo>()
  let unmatchedCount = 0
  for (const o of objects) {
    if (o.type !== 'relationship') continue
    const src = typeof o.source_ref === 'string' ? o.source_ref : ''
    const tgt = typeof o.target_ref === 'string' ? o.target_ref : ''
    if (!inBundle(src) || !inBundle(tgt)) { unmatchedCount++; continue }
    const origin = originOf(o.id) ?? originFromProps(o)
    const rows = (ledgerByStix.get(o.id) ?? []).map(l => ({ rel: liveRel(l), ledger: l }))
    edges.push({
      id: o.id, source: src, target: tgt,
      rel: typeof o.relationship_type === 'string' ? o.relationship_type : '',
      confidence: typeof o.confidence === 'number' && Number.isFinite(o.confidence) ? o.confidence / 100 : 1,
      accepted: true,
      // The quote only: `description` is the Markdown justification (ADR-0093).
      evidence: str(o.x_evidence_text) ?? '',
      kind: edgeKindOf(origin),
      changed: rows.some(r => r.ledger.changes.length > 0),
    })
    edgeInfo.set(o.id, { sro: o, origin, rows })
  }

  // ── Withheld reference edges (ADR-0106): ghosts where they would be ─────
  // ATT&CK reference-grounding edges the export policy keeps out of the bundle
  // (completion.reference off, the default) stay visible as candidates: the
  // analyst accepts one by enabling the policy or adding the row by hand.
  const seenWithheld = new Set<string>()
  for (const w of safeLedger?.withheld ?? []) {
    const src = w.source_ref
    const tgt = w.target_ref
    const relType = w.relationship_type
    if (!inBundle(src) || !inBundle(tgt) || src === tgt || !relType) continue
    const rule = typeof w.rule === 'string' ? w.rule : undefined
    const origin = typeof w.origin === 'string' ? w.origin : 'completion_reference'
    const reason = typeof w.reason === 'string' ? w.reason : 'reference_policy_off'
    const baseId = `withheld:${rule ?? relType}:${src}:${tgt}`
    if (seenWithheld.has(baseId)) continue
    seenWithheld.add(baseId)
    const id = reserveId(baseId)
    edges.push({ id, source: src, target: tgt, rel: relType, confidence: 0.85,
                 accepted: true, evidence: '', kind: 'dropped' })
    edgeInfo.set(id, { sro: null, origin, rows: [] })
    const sObj = nodeInfo.get(src)?.object, tObj = nodeInfo.get(tgt)?.object
    diff.push({ kind: 'dropped', subject: 'relationship',
                title: `${sObj ? stixLabel(sObj) : src} ${relType} ${tObj ? stixLabel(tObj) : tgt}`,
                reason, edgeId: id })
  }

  // ── Edges: objects' own reference properties ─────────────────────────────
  const seenRefs = new Set<string>()
  for (const o of objects) {
    if (o.type === 'relationship' || !inBundle(o.id)) continue
    for (const [prop, val] of Object.entries(o)) {
      if (NON_FACT_REFS.has(prop) || !(prop.endsWith('_ref') || prop.endsWith('_refs'))) continue
      const targets = prop.endsWith('_refs') ? asArray(val) : [val]
      for (const t of targets) {
        if (typeof t !== 'string' || !inBundle(t) || t === o.id) continue
        const baseId = `ref:${o.id}:${prop}:${t}`
        if (seenRefs.has(baseId)) continue
        seenRefs.add(baseId)
        const id = reserveId(baseId)
        edges.push({ id, source: o.id, target: t, rel: prop, confidence: 1, accepted: true,
                     evidence: '', kind: 'embedded' })
        edgeInfo.set(id, { sro: null, origin: 'embedded', rows: [], property: prop })
      }
    }
  }

  // ── What Stage 4 did to the relationship rows ────────────────────────────
  const ledgerKeys = new Set<string>()
  const firstLedgerRelByKey = new Map<string, LedgerRelationship>()
  const ghostRelEdgeIds = new Map<string, string>()
  for (const l of ledgerRels) {
    const k = relKey(l.source_value, l.relationship_type, l.target_value)
    ledgerKeys.add(k)
    if (!firstLedgerRelByKey.has(k)) firstLedgerRelByKey.set(k, l)
    const title = `${l.source_value} ${l.relationship_type} ${l.target_value}`
    const row = liveRel(l)
    if (!row) continue   // rejected or deleted since the build — see stale below
    if (l.outcome === 'dropped') {
      const s = nodeForValue(l.source_value), t = nodeForValue(l.target_value)
      let edgeId: string | undefined
      if (s && t && s !== t) {
        const existing = ghostRelEdgeIds.get(row.id)
        if (existing) {
          edgeId = existing
        } else {
          edgeId = reserveId(`ghost:rel:${row.id}`)
          ghostRelEdgeIds.set(row.id, edgeId)
          edges.push({ id: edgeId, source: s, target: t, rel: l.relationship_type,
                       confidence: row.confidence, accepted: true, evidence: row.evidence_text ?? '',
                       kind: 'dropped' })
          edgeInfo.set(edgeId, { sro: null, origin: 'dropped', rows: [{ rel: row, ledger: l }] })
        }
      }
      diff.push({ kind: 'dropped', subject: 'relationship', title, reason: l.reason, ledgerRel: l,
                  edgeId, nodeId: edgeId ? undefined : (typeof l.stix_ref === 'string' ? l.stix_ref : s ?? t) })
      continue
    }
    if (l.changes.length > 0 && typeof l.stix_id === 'string' && edgeInfo.has(l.stix_id)) {
      diff.push({ kind: 'changed', subject: 'relationship', title, ledgerRel: l, edgeId: l.stix_id })
    }
    if (l.outcome === 'merged') {
      diff.push({ kind: 'merged', subject: 'relationship', title, ledgerRel: l,
                  reason: 'merged_into_edge', edgeId: typeof l.stix_id === 'string' ? l.stix_id : undefined })
    }
  }

  // A removed object has no name left to show (ADR-0090): title it from the
  // review row it came from, else by its type and the start of its id.
  const removedNameByStix = new Map<string, string>()
  for (const e of safeEntities) {
    if (typeof e.baseline_stix_id === 'string' && !removedNameByStix.has(e.baseline_stix_id)) {
      removedNameByStix.set(e.baseline_stix_id, e.value)
    }
  }
  for (const r of safeRelations) {
    if (typeof r.baseline_stix_id === 'string' && !removedNameByStix.has(r.baseline_stix_id)) {
      removedNameByStix.set(r.baseline_stix_id, `${r.source_value} ${r.relationship_type} ${r.target_value}`)
    }
  }
  const removedTitle = (sid: string): string => {
    const known = removedNameByStix.get(sid)
    if (known) return known
    const [type, uuid = ''] = sid.split('--')
    return `${typeLabel(type)} ${uuid.slice(0, 8)}`
  }
  for (const r of rawRemoved) {
    // 'baseline' removals (ADR-0090) are objects the analyst's bundle held.
    const kind = r.kind === 'object' || r.kind === 'relationship' || r.kind === 'baseline' ? r.kind : 'object'
    const isRel = kind === 'relationship' || (kind === 'baseline' && r.stix_id.startsWith('relationship--'))
    const replacedBy = typeof r.replaced_by === 'string' ? r.replaced_by : undefined
    // A CTIParsor object a baseline object absorbed keeps no name: its title is
    // the ledger entity now pointing at that baseline object (as BaselinePanel).
    const absorbedVal = r.reason === 'baseline_match' && replacedBy
      ? baselineMatchByStix.get(replacedBy)
      : undefined
    const rName = typeof r.name === 'string' ? r.name : undefined
    diff.push({
      kind: 'removed', subject: isRel ? 'relationship' : 'object',
      title: rName ?? (kind === 'object' && absorbedVal ? absorbedVal : removedTitle(r.stix_id)), reason: r.reason,
      nodeId: kind === 'object' && inBundle(replacedBy) ? replacedBy : undefined,
      edgeId: kind === 'relationship' && replacedBy && edgeInfo.has(replacedBy) ? replacedBy : undefined,
      error: typeof r.error === 'string' ? r.error : undefined,
    })
  }

  // ── Review relationship changes the stored bundle predates ───────────────
  if (hasLedger) {
    const liveRelKeys = new Set<string>()
    const seenAddedRels = new Set<string>()
    for (const r of safeRelations) {
      if (isImported(r.enrichment_status)) {
        // Its SRO ships as received, or left with the objects it joins; left
        // by a rejection, a re-accepted one is stale (a rebuild would ship it).
        const sid = typeof r.baseline_stix_id === 'string' ? r.baseline_stix_id : ''
        const ships = edgeInfo.has(sid)
        const left = baselineLeft.get(sid)
        if (r.accepted === false ? ships : !ships && (!left || left === 'baseline_rejected')) {
          diff.push({ kind: 'stale', subject: 'relationship',
                      reason: r.accepted === false ? 'removed_since_build' : 'added_since_build',
                      title: `${r.source_value} ${r.relationship_type} ${r.target_value}`,
                      edgeId: ships ? sid : undefined,
                      nodeId: ships ? undefined : nodeForValue(r.source_value) ?? nodeForValue(r.target_value) })
        }
        continue
      }
      if (r.accepted === false) continue
      const k = relKey(r.source_value, r.relationship_type, r.target_value)
      liveRelKeys.add(k)
      if (!ledgerKeys.has(k) && !seenAddedRels.has(k)) {
        seenAddedRels.add(k)
        diff.push({ kind: 'stale', subject: 'relationship', reason: 'added_since_build',
                    title: `${r.source_value} ${r.relationship_type} ${r.target_value}`,
                    nodeId: nodeForValue(r.source_value) ?? nodeForValue(r.target_value) })
      }
    }
    const seen = new Set<string>()
    for (const l of ledgerRels) {
      const k = relKey(l.source_value, l.relationship_type, l.target_value)
      // A relationship stix2 refused at build time (#997) was never in the bundle,
      // and often has no row: it was not removed since the build.
      if (l.outcome === 'dropped' && l.reason === 'stix2_refused') continue
      if (liveRelKeys.has(k) || seen.has(k)) continue
      seen.add(k)
      diff.push({ kind: 'stale', subject: 'relationship', reason: 'removed_since_build', ledgerRel: l,
                  title: `${l.source_value} ${l.relationship_type} ${l.target_value}`,
                  edgeId: l.outcome !== 'dropped' && typeof l.stix_id === 'string' && edgeInfo.has(l.stix_id) ? l.stix_id : undefined })
    }
    // A date set, changed or cleared since the build (ADR-0063): the ledger
    // recorded a decision for every date the rows had, so the two lists of
    // (role, value) differ.
    type DateItem = { role: string; value?: string | null }
    const validDates = (raw: unknown): DateItem[] =>
      asArray(raw).filter((x): x is DateItem => isRecord(x) && typeof x.role === 'string')
    const sig = (xs: DateItem[]) =>
      xs.map(x => `${x.role}|${typeof x.value === 'string' ? x.value : ''}`).sort().join('\n')
    const rowDates = new Map<string, DateItem[]>()
    for (const r of safeRelations) {
      if (r.accepted === false) continue
      const k = relKey(r.source_value, r.relationship_type, r.target_value)
      const list = rowDates.get(k)
      const dates = validDates(r.times)
      if (list) list.push(...dates); else rowDates.set(k, dates)
    }
    const builtDates = new Map<string, DateItem[]>()
    for (const l of ledgerRels) {
      const k = relKey(l.source_value, l.relationship_type, l.target_value)
      const list = builtDates.get(k)
      const dates = validDates(l.times)
      if (list) list.push(...dates); else builtDates.set(k, dates)
    }
    for (const [k, dates] of rowDates) {
      if (!ledgerKeys.has(k) || sig(dates) === sig(builtDates.get(k) ?? [])) continue
      const l = firstLedgerRelByKey.get(k)
      diff.push({ kind: 'stale', subject: 'relationship', reason: 'dates_changed_since_build', ledgerRel: l,
                  title: l ? `${l.source_value} ${l.relationship_type} ${l.target_value}` : k,
                  edgeId: l && l.outcome !== 'dropped' && typeof l.stix_id === 'string' && edgeInfo.has(l.stix_id) ? l.stix_id : undefined })
    }
  }

  // ── Degree, adjacency, counts ────────────────────────────────────────────
  // Ghost edges do not size nodes (they are not in the bundle), but they do
  // join the neighbour highlight so hovering a node shows what it lost.
  // Null-prototype records prevent __proto__/constructor collisions when ids or types are untrusted.
  const deg: Record<string, number> = Object.create(null) as Record<string, number>
  const adj: Record<string, Set<string>> = Object.create(null) as Record<string, Set<string>>
  const byId = new Map(nodes.map(n => [n.id, n]))
  nodes.forEach(n => { deg[n.id] = 0; adj[n.id] = new Set() })
  const kindCounts: Partial<Record<EdgeKind, number>> = {}
  for (const e of edges) {
    const k = e.kind ?? 'unknown'
    kindCounts[k] = (kindCounts[k] ?? 0) + 1
    adj[e.source]?.add(e.target)
    adj[e.target]?.add(e.source)
    if (k === 'dropped') continue
    deg[e.source] = (deg[e.source] ?? 0) + 1
    deg[e.target] = (deg[e.target] ?? 0) + 1
  }
  const typeCounts: Record<string, number> = Object.create(null) as Record<string, number>
  nodes.forEach(n => { typeCounts[n.type] = (typeCounts[n.type] || 0) + 1 })

  return { nodes, edges, byId, deg, adj, typeCounts, unmatchedCount,
           nodeInfo, edgeInfo, kindCounts, meta, diff, hasLedger, skippedObjects, ghostEntityIds }
}
