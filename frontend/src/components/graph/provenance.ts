/**
 * Provenance vocabulary for the graph (ADR-0061): why an edge or object is in
 * the bundle, and what Stage 4 did to a review row on the way.
 *
 * One place for the kind of each ledger origin, its label and stroke, and the
 * plain-language text of every reason code the backend records — the canvas,
 * the legend and the panels all read from here so they cannot disagree.
 */
import type { EdgeKind } from './graphLayout'
import type { LedgerChange, LedgerEntity, LedgerTime } from '../../types'
import { ownGet, safeText } from './buildGraphData'

/** Ledger `origin` of an SRO → the edge kind it is drawn as. */
export function edgeKindOf(origin: string | undefined): EdgeKind {
  switch (origin) {
    case 'extracted':                return 'extracted'
    case 'baseline':                 return 'baseline'
    case 'ioc_based_on':
    case 'ioc_association':
    case 'embedded_rule_title':
    case 'targeted_location':        return 'mapping'
    case 'policy_pin':               return 'policy'
    case 'completion_reference':     return 'reference'
    case 'completion_transitive':
    case 'completion_long_distance': return 'inferred'
    default:                         return 'unknown'
  }
}

/** Ledger origin the analyst's own STIX bundle supplied (ADR-0090): a baseline
 *  object that ships as received, or the analyst's Report re-issued with
 *  CTIParsor's additions. */
export function isFromBaseline(origin: string | undefined): boolean {
  return origin === 'baseline' || origin === 'baseline_report_upsert'
}

export interface KindStyle {
  label: string
  hint: string
  stroke: string
  dash?: string
}

export const EDGE_KIND_STYLE: Record<EdgeKind, KindStyle> = {
  extracted: { label: 'From the report', stroke: 'var(--ink-3)',
    hint: 'A relationship row — extracted by the LLM or drawn by an analyst — as it ships.' },
  baseline:  { label: 'From your STIX bundle', stroke: 'var(--ink-2)',
    hint: "A relationship of the analyst's STIX bundle, shipped as received (ADR-0090)." },
  mapping:   { label: 'Stage 4 mapping', stroke: 'var(--rule)',
    hint: 'Built by the STIX mapping from the IoCs and the LLM lists: Indicator based-on its observable, Indicator indicates malware, actor targets country/sector.' },
  policy:    { label: 'Policy rule', stroke: 'var(--accent)', dash: '7 4',
    hint: 'Forced by a pinned rule of the Relationship Policy, not stated by the report.' },
  reference: { label: 'ATT&CK reference', stroke: 'var(--frost)',
    hint: 'Curated by MITRE ATT&CK between two objects both resolved to ATT&CK ids (Stage 4b).' },
  inferred:  { label: 'Inferred', stroke: 'var(--frost)', dash: '2 4',
    hint: 'Composed from two other edges (transitive) or asked of the LLM (long-distance) — Stage 4b/4c.' },
  embedded:  { label: 'Embedded reference', stroke: 'var(--rule)', dash: '1 4',
    hint: 'A reference property of the object itself (e.g. resolves_to_refs), not a relationship.' },
  dropped:   { label: 'Not in the bundle', stroke: 'var(--no)', dash: '4 3',
    hint: 'A review row Stage 4 did not ship. Select it to see why.' },
  unknown:   { label: 'Unclassified', stroke: 'var(--ink-4)',
    hint: 'An edge whose origin the ledger does not record.' },
}

export const EDGE_KIND_ORDER: EdgeKind[] =
  ['extracted', 'baseline', 'mapping', 'policy', 'reference', 'inferred', 'embedded', 'dropped', 'unknown']

/** Why an object exists, for the node panel. */
export const OBJECT_ORIGIN_LABEL: Record<string, string> = {
  entity:            'Review entity',
  ioc_indicator:     'Indicator built from an IoC',
  embedded_rule:     'Detection rule quoted in the report',
  network_traffic_endpoint: 'Destination of a network-traffic observable',
  targeted_country:  'LLM “targeted countries” list',
  targeted_sector:   'LLM “targeted sectors” list',
  course_of_action:  'LLM “course of action” list',
  source_artifact:   'The source document, embedded',
  report:            'Report wrapping the bundle',
  author_identity:   'Author identity (CTIParsor)',
  marking:           'Sharing marking (TLP/PAP)',
  baseline:          'From your STIX bundle, as received',
  baseline_report_upsert: "Your bundle's report, re-issued with CTIParsor's additions (OpenCTI upsert)",
}

/** Why an SRO exists, for the edge panel. */
export const EDGE_ORIGIN_LABEL: Record<string, string> = {
  extracted:                'Relationship row (LLM or analyst)',
  baseline:                 'Relationship of your STIX bundle, as received',
  ioc_based_on:             'Indicator based-on the observable it was built from',
  ioc_association:          'LLM IoC → malware association',
  embedded_rule_title:      'Rule title names this malware/tool',
  targeted_location:        "The report's only actor × every targeted country/sector",
  policy_pin:               'Pinned Relationship Policy rule',
  completion_reference:     'ATT&CK curated relationship',
  completion_transitive:    'Transitive inference',
  completion_long_distance: 'Long-distance LLM inference',
  unknown:                  'Unrecorded',
}

const RELATIONSHIP_REASON: Record<string, string> = {
  unresolved_source:            'its source matches no object in the bundle',
  unresolved_target:            'its target matches no object in the bundle',
  unresolved_both:              'neither end matches an object in the bundle',
  self_loop:                    'both ends resolve to the same object (an alias), which would be a self-loop',
  ambiguous_name:               'an end names objects of several types (an actor and a malware called the same, say) and the verb fits more than one of them, or none, so it cannot tell which one the row means',
  observable_to_attack_pattern: 'an observable is linked to a technique only by “indicates”, through its Indicator — this project drops any other verb for this pair (a precision choice, ADR-0012; STIX itself would allow a custom one)',
  no_indicator:                 'no STIX pattern could be built for the observable, so no Indicator can stand in for it',
  benign_observable:            'the observable is named without being accused (a reference link, a popular domain, a non-routable address), so it has no Indicator to stand in for it',
  role_observable:              'the observable’s role in the report that cites it (victim, sinkholed, reference, abused legitimate service — ADR-0116) gives it no Indicator to stand in for it',
  opposite_polarity:            'the report denies this relationship in this passage and states it in another: the bundle carries the statement',
  weaker_assertion:             'another passage of the report says this with more certainty: the bundle carries that one',
  invalid:                      'the STIX library rejected the relationship',
  stix2_refused:                'the STIX library refused to build this relationship, so it is not in the bundle — the detail says why',
  self_loop_after_alias_merge:  'the alias merge made both ends the same object',
  duplicate_after_alias_merge:  'the alias merge made it a duplicate of another edge',
  self_loop_after_baseline_merge:  'the match with your STIX bundle made both ends the same object',
  duplicate_after_baseline_merge:  'the match with your STIX bundle made it a duplicate of a relationship the bundle already ships',
  reference_policy_off:           'an ATT&CK curated edge (MITRE states it, not the report) — the export policy keeps it out of the bundle by default (ADR-0106); enable completion.reference in the relationship policy, or add the row yourself, to ship it',
}

const ENTITY_REASON: Record<string, string> = {
  same_value:        'same value as another row',
  same_observable:   'same observable once normalised (registry hive)',
  same_technique:    'same ATT&CK technique as another row',
  alias_canonical:   'an alias of a MITRE object, named by its canonical name',
  attack_id_named:   'a bare ATT&CK id, named after its technique in the ATT&CK release the bundle was built with — under the id alone, OpenCTI would rename the technique it holds',
  attack_id_revoked: 'an ATT&CK id the report wrote, revoked in the ATT&CK release the bundle was built with — the object takes the id that replaces it',
  type_conflict:     'MITRE files this name under another kind of object (an actor named after a malware, or software after an actor), so it was not renamed — check the type',
  alias_merge:       'merged into an alias by graph completion (Stage 4b)',
  no_iso_country:    'a STIX Location needs an ISO country code, and this name has none',
  not_representable: 'the value cannot be expressed as this STIX type',
  not_a_uri:         'a STIX url must be a valid URI, and this value is not one (a redacted host, a bracket or a space left in it)',
  not_in_llm_lists:  'found by NER but not listed by the LLM — the first build maps named objects from the LLM lists only; a rebuild includes it',
  ambiguous_name:    'the malware it names is several objects of other types, and it cannot tell which one the IoC indicates',
  outranked_type:    'another source gives this name another type and ranks higher (you, then the ATT&CK gazetteer and the IoC regexes, then the LLM, then the NER models; a campaign ranks after them, and an infrastructure last) — accept this row on its own, not in bulk, to keep this type',
  rule_does_not_compile: 'the YARA rule quoted in the report does not compile, so OpenCTI would refuse its Indicator and every edge to it',
  rule_too_large: 'the quoted rule is too large to be checked, so it was not exported',
  rule_limit_reached: 'the report quotes more detection rules than are checked, so the ones beyond the limit were not exported',
  rule_does_not_parse: 'the parser OpenCTI uses for this rule type refuses the quoted rule (often a line the report’s layout cut), so OpenCTI would refuse its Indicator and every edge to it',
  sigma_rule_end_not_found: 'the Sigma rule quoted in the report runs past the part of the text read for it, so where it ends is unknown and it was not exported',
  sigma_rule_invalid_yaml:  'the Sigma rule quoted in the report is not valid YAML (often a line the report’s layout cut), so it was not exported',
  no_traffic_endpoint: 'a STIX network-traffic needs a destination (an IP, or a domain with a protocol), and this value names none',
  // ADR-0116 (#958): the indicator row was dropped because the observable's role in its citing sentence is not malicious.
  'role:victim':            'its citing sentence names it as the victim or target, so it gets no Indicator',
  'role:neutralized':       'its citing sentence says it was sinkholed, seized or taken down, so it gets no Indicator',
  'role:reference':         'its citing sentence uses it as a reference or analysis link, so it gets no Indicator',
  'role:legitimate_abused': 'its citing sentence names a legitimate service the attacker abused, so it gets no Indicator',
  'role:undetermined':      'its citing sentence does not say what this value is; held for review',
  ioc_not_in_bundle:     'the LLM tied this indicator to a malware, but the indicator is not an observable of the bundle',
  malware_not_in_bundle: 'the LLM tied this indicator to a malware the bundle does not hold, so no indicates edge was built',
  no_pattern:            'no STIX pattern can be built for this value, so the association ships no Indicator',
  baseline_match:    'the same object as one in your STIX bundle, which ships in its place',
  baseline_rejected: 'you rejected every row of it, so it is left out of this bundle',
  baseline_refs_closure: 'it references an object that is left out, so it cannot ship',
  baseline_report_empty: 'none of the references of your report ships, and the document adds none, so it is not re-issued',
}

const VERB_REASON: Record<string, string> = {
  not_suggested: 'not a STIX-suggested verb for this pair of types, so it became related-to',
  policy_pin:    'a pinned Relationship Policy rule sets the verb for this pair of types',
  unknown_verb:  'not a STIX 2.1 relationship type',
}

export function relationshipReason(code: string | undefined): string {
  return (typeof code === 'string' && ownGet(RELATIONSHIP_REASON, code))
    || safeText(code, 'no reason recorded')
    || 'no reason recorded'
}

/** Why an observable got no Indicator (pipeline/benign.py). */
export function benignReason(code: unknown): string {
  const c = typeof code === 'string' ? code : ''
  if (c === 'non_routable_address') return 'a private or reserved address'
  if (c === 'public_dns_resolver') return 'a public DNS resolver'
  if (c.startsWith('reference_site')) return 'a security vendor’s or sandbox’s site, a reference'
  if (c.startsWith('popular_domain')) return 'one of the 10,000 most popular domains'
  // ADR-0095: legitimate observables, and values no sensor matches as an IoC.
  if (c === 'legitimate_file:windows') return 'a Windows system file, bare or in its standard directory'
  if (c === 'legitimate_file:unix') return 'a standard Unix file in its usual directory'
  if (c === 'legitimate_registry_key') return 'a registry key every Windows system has'
  if (c === 'no_ioc_type:guid') return 'a GUID, not an indicator type'
  if (c === 'no_ioc_type:device') return 'a device name, not a file'
  if (c === 'no_ioc_type:messenger_handle') return 'a messaging handle, not an indicator type'
  return c || 'no reason recorded'
}

/** Why a technique ships without a tactic (#976, pipeline/mitre_db.no_tactic_reason). */
export const NO_TACTIC_LABEL: Record<string, string> = {
  no_attack_id:           'the technique has no ATT&CK id',
  tactic:                 'its id is the one of a tactic',
  not_attack:             'its id is not an ATT&CK technique id',
  not_in_release:         'the ATT&CK release of the analysis does not hold its id',
  release_without_tactic: 'the ATT&CK release gives it none',
  no_index:               'the ATT&CK index could not be read during the analysis',
}

/** Why an observable got no Indicator because of its role in the citing sentence (ADR-0116, #958). */
export function roleReason(code: unknown): string {
  const c = typeof code === 'string' ? code : ''
  if (c === 'role:victim') return 'the victim or the target'
  if (c === 'role:neutralized') return 'sinkholed, seized or taken down'
  if (c === 'role:reference') return 'a reference or analysis link'
  if (c === 'role:legitimate_abused') return 'a legitimate service the attacker abused'
  if (c === 'role:undetermined') return 'undetermined — held for review'
  return c || 'no reason recorded'
}

export function entityReason(code: string | undefined): string {
  return (typeof code === 'string' && (ownGet(ENTITY_REASON, code) ?? ownGet(ENTITY_REASON, reasonBase(code))))
    || safeText(code, 'no reason recorded')
    || 'no reason recorded'
}

/** An emitted row whose object ships under another name than the row's value. */
export function isRenamed(code: string | undefined): boolean {
  return code === 'alias_canonical' || code === 'attack_id_named' || code === 'attack_id_revoked'
}

/** What a revoked ATT&CK id the report wrote became (#980): the id as written, the release that revoked it
 *  and the id that replaces it, e.g. "T1562 written in the report, revoked in ATT&CK 19.2, replaced by T1685". */
export function revokedReason(e: Pick<LedgerEntity, 'written' | 'replaced_by' | 'attack_release'>): string {
  const written = typeof e.written === 'string' ? e.written : 'an ATT&CK id'
  const release = typeof e.attack_release === 'string' && e.attack_release ? ` in ATT&CK ${e.attack_release}` : ''
  const replaced = typeof e.replaced_by === 'string' && e.replaced_by ? `, replaced by ${e.replaced_by}` : ''
  return `${written} written in the report, revoked${release}${replaced}`
}

/** The reason of one review row's ledger entry, read for the panel: a revoked id names its ids. */
export function entryReason(e: Pick<LedgerEntity, 'reason' | 'written' | 'replaced_by' | 'attack_release'>): string {
  return e.reason === 'attack_id_revoked' ? revokedReason(e) : entityReason(e.reason)
}

/** A reason may name the object behind it: `baseline_refs_closure:<id>`
 *  (pipeline/baseline_stix.ref_closure). */
export function reasonBase(code: string): string {
  return typeof code === 'string' ? code.split(':', 1)[0] : ''
}
export function reasonRef(code: string | undefined): string | null {
  if (typeof code !== 'string') return null
  const i = code.indexOf(':')
  return i > 0 ? code.slice(i + 1) : null
}

/** Why a date stays out of start_time / stop_time (pipeline/temporal.export_plan). */
const TIME_WITHHELD: Record<string, string> = {
  precision_below_policy: 'its precision is coarser than the export policy allows a native timestamp',
  window_role: 'it places the relationship in a period, it does not start or end it',
  superseded_by_analyst: "the analyst's own date for this bound replaces it",
  status_ambiguous: 'the reading is ambiguous',
  status_unresolved: 'the pipeline could not resolve it',
  status_conflict: 'it contradicts the text or another date',
  conflict: 'another date of this relationship contradicts it',
  evidence_label: 'the claim is only inferred or a gap',
  qualified: 'it is approximate ("around", "early", "before" …)',
  no_offset: 'the time has no time zone',
  equal_bounds: 'start and end are the same instant, and STIX requires stop_time > start_time',
  less_precise: 'a more precise date fills the bound',
}

/** One sentence per date Stage 4 exported or kept out of the native bounds
 *  (ADR-0063 §7-8).  Every date ships in x_temporal_assertions either way. */
export function describeTime(t: LedgerTime): string {
  const role = safeText(t.role)
  const val = t.value != null ? safeText(t.value, '(no value)') : '(no value)'
  const prec = typeof t.precision === 'string' && t.precision ? ` (${t.precision})` : ''
  const what = `${role} ${val}${prec}`
  if (t.outcome === 'exported') return `${what} fills ${safeText(t.field)}`
  if (t.outcome === 'projected') {
    return `${what} fills ${safeText(t.field)}, projected on the whole day in UTC — the time and zone are the policy's, not the source's`
  }
  const reason = (typeof t.reason === 'string' && ownGet(TIME_WITHHELD, t.reason))
    || safeText(t.reason, 'no reason recorded')
    || 'no reason recorded'
  return `${what} kept in x_temporal_assertions only: ${reason}`
}

/** One sentence per change Stage 4 made to a row. */
export function describeChange(c: LedgerChange, label: (id: string) => string): string {
  const fromStr = safeText(c.from)
  const toStr = safeText(c.to)
  if (c.kind === 'verb') {
    const reason = (typeof c.reason === 'string' && ownGet(VERB_REASON, c.reason))
      || safeText(c.reason)
    return `“${fromStr}” → “${toStr}”: ${reason}`
  }
  if (c.kind === 'direction') {
    return `Turned around: ${label(toStr)} → ${label(fromStr)} (an observable indicates a technique, not the other way round — ADR-0065)`
  }
  return `${c.end === 'source' ? 'Source' : 'Target'} ${label(fromStr)} replaced by its Indicator ${label(toStr)} (an observable opposite an SDO goes through its Indicator unless STIX defines the verb on the observable itself — ADR-0041, ADR-0062)`
}
