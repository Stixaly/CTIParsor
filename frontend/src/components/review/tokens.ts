/* ============================================================
   Design tokens and type-color helpers for the Review redesign.
   Covers all STIX 2.1 SDOs, SCOs, and the pipeline's internal
   entity type names (underscore form).
   ============================================================ */

import { pairVerbs, shippedVerbs } from '../../stix/relConstraints'
import type { DetectionFormat, EnrichmentView } from '../../types'
import { toStringIndex } from './textSelection'

export interface TypeStyle {
  hue: number
  label: string
}

// Pipeline-internal names (underscore) AND STIX-canonical names (hyphen).
// Hues are spaced to be visually distinct while grouping related types.
export const TYPE_STYLE: Record<string, TypeStyle> = {
  // ── Network SCOs ──────────────────────────────────────────────────────────
  ipv4:               { hue: 215, label: 'IPv4' },
  ipv6:               { hue: 215, label: 'IPv6' },
  domain:             { hue: 268, label: 'Domain' },
  url:                { hue: 245, label: 'URL' },
  email:              { hue: 330, label: 'Email' },
  mac_addr:           { hue: 210, label: 'MAC' },
  asn:                { hue: 205, label: 'ASN' },
  network_traffic:    { hue: 196, label: 'Net traffic' },
  // ── File / Hash SCOs ─────────────────────────────────────────────────────
  sha512:             { hue:  40, label: 'SHA-512' },
  sha256:             { hue:  40, label: 'SHA-256' },
  md5:                { hue:  40, label: 'MD5' },
  sha1:               { hue:  40, label: 'SHA-1' },
  file:               { hue:  48, label: 'File' },
  // ── System SCOs ──────────────────────────────────────────────────────────
  registry_key:       { hue: 285, label: 'Registry key' },
  mutex:              { hue: 278, label: 'Mutex' },
  command_line:       { hue: 192, label: 'Command line' },
  user_account:       { hue: 340, label: 'User account' },
  // ── Vulnerability ────────────────────────────────────────────────────────
  cve:                { hue:   8, label: 'CVE' },
  vulnerability:      { hue:   8, label: 'Vulnerability' },
  // ── ATT&CK TTPs ──────────────────────────────────────────────────────────
  technique:          { hue:  30, label: 'Technique' },
  tactic:             { hue:  50, label: 'Tactic' },
  procedure:          { hue:  90, label: 'Procedure' },
  ttp:                { hue:  30, label: 'TTP' },
  // ── Named SDOs ───────────────────────────────────────────────────────────
  malware:            { hue:  18, label: 'Malware' },
  threat_actor:       { hue:   2, label: 'Threat actor' },
  intrusion_set:      { hue:   5, label: 'Intrusion set' },
  tool:               { hue: 145, label: 'Tool' },
  campaign:           { hue: 305, label: 'Campaign' },
  infrastructure:     { hue: 180, label: 'Infrastructure' },
  identity:           { hue: 190, label: 'Identity' },
  location:           { hue: 158, label: 'Location' },
  incident:           { hue: 352, label: 'Incident' },

  // ── STIX canonical aliases (hyphenated) — used by STIX graph view ────────
  'attack-pattern':          { hue:  30, label: 'Attack pattern' },
  'threat-actor':            { hue:   2, label: 'Threat actor' },
  'intrusion-set':           { hue:   5, label: 'Intrusion set' },
  'course-of-action':        { hue: 172, label: 'Course of action' },
  'malware-analysis':        { hue:  22, label: 'Malware analysis' },
  'observed-data':           { hue: 155, label: 'Observed data' },
  'indicator':               { hue: 122, label: 'Indicator' },
  'grouping':                { hue: 250, label: 'Grouping' },
  'note':                    { hue: 230, label: 'Note' },
  'opinion':                 { hue: 260, label: 'Opinion' },
  'report':                  { hue:  80, label: 'Report' },
  'sighting':                { hue: 115, label: 'Sighting' },
  // SCOs — canonical
  'domain-name':             { hue: 268, label: 'Domain' },
  'ipv4-addr':               { hue: 215, label: 'IPv4' },
  'ipv6-addr':               { hue: 215, label: 'IPv6' },
  'email-addr':              { hue: 330, label: 'Email' },
  'mac-addr':                { hue: 210, label: 'MAC' },
  'autonomous-system':       { hue: 205, label: 'ASN' },
  'network-traffic':         { hue: 196, label: 'Net traffic' },
  'windows-registry-key':    { hue: 285, label: 'Registry key' },
  'user-account':            { hue: 340, label: 'User account' },
  'x509-certificate':        { hue: 200, label: 'X.509 cert' },
  'software':                { hue: 150, label: 'Software' },
  'directory':               { hue:  60, label: 'Directory' },
  'artifact':                { hue:  70, label: 'Artifact' },
  'email-message':           { hue: 328, label: 'Email message' },
  'process':                 { hue: 192, label: 'Process' },
}

// Groups for the entity-type picker — only pipeline-internal names,
// not STIX canonical aliases (which are only needed by the graph view).
export const TYPE_GROUPS: Array<{ label: string; types: string[] }> = [
  { label: 'Network IoC',   types: ['ipv4', 'ipv6', 'domain', 'url', 'email', 'mac_addr', 'asn', 'network_traffic'] },
  { label: 'File / Hash',   types: ['sha512', 'sha256', 'md5', 'sha1', 'file'] },
  { label: 'Host artifact', types: ['registry_key', 'mutex', 'command_line', 'user_account'] },
  { label: 'Vulnerability', types: ['cve', 'vulnerability'] },
  // Single ATT&CK category — all map to the STIX attack-pattern SDO. The legacy
  // technique/tactic/procedure names are intentionally omitted from the picker so
  // reviewers only create `ttp`; existing entities of those types still render
  // (their styles/labels are kept in TYPE_STYLE).
  { label: 'ATT&CK TTP',    types: ['ttp'] },
  { label: 'Threat Intel',  types: ['malware', 'threat_actor', 'intrusion_set', 'tool', 'campaign', 'infrastructure', 'identity', 'location', 'incident'] },
]

export const SOURCE_LABEL: Record<string, { label: string; hint: string }> = {
  regex:     { label: 'regex',     hint: 'Deterministic pattern match' },
  gazetteer: { label: 'gazetteer', hint: 'Known-name dictionary' },
  semantic:  { label: 'semantic',  hint: 'Embedding similarity' },
  cyner:     { label: 'CyNER',     hint: 'Specialised CTI NER model' },
  llm:       { label: 'LLM',       hint: 'claude-sonnet-5-5' },
  manual:    { label: 'manual',    hint: 'Added by reviewer' },
  ioc:       { label: 'regex',     hint: 'Deterministic pattern match' },
  baseline_stix: { label: 'STIX', hint: "From the analyst's STIX 2.1 bundle" },
}

// Enrich mode (ADR-0090): the badge a row carries against the analyst's bundle.
export const ENRICHMENT_BADGE: Record<EnrichmentView, { label: string; title: string }> = {
  new:       { label: '+ new',     title: 'Not in the supplied STIX bundle: CTIParsor adds it' },
  in_stix:   { label: 'in STIX',   title: 'Already in the supplied STIX bundle' },
  stix_only: { label: 'STIX only', title: 'From the supplied STIX bundle; not found in the report text' },
}

// The segments of the STIX-bundle filter (ADR-0090), in order: every row, or one
// view of them.  The margin notes and the relationship rail both filter by these.
export type EnrichFilter = 'all' | EnrichmentView
export const ENRICH_FILTERS: { value: EnrichFilter; label: string }[] = [
  { value: 'all',       label: 'Any source' },
  { value: 'new',       label: '+ New' },
  { value: 'in_stix',   label: 'In STIX' },
  { value: 'stix_only', label: 'STIX only' },
]

// ── STIX 2.1 Appendix B relationship constraints ─────────────────────────────
// The table + pairVerbs() now live in src/stix/relConstraints.ts (a shared,
// dependency-free module) so the Policy page and these Review components can't
// drift apart.  Re-exported here for existing importers of this module.
export { STIX_REL_CONSTRAINTS } from '../../stix/relConstraints'

/**
 * Return the spec-defined valid verbs for a (src, tgt) STIX type pair,
 * plus the three universal verbs always allowed for any pair.
 * Returns null if no constraints are defined for the pair (any verb is valid).
 */
export function specVerbs(srcType: string, tgtType: string): string[] | null {
  return pairVerbs(srcType, tgtType)
}

// All STIX 2.1 relationship types (Section 4 + Appendix B of the OASIS spec).
export const REL_TYPES = [
  // Most common — shown first in dropdowns
  'uses', 'attributed-to', 'targets', 'indicates', 'mitigates', 'remediates',
  // Delivery / execution
  'delivers', 'drops', 'downloads', 'exploits',
  // Infrastructure / C2
  'compromises', 'hosts', 'owns', 'beacons-to', 'communicates-with', 'exfiltrates-to',
  // Attribution / identity
  'originates-from', 'authored-by', 'impersonates', 'located-at',
  // Analysis / detection — 'indicates' already listed above; not repeated here
  'based-on', 'consists-of',
  'analysis-of', 'static-analysis-of', 'dynamic-analysis-of', 'characterizes',
  'investigates',
  // SDO relations
  'controls', 'has',
  // SCO-specific
  'resolves-to', 'belongs-to',
  // Malware variants
  'variant-of',
  // Generic
  'duplicate-of', 'derived-from', 'related-to',
]

// ── helpers ─────────────────────────────────────────────────────────────────

function isDark(): boolean {
  return typeof document !== 'undefined' &&
    document.documentElement.dataset.theme === 'dark'
}

const own = <T>(table: Record<string, T>, key: string): T | undefined =>
  Object.prototype.hasOwnProperty.call(table, key) ? table[key] : undefined

export function typeColor(type: string, mode: 'underline' | 'block' = 'underline'): Record<string, string> {
  const t = own(TYPE_STYLE, type)
  if (!t) return {}
  const h = t.hue
  const dark = isDark()
  if (mode === 'block') {
    return dark
      ? { background: `oklch(0.28 0.06 ${h})`, color: `oklch(0.92 0.04 ${h})`, borderBottom: `1px solid oklch(0.55 0.16 ${h})` }
      : { background: `oklch(0.94 0.05 ${h})`, color: `oklch(0.30 0.08 ${h})`, borderBottom: `1px solid oklch(0.65 0.16 ${h})` }
  }
  // underline (default)
  return dark
    ? { borderBottom: `2px solid oklch(0.62 0.18 ${h})`, background: `oklch(0.22 0.04 ${h})`, color: `oklch(0.94 0.03 ${h})` }
    : { borderBottom: `2px solid oklch(0.62 0.18 ${h})`, background: `oklch(0.97 0.025 ${h})`, color: `oklch(0.22 0.10 ${h})` }
}

export function typeDot(type: string): string {
  const t = own(TYPE_STYLE, type)
  if (!t) return '#999'
  return `oklch(0.58 0.18 ${t.hue})`
}

export function typeSoft(type: string): string {
  const t = own(TYPE_STYLE, type)
  if (!t) return '#eee'
  return isDark()
    ? `oklch(0.28 0.05 ${t.hue})`
    : `oklch(0.95 0.035 ${t.hue})`
}

export function typeInk(type: string): string {
  const t = own(TYPE_STYLE, type)
  if (!t) return '#333'
  return isDark()
    ? `oklch(0.88 0.07 ${t.hue})`
    : `oklch(0.32 0.10 ${t.hue})`
}

export function typeLabel(type: string): string {
  return own(TYPE_STYLE, type)?.label ?? type
}

export function hashHue(str: string): number {
  let h = 0
  for (let i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) | 0
  return Math.abs(h) % 360
}

/** confidence 0-1 or 0-100 → display percentage string */
export function confPct(c: number): number {
  if (!Number.isFinite(c)) return 0
  const pct = c > 1 ? Math.round(c) : Math.round(c * 100)
  return Math.min(100, Math.max(0, pct))
}

// ── Detection formats (ADR-0022) ─────────────────────────────────────────────
// One visual identity per rule language, shared by the coverage page and the
// Detections tab. Hues reuse the TYPE_STYLE families on purpose: sigma sits on
// the ATT&CK/behaviour hue, suricata on the network hue, yara on the tool hue.
// `ext` must match _EXPORT_EXTENSIONS in api/routes/coverage.py.
export interface FormatStyle {
  hue: number
  label: string
  ext: string     // file extension the export writes, dot included
  letter: string  // one-letter tag for the mini chips in the export table
  dest: string    // where an analyst deploys this format
}

export const FORMAT_STYLE: Record<DetectionFormat, FormatStyle> = {
  sigma:    { hue: 30,  label: 'Sigma',    ext: '.yml',   letter: 'S', dest: 'SIEM · log correlation' },
  suricata: { hue: 215, label: 'Suricata', ext: '.rules', letter: 'N', dest: 'IDS · network sensor' },
  yara:     { hue: 145, label: 'YARA',     ext: '.yar',   letter: 'Y', dest: 'Scanner · files & memory' },
}

export function formatDot(f: DetectionFormat): string {
  return `oklch(0.58 0.18 ${FORMAT_STYLE[f].hue})`
}

export function formatLine(f: DetectionFormat): string {
  return `oklch(0.62 0.18 ${FORMAT_STYLE[f].hue})`
}

export function formatSoft(f: DetectionFormat): string {
  return isDark()
    ? `oklch(0.28 0.05 ${FORMAT_STYLE[f].hue})`
    : `oklch(0.95 0.035 ${FORMAT_STYLE[f].hue})`
}

export function formatInk(f: DetectionFormat): string {
  return isDark()
    ? `oklch(0.88 0.07 ${FORMAT_STYLE[f].hue})`
    : `oklch(0.32 0.10 ${FORMAT_STYLE[f].hue})`
}

/** Observable class (ADR-0014 proposal matches) → the entity type whose
 *  colour it borrows, so evidence chips and rule-body highlights read in the
 *  same palette as the document highlights. */
export const OBS_TYPE: Record<string, string> = {
  hash: 'sha256', ip: 'ipv4', domain: 'domain', url: 'url',
  file: 'file', image: 'file', registry: 'registry_key',
  user: 'user_account', port: 'network_traffic', name: 'tool', cve: 'cve',
}

/** Raw byte count → compact display ("824 B", "128 KB", "3.1 MB"). */
export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(0)} KB`
  return `${(n / 1024 ** 2).toFixed(1)} MB`
}

// ── Detection coverage (ADR-0006) — readiness scale, NOT lab validation ───────
export const COVERAGE_LABEL: Record<number, string> = {
  3: 'Corroborated',     // rules from ≥2 corpora
  2: 'Covered',          // rule from 1 corpus
  1: 'Telemetry only',   // ATT&CK data source, no rule
  0: 'No coverage',
}

/** Coverage score (0-3) → theme-aware cell colors. */
export function coverageColor(score: number): { background: string; color: string; border: string } {
  const dark = isDark()
  const hue = ({ 3: 150, 2: 130, 1: 75, 0: 250 } as Record<number, number>)[score] ?? 250
  const chroma = score === 0 ? 0.02 : 0.14
  return dark
    ? {
        background: `oklch(0.30 ${chroma} ${hue})`,
        color: `oklch(0.92 0.05 ${hue})`,
        border: `oklch(0.55 ${chroma} ${hue})`,
      }
    : {
        background: `oklch(0.93 ${chroma * 0.4} ${hue})`,
        color: `oklch(0.32 ${chroma} ${hue})`,
        border: `oklch(0.65 ${chroma} ${hue})`,
      }
}

/** Suggest a default relationship type given src/tgt entity types.
 *  Based on the STIX 2.1 spec valid relationship table (Appendix B). */
/**
 * Suggest the best default relationship verb for a (srcType, tgtType) pair.
 *
 * Driven by STIX_REL_CONSTRAINTS (Appendix B of STIX 2.1 OS) — replaces the
 * old hardcoded map.  Both hyphenated STIX names ("threat-actor") and
 * underscored pipeline names ("threat_actor") are accepted; they are
 * normalised to hyphenated form before the lookup.
 *
 * Pipeline entity types that don't map directly to STIX SDO names
 * (e.g. "cve" → "vulnerability", "sha256" / "md5" → "file") are aliased.
 */
export function suggestRelType(srcType: string, tgtType: string): string {
  // The verbs the select will offer — it used to look the pair up on its own
  // and suggest `related-to` for an observable and a technique, a verb the
  // select no longer offers and Stage 4 drops.
  const { valid, constrained } = verbsForPair(srcType, tgtType)
  if (constrained) {
    // Return the first specific verb (skip the universal fallbacks)
    const universal = ['related-to', 'duplicate-of', 'derived-from']
    const specific  = valid.filter(v => !universal.includes(v))
    return specific[0] ?? valid[0]
  }
  return 'related-to'
}

/** No analyst has decided this relationship: it is pending, or the pipeline
 *  stored it accepted by default (ADR-0058).  Either way it ships unless
 *  someone rejects it, so it is what the analyst still has to look at. */
export function relNeedsReview(r: { accepted: boolean | null; decision_origin?: string | null }): boolean {
  return r.accepted === null || r.decision_origin === 'default'
}

/** A row the pipeline held back and nobody has decided yet (ADR-0082).  It
 *  ships only once accepted on its own card: group and selection accepts skip
 *  it, and the API refuses a `human_bulk` accept of it. */
export function heldPending(r: { accepted: boolean | null; held_reason?: string | null }): boolean {
  return r.accepted === null && !!r.held_reason
}

/** A held relationship whose verb is generic (ADR-0146): the model named no precise
 *  relationship, or STIX does not list its verb for these two types.  The reason says
 *  which (pipeline/generic_relations.py). */
export function isGenericHeld(r: { accepted: boolean | null; held_reason?: string | null }): boolean {
  return heldPending(r) && !!r.held_reason?.startsWith('generic link: ')
}

/** Accepted, but by the auto-accept policy or by default: nobody read it.  A row of the
 *  analyst's own STIX bundle is not one. */
export function acceptedUnread(r: { accepted: boolean | null; decision_origin?: string | null }): boolean {
  return r.accepted === true && !['human', 'human_bulk', 'baseline_stix'].includes(r.decision_origin ?? '')
}

/** What correcting a row does to its decision, as the server records it
 *  (decisions.edit_confirms): an acceptance nobody read becomes the analyst's.
 *  Every other row keeps its decision. */
export function editDecision(
  r: { accepted: boolean | null; decision_origin?: string | null },
): { decision_origin: 'human_bulk' } | Record<string, never> {
  return acceptedUnread(r) ? { decision_origin: 'human_bulk' } : {}
}

export function heldTitle(reason: string): string {
  const title = `Held for review: ${reason}. Not in the bundle until you accept it here.`
  return reason.startsWith('generic link: ')
    ? `${title} Choose a precise verb to accept it, or accept it as related-to.`
    : title
}

/**
 * Return the valid STIX 2.1 verbs for a (srcType, tgtType) pair, suitable
 * for populating a grouped <select>.
 *
 * Returns an object with:
 *   valid   — the verbs Stage 4 ships as written for this pair (see
 *             shippedVerbs); any other verb ships as related-to
 *   others  — all other STIX verbs not in valid[]
 *   constrained — true (both types are known here)
 *
 * Both underscore and hyphen type names are accepted.
 */
export function verbsForPair(srcType: string, tgtType: string): {
  valid: string[]
  others: string[]
  constrained: boolean
} {
  const aliases: Record<string, string> = {
    cve: 'vulnerability', ttp: 'attack-pattern', technique: 'attack-pattern',
    tactic: 'attack-pattern', procedure: 'attack-pattern',
    sha512: 'file', sha256: 'file', sha1: 'file', md5: 'file',
    asn: 'autonomous-system', domain: 'domain-name',
    email: 'email-addr', ipv4: 'ipv4-addr', ipv6: 'ipv6-addr',
    mac_addr: 'mac-addr', registry_key: 'windows-registry-key', command_line: 'process',
    user_account: 'user-account', network_traffic: 'network-traffic',
    intrusion_set: 'intrusion-set', threat_actor: 'threat-actor',
    attack_pattern: 'attack-pattern', course_of_action: 'course-of-action',
    malware_analysis: 'malware-analysis',
  }
  const norm = (t: string) => {
    const h = t.replace(/_/g, '-')
    return own(aliases, h) ?? own(aliases, t) ?? h
  }

  const all = REL_TYPES
  // Only what Stage 4 ships as written (see shippedVerbs).  Offering all 35
  // let an analyst build a link that never reached the bundle, or reached it
  // as related-to.
  const valid = shippedVerbs(norm(srcType), norm(tgtType))
  const others = all.filter(v => !valid.includes(v))
  return { valid, others, constrained: true }
}

// Entity types whose values are normalised ("refanged") by Stage 2 before
// storage — the raw source text may still contain a defanged form
// (e.g. "evil[.]com") that won't match the clean value via plain indexOf.
const _DEFANGABLE_TYPES = new Set(['domain', 'url', 'email', 'ipv4', 'ipv6'])

/** Undoes the defanging a report uses (evil[.]com, hxxps://, user[@]host.com), so a
 *  defanged IoC copied from the text is checked as the value it stands for (#554).
 *  The spellings are the ones Stage 2 reads (_DEFANG_PATTERN in stage2_extraction.py). */
export function refang(text: string): string {
  return text
    .replace(/^h(?:xx|\[tt\])p(s?)/i, 'http$1')
    .replace(/\[:\/\/\]/g, '://')
    .replace(/\[:\]|\(:\)/g, ':')
    .replace(/\[(\/\/?)\]/g, '$1')
    .replace(/\[at\]|\(at\)|\{at\}|\[@\]|\(@\)|\{@\}/gi, '@')
    .replace(/\s+(?:\[\.\]|\(\.\))\s+|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}/gi, '.')
    .replace(/([a-z0-9])(?:\.\]|\[\.)(?=[a-z0-9])/gi, '$1.')     // one bracket lost: "evil[.com"
}

/** The value an entity created by hand is stored with: trimmed, and refanged for the
 *  types Stage 2 refangs (#1605).  A name or a command line keeps its own characters. */
export function storedValue(text: string, type: string): string {
  const value = text.trim()
  return _DEFANGABLE_TYPES.has(type) ? refang(value) : value
}

// Hash types whose stored value is the de-wrapped (contiguous) hash, while the
// source document may still have it wrapped across lines inside a table cell.
// These are matched with whitespace tolerance so the wrapped occurrence is
// highlighted and click-to-locate works.
const _HASH_TYPES = new Set(['md5', 'sha1', 'sha256', 'sha512'])

/**
 * Given a clean (refanged) IOC value, generate the defanged forms a CTI
 * report might use instead, so occurrences that survived in their original
 * defanged form in the raw source text can still be highlighted.
 */
export function generateDefangedVariants(value: string): string[] {
  const variants = new Set<string>()
  const dotForms = ['[.]', '(.)', '{.}']

  if (value.includes('.')) {
    for (const d of dotForms) variants.add(value.split('.').join(d))
    // Only the last dot defanged (common form, e.g. "evil.co[.]uk")
    const lastDot = value.lastIndexOf('.')
    if (lastDot !== -1) {
      for (const d of dotForms) {
        variants.add(value.slice(0, lastDot) + d + value.slice(lastDot + 1))
      }
    }
  }

  // URL scheme defanging — applied to the clean value and every dot-variant
  if (/^https?:\/\//i.test(value)) {
    for (const v of [value, ...variants]) {
      const hxxp = v.replace(/^http/i, 'hxxp')
      variants.add(hxxp)
      variants.add(v.replace('://', '[://]'))
      variants.add(v.replace(':', '[:]'))
      // The scheme and the separator defanged together (#553)
      variants.add(hxxp.replace('://', '[://]'))
      variants.add(hxxp.replace(':', '[:]'))
    }
  }

  // Email "@" defanging — applied to the clean value and every dot-variant
  if (value.includes('@')) {
    const atForms = ['[at]', '(at)', '[@]', '(@)', '{@}']
    for (const v of [value, ...variants]) {
      for (const a of atForms) variants.add(v.replace('@', a))
    }
  }

  variants.delete(value)
  return [...variants]
}

/** Build non-overlapping text ranges for all entity occurrences */
export interface Range {
  start: number
  end: number
  entityId: string
}

const _isAlnum = (c: string): boolean => c >= '0' && c <= '9' || c >= 'a' && c <= 'z'

const _WS = /\s/

/**
 * Split a match into the ranges of its non-whitespace runs, offset by `base`.
 *
 * A hash the layout wrapped across table-cell lines matches as one span that
 * includes the line breaks.  Highlighting that span as a single range paints
 * the whitespace too: in the text view the mark runs to the right margin on
 * every wrapped line, and in the PDF view each whitespace text item between the
 * fragments becomes its own full-width rectangle over the neighbouring cells.
 * Highlighting each hex run separately keeps the mark on the characters that
 * actually belong to the hash.
 */
function _nonSpaceRuns(match: string, base: number): Array<{ start: number; end: number }> {
  const runs: Array<{ start: number; end: number }> = []
  let i = 0
  while (i < match.length) {
    while (i < match.length && _WS.test(match[i])) i++
    if (i >= match.length) break
    const start = i
    while (i < match.length && !_WS.test(match[i])) i++
    runs.push({ start: base + start, end: base + i })
  }
  return runs
}

/**
 * Whole-token boundary check.  A candidate that starts/ends with an
 * alphanumeric character must not be glued to another alphanumeric character in
 * the surrounding text — otherwise "Win" highlights inside "Windows", and the
 * IP "1.2.3.4" highlights inside "11.2.3.40".  Candidates that start/end with a
 * non-alnum char (e.g. a defanged "[.]" form) impose no constraint on that side.
 * `text` is already lower-cased by the caller.
 */
function _wholeToken(text: string, cand: string, idx: number, end: number): boolean {
  if (_isAlnum(cand[0]) && idx > 0 && _isAlnum(text[idx - 1])) return false
  if (_isAlnum(cand[cand.length - 1]) && end < text.length && _isAlnum(text[end])) return false
  return true
}

/**
 * Lower-case `s` without changing its length, so an index into the result is an
 * index into `s`.  A character whose lower case is longer ('İ' becomes two code
 * units) keeps its own form.
 */
function _lowerSameLength(s: string): string {
  const low = s.toLowerCase()
  if (low.length === s.length) return low
  let out = ''
  for (const ch of s) {
    const c = ch.toLowerCase()
    out += c.length === ch.length ? c : ch
  }
  return out
}

/** The entity shape buildRanges reads; `mentions` (#966) are the spans the
 *  API served, in the coordinates of the document text — used only when
 *  `useMentions` is set (the Text view, whose `text` IS the report text; the
 *  PDF view rebuilds per-page text, so it keeps the client-side match). */
export interface RangeEntity {
  id: string
  value: string
  entity_type: string
  accepted: boolean | null
  mentions?: Array<{ start: number | null; end: number | null; sentence?: string; mapped?: boolean }>
}

export function buildRanges(text: string, entities: RangeEntity[], useMentions = false): Range[] {
  const lower = _lowerSameLength(text)
  const used = new Uint8Array(text.length)
  const ranges: Range[] = []
  let at: ((offset: number) => number) | null = null      // built for the first mention
  const sorted = [...entities]
    .filter(e => e.accepted !== false && e.value && e.value.length > 1)
    .sort((a, b) => b.value.length - a.value.length)

  for (const e of sorted) {
    // #966 — spans served by the API win when present and the text is the
    // document: they are exact (extractor-side), cover every mention, and
    // need no client search.  Unmapped mentions (null start/end) highlight
    // nothing — a position is never invented.
    if (useMentions && e.mentions?.length) {
      at ??= toStringIndex(text)
      let added = false
      for (const m of e.mentions) {
        if (m.mapped === false || m.start == null || m.end == null) continue
        const start = at(Math.max(0, m.start))
        const end = Math.max(start, at(Math.max(0, m.end)))
        if (end <= start) continue
        let overlap = false
        for (let i = start; i < end; i++) if (used[i]) { overlap = true; break }
        if (overlap) continue
        ranges.push({ start, end, entityId: e.id })
        used.fill(1, start, end)
        added = true
      }
      if (added) continue
      // mentions present but none usable (all unmapped): fall through to the
      // client-side match, which may still find the value in this text.
    }
    const v = _lowerSameLength(e.value)

    // Hashes wrap across lines in PDF/table cells, so the contiguous stored
    // value won't be found by indexOf.  Match the characters with optional
    // whitespace between them so the wrapped occurrence is still located.
    // (Each character is escaped: an analyst can type any text as a hash.)
    if (_HASH_TYPES.has(e.entity_type)) {
      const re = new RegExp(v.split('').map(c => c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('\\s*'), 'g')
      let m: RegExpExecArray | null
      while ((m = re.exec(lower)) !== null) {
        const idx = m.index
        const end = idx + m[0].length
        if (_wholeToken(lower, v, idx, end)) {
          let overlap = false
          for (let i = idx; i < end; i++) if (used[i]) { overlap = true; break }
          if (!overlap) {
            // One range per hex run — never a single range across the line
            // breaks, which would blanket the whitespace and the cells beside
            // it.  All runs carry the same entity id, so the occurrence stays
            // one clickable entity across its fragments.
            for (const run of _nonSpaceRuns(m[0], idx)) {
              ranges.push({ start: run.start, end: run.end, entityId: e.id })
              used.fill(1, run.start, run.end)
            }
          }
        }
      }
      continue
    }

    const candidates = [v]
    if (_DEFANGABLE_TYPES.has(e.entity_type)) {
      candidates.push(...generateDefangedVariants(v))
    }

    for (const cand of candidates) {
      let pos = 0
      while (pos < lower.length) {
        const idx = lower.indexOf(cand, pos)
        if (idx === -1) break
        const end = idx + cand.length
        if (!_wholeToken(lower, cand, idx, end)) { pos = idx + 1; continue }
        let overlap = false
        for (let i = idx; i < end; i++) if (used[i]) { overlap = true; break }
        if (!overlap) {
          ranges.push({ start: idx, end, entityId: e.id })
          used.fill(1, idx, end)
        }
        pos = idx + 1
      }
    }
  }
  return ranges.sort((a, b) => a.start - b.start)
}

/** What the evidence label of a relationship says, and what it does not: it names how
 *  the text states the link, as the extractor read it.  `observed` was the least precise
 *  of the two common labels when it was measured (docs/pipeline.md). */
export const EVIDENCE_LABEL_HINT =
  'How the report states this link, as the extractor read it (observed, reported, assessed, inferred). ' +
  'Not a reliability level: an "observed" link is not more often right than a "reported" one. Read the quote.'

/** True for an http(s) address, the only kind a rule's source is linked to. */
export const isWebUrl = (value: string): boolean => /^https?:\/\//.test(value)
