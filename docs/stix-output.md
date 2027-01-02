# STIX 2.1 output

What ends up in the exported bundle: which STIX object each extracted value
becomes, which custom properties carry evidence and provenance, and how a
detection rule quoted in the report itself is represented.

## STIX objects produced

Each row says how the object is produced: **produit automatiquement** (the pipeline
emits it from the report), **sous condition** (a stage must be enabled/available
and find it), or **saisi par l'analyste** (the review UI; the type exists in the
ingestion forms and the overrides' `NAMED_TYPES`). #977 / ADR-0142: re-typing a group
`threat-actor` → `intrusion-set` changes its deterministic id (ADR-0066), so it is a
BUNDLE_AFFECTING, breaking change; in enrich mode (ADR-0090) the received type is
kept, and the merge still meets because both types are the `actor` family.

| Source | STIX object |
|---|---|
| IPv4 / IPv6, and an IPv4 range (`203.0.113.0/24`) | `ipv4-addr` / `ipv6-addr` SCO; a range keeps its prefix in `value` and is judged benign by its network address when that is reserved |
| Domain | `domain-name` SCO |
| URL | `url` SCO, only when the value is a valid URI (RFC 3986); otherwise no observable and no Indicator, and the value is not repaired (ledger reason `not_a_uri`) |
| Email | `email-addr` SCO |
| A value the report names without accusing it: a non-routable address, a big public DNS resolver, a security vendor's or sandbox's site, one of the 10,000 most popular domains | its SCO, **without** an Indicator; the ledger says why (`no_indicator: benign`, `benign: <reason>`) |
| A value whose role in its citing sentence is not malicious — the victim's own address, a sinkholed/seized domain, a reference link, a legitimate service abused (ADR-0116, #958) | its SCO, **without** an Indicator; the ledger says why (`no_indicator: "role:<role>"`, `role`, `role_reason`, `role_section`, `role_sentence`; a dropped IoC association carries `reason: "role:<role>"`, a dropped edge `role_observable`) |
| A legitimate observable: a Windows system file bare or in its own directory (`rundll32.exe`, `C:\Windows\System32\comsvcs.dll`), a standard Unix file (`.bash_history`), a standard registry key exactly (`...\CurrentVersion\Run`, not a subkey); or a value no IoC type fits: a GUID, a device name (`\\.\EPMNTDRV`), a messenger handle (`@name`) | its SCO, **without** an Indicator, the same way (`benign: legitimate_file:windows`, `legitimate_file:unix`, `legitimate_registry_key`, `no_ioc_type:guid`, `no_ioc_type:device`, `no_ioc_type:messenger_handle`). A system name elsewhere (`C:\Users\Public\svchost.exe`), a file with a hash, a mutex and the SAM, SECURITY and SYSTEM hives keep their Indicator ([ADR-0095](adr/0095-a-legitimate-observable-is-never-an-indicator.md), list in `pipeline/data/legitimate_observables.json`) |
| File hash (MD5 / SHA-1 / SHA-256 / SHA-512) | `file` SCO (`hashes.'SHA-512'` for SHA-512) |
| MAC address | `mac-addr` SCO |
| ASN | `autonomous-system` SCO |
| File path (Windows/Unix) + bare filename | `file` SCO, the value as written in `name`, path included: no `directory` / `parent_directory_ref`, because OpenCTI identifies a hashless file by its name alone and would merge two directories' `svchost.exe` (ADR-0083) |
| Registry key | `windows-registry-key` SCO |
| Mutex (opt-in extraction) | `mutex` SCO with the original `name`; detection pattern `[mutex:name = '…']` |
| Command line (opt-in extraction; internal type `command_line`) | `process` SCO with the original `command_line`; detection pattern `[process:command_line = '…']`. The OpenCTI standard ID uses the command line alone, trimmed as JavaScript's `trim()` does, with case preserved and no invented PID. Stage 5 reports the UUIDv4 check as a warning only when every object of the bundle with that id is such a PID-less process; a second object on the id keeps the error. A strict external STIX validator can still refuse that ID. |
| User account † | `user-account` SCO |
| Network traffic † | `network-traffic` SCO |
| CVE | `vulnerability` SDO |
| MITRE ATT&CK TTP (internal type `ttp`) | `attack-pattern` SDO. Its `external_references` holds the ATT&CK id as `external_id` and its URL (`/techniques/…`, or `/tactics/…` for a `TA…` tactic); a CAPEC id uses source `capec`. A technique the run's ATT&CK release holds also carries its `kill_chain_phases` — **all** its tactics, as MITRE's official bundle lists them, `kill_chain_name` per domain (`mitre-attack`, `mitre-mobile-attack`, `mitre-ics-attack`) — and `x_mitre_id`, `x_mitre_is_subtechnique`, `x_mitre_domains` (plus `x_mitre_platforms` once the index is rebuilt with them); its `description` quotes the report (below). A tactic (`TA…`), a CAPEC id or an unknown id ships with none of these, as before (ADR-0107). CTIParsor never guesses a tactic: the mapping ledger gives the reason in `no_tactic`, and the consistency check lists the technique (rule L09) |
| Malware family | `malware` SDO (`is_family: true`) — produit automatiquement |
| Threat actor | `threat-actor` SDO — **produit automatiquement** pour un groupe que le gazetteer ATT&CK ne connaît pas (ADR-0142) |
| Offensive tool | `tool` SDO — produit automatiquement |
| Campaign | `campaign` SDO — **produit automatiquement**, une par campagne nommée par le rapport (liste LLM `campaigns`, une entrée par opération avec la phrase qui la nomme, fusion inter-chunk par nom normalisé sans vote, #977) ; une campagne **saisie par l'analyste** s'ajoute |
| Intrusion set | `intrusion-set` SDO — **produit automatiquement** quand le gazetteer ATT&CK reconnaît le groupe (id `G…`, ADR-0142) ; **saisi par l'analyste** sinon (le type `intrusion_set` existe dans les saisies et les overrides) |
| Targeted country | `location` SDO (ISO 3166-1, 80+ countries) — produit automatiquement |
| Targeted sector | `identity` SDO (`identity_class: class`) — produit automatiquement |
| Infrastructure | `infrastructure` SDO — **sous condition** : GLiNER est demandé pour le label « attack infrastructure » (défaut de `GLINER_ENTITY_TYPES`, #977) et le trouve dans le texte (un « C2 server », un « staging server », un « botnet ») sous un nom qu’aucun malware, groupe, outil ou campagne ne porte déjà (ADR-0092) ; **saisie par l'analyste** sinon. `infrastructure_types` reste `["unknown"]` (le sous-type n'est pas inféré) |
| Remediation step | `course-of-action` SDO |
| Any accepted IoC | `indicator` SDO (STIX pattern) + `based-on` SRO; `valid_from` is the report's publication date when the document gives one (else the build time), no `valid_until`: OpenCTI derives it from its decay rule, so an IoC of an old report arrives revoked |
| IoC linked to malware | extra `indicates` SRO Indicator → Malware; an association that cannot be built is recorded in the ledger, not skipped (see below) |
| Relationship between an SDO and an observable (LLM-extracted or policy-pinned) | kept on the observable when STIX 2.1 defines that verb for the pair (`malware communicates-with domain-name`, `malware drops`/`downloads file`, `infrastructure consists-of <any observable>`); every other claim — `related-to` included — goes through the observable's `indicator` (ADR-0041, ADR-0062). #977: `beacons-to` / `exfiltrates-to` towards a bare observable (no infrastructure object) keeps a typed edge as `communicates-with` when STIX lists it for the pair, instead of degrading to `related-to` (`stix_rel_spec.fallback_verb`) |
| Detection rule quoted verbatim in the report (YARA, Suricata, Snort, or Sigma) | `indicator` SDO with `pattern_type` set to the format and `pattern` holding the rule text as-is; auto-linked with `indicates` to a malware/tool whose name appears in the rule's own title (ADR-0042) |
| Source document (PDF, DOCX, …) | `artifact` SCO — `payload_bin` (base64) + SHA-256 hash + MIME type, so the bundle carries the original file, not just a pointer to it (ADR-0043). The same file is also on the Report as `x_opencti_files`, which OpenCTI attaches to the Report on import (ADR-0093); the bundle holds the file twice |
| Threat actor → country / sector | `targets` SRO, built when the report names one threat actor (two spellings that Stage 4b merges are one); with several, only the `targets` rows the report states (the other pairs are in the ledger `refused`) |
| Semantic relationship | `relationship` SRO (confidence score). Its `description` is Markdown that says why the link exists, with the sentence the report quotes above it when there is one (ADR-0093). The confidence is the producer's score, not a calibrated probability, and an inferred edge the report does not state in a quoted sentence never reaches the review UI's auto-accept tier of 0.90 (ADR-0134; the `based-on` plumbing edge is not a claim and keeps its fixed score) |
| Relationship evidence grade | `x_evidence_label` custom property on each `relationship` (`observed` / `reported` / `assessed` / `inferred` / `gap`), also written in the `description` (ADR-0093). The quoted sentence of an extracted relationship is in `x_evidence_text` (ADR-0093); on an `indicates` built from an IoC association, it is the sentence, the table row or the title that links the two (ADR-0151) |
| Relationship assertion status (ADR-0119, #954) | four custom properties on each extracted `relationship`: `x_assertion_polarity` (`affirmed` / `denied` — a relation the text denies stays in the bundle, marked, never silently dropped), `x_assertion_modality` (`certain` / `probable` / `hypothetical`), `x_assertion_epoch` (`current` / `past`), `x_assertion_source` (`report` / `named_third_party`). The founding word and the named party stay in `x_evidence_text` and in the row's `assertion_json`, capped at 200 characters. When one passage states a relationship and another denies it, the bundle carries the statement, and no denial of it; the mapping ledger lists the denial as `dropped`, reason `opposite_polarity` (ADR-0156). The same holds for two passages that differ in certainty, or in who says it: the surest one ships with its own dates, and the other is listed with the reason `weaker_assertion` |
| Any SDO built from a review row | `confidence` (0-100) stamped on the SDO itself at export time — from the row's review decision, source and mention count (ADR-0144, #1149); baseline objects in enrich mode keep the received one |
| Entity mentions (#966) | `x_ctiparsor_mentions` custom property (array) on every object whose entity recorded spans: each entry is `{start, end, sentence, mapped}` — the character offsets of one occurrence of the entity in the report's **original** text, the sentence it sits in, and whether the span could be mapped into the document (`mapped: false` with null offsets when the chunk→document mapping failed; a position is never invented). The same spans are on the entity's `entities` row (`mentions_json`), served by the entities API as `mentions`. A name found by CyNER or GLiNER has every occurrence of it, not only those the model tagged; an occurrence written like the ordinary word of the same letters ("play" for the ransomware Play) is left out. At most 50 per entity. `STIX_MENTIONS=false` leaves the property out of the bundle; the application keeps the positions |
| TTP evidence (ADR-0028) | each extracted technique keeps a **verbatim quote** from the report (`evidence_text`), its `evidence_label`, and the resolved character offsets (`evidence_start`, `evidence_end`) on its `entities` row in the database, which the entities API reads (`api/routes/entities.py`). The quote Stage 3f verified also goes into the `attack-pattern`'s `description` in the bundle: a blockquote, then the extractor's summary marked `**Model summary:**` (ADR-0107) — see "Named objects" below. Measured across four reports, quotes locate to a sentence **85.6%** of the time and descriptions **38.9%**. A quote that cannot be located stores a NULL offset and demotes the grade one step; the technique is never dropped. The quote of a relationship is on the relationship (`x_evidence_text`, above), not the technique's; what the actor did concretely (the procedure) stays on the `uses` relationship's `description`, which already carries its own evidence (ADR-0107) |
| Completed edge (Stage 4b/4c) | `relationship` SRO + `x_inference_rule` (`transitive:uses+uses`, `attack-reference:G0016>S0002`, `long-distance`) and `x_inferred_from` (premise edge ids); long-distance edges also carry `x_evidence_text` (the quoted sentence), and are built only when the model answers `related: true` and that sentence is found in the report text. MITRE's edges are graded `x_evidence_label: "external-reference"`; they and the transitive ones are in the bundle but not in the Report's `object_refs`, since the report does not state them (ADR-0013 amendment) |
| Policy-materialised edge | `relationship` SRO + `x_evidence_label="assessed"` and `x_policy_rule` (`"malware uses attack-pattern"`) — the analyst's link model, not a claim the document made, so it fails the review auto-accept gate |
| Synthesis accounting | `x_synthesis_stats` on the `report` SDO that CTIParsor builds (in a re-issued baseline Report, the same figures sit under `x_ctiparsor_enrichment.synthesis`) — per-rule `candidates / emitted / truncated` for the pin pass, Stage 4b's completion counters, and #963's `related_to_downgrades`: every relation rewritten to `related-to` because its verb is not suggested for the pair, counted per type pair as `"<source-type>><target-type>": {"total": n, "verbs": {verb: n}}` |
| Sharing markings | the job's TLP `marking-definition` (+ optional PAP statement marking), referenced by `object_marking_refs` on every object CTIParsor builds (not the markings, the author identity, or the baseline objects it keeps); a `full` bundle holds exactly one TLP. An enriched bundle (ADR-0090) also ships the baseline's own marking-definitions, which the objects it keeps and the re-issued Report still reference, so it can hold several TLPs: a TLP:GREEN baseline in a TLP:AMBER job ships GREEN on the baseline's objects and AMBER on CTIParsor's. A baseline marking with the job's id and level ships once. The job's TLP is at least as restrictive as every TLP a baseline object carries, since a lower one is refused (D2). CLEAR, GREEN, AMBER and RED are the spec's objects; AMBER+STRICT is OpenCTI's own (`definition_type: "TLP"`, OpenCTI's extension and static id, two SHOULD warnings accepted by choice). An unknown level is refused, never defaulted (ADR-0073) |
| Pipeline authorship | one authoring `identity` SDO; `created_by_ref` on every SDO/SRO CTIParsor builds (the pipeline, **not** the threat actor) |
| Report wrapper | `report` SDO. Its `description` is Markdown: a Source document block, a table of the objects by STIX type, then the extracted text, escaped to read as written (ADR-0093). `x_opencti_files` holds the source file |
| Review status of an object | `x_ctiparsor_review_status` on every object CTIParsor builds from a review row: `human` (an analyst accepted it), `automatic` (the auto-accept policy, the pipeline's own relationships, a baseline row, or a legacy decision), or `unreviewed` (pending — it ships in mode `all` only). Stamped by the export, not by Stage 4 (ADR-0111) |
| Export mode, review summary, verdict | on the `report` SDO: `x_ctiparsor_export_mode` (`all` / `reviewed_only`), `x_ctiparsor_review_summary` (`entities` and `relationships`, each `accepted` / `rejected` / `pending` / `held`), and `x_ctiparsor_validation` (`validated` / `unverified` / `unknown` / `invalid`). A downloaded file says on its own which export it is and whether it was validated (ADR-0111, #929/#930) |

† **Mappable, but never auto-extracted.** Stage 4 maps user accounts and network
traffic so an analyst who adds one by hand in Review gets a SCO.

Mutex and command-line values (opt-in, `EXTRACT_HOST_ARTIFACTS`) are copied from
the report text as the pipeline holds it, that is refanged: the whole report is
refanged before Stage 2, so a defanged `hxxp://evil[.]test` in the original reads
`http://evil.test` in `command_line`, and its detection pattern uses that value.
Offsets in `x_ctiparsor_mentions` point into that same text.

Direct OpenCTI export sends extracted processes with their STIX ID and literal
`command_line`. The review mention spans (`x_ctiparsor_mentions`) stay in the
STIX bundle and are not fields of the typed GraphQL mutation.

## Names and aliases of actors, malware, and tools (#975)

Stage 4 keeps the canonical name and STIX ID of a generated `intrusion-set`,
`threat-actor`, `malware` or `tool` (an intrusion-set is an actor, ADR-0142: its
ATT&CK spellings alias it exactly like a threat-actor's). It adds as `aliases` the other ATT&CK spellings of its
identifier that the report writes as whole words, or that one of its rows
carries (`pipeline/object_aliases.py`). The aliases are deduplicated and sorted;
an object with none has no `aliases` property. The `name` and the `id` do not
change, and the pass does not change any relationship, description or other
object.

A spelling keeps the casing the report writes. A name that only a row carries is
published without surrounding spaces and with inner runs of spaces collapsed; a
name carrying an invisible character is refused, not cleaned. When several rows
share a spelling up to case, the one that passes the guards is kept, whatever the
order of the rows.

A spelling is published only when all of these hold:

- it has one ATT&CK identifier across every type: `Snake` (an actor and a
  software) is refused;
- it is not the name or an alias of another object of the bundle, baseline
  objects included. The comparison uses Stage 4b's merge key: case,
  compatibility forms (NFKC), punctuation, hyphens and spaces are ignored, so
  `Cozy-Bear` in the bundle refuses `Cozy Bear`. It only refuses: it never makes
  two spellings one ATT&CK form. A name that normalises to nothing matches only
  an equal name. Two ATT&CK groups whose names differ only by spaces or
  punctuation block each other's alias when both are in the bundle, which is
  deliberate: a missing alias is safer than a wrong one. Here `Luminous Moth` (an
  alias of G0129, Mustang Panda) is refused while an object `LuminousMoth`
  (G1014) is in the bundle; the gazetteer gives G0129 no `LuminousMoth`, so the
  collision runs one way;
- the gazetteer policy allows it: a CONTEXT form is never an alias, a CASE
  form only with an initial capital;
- the report writes it as a whole word, outside any token containing `://`,
  and not as part of a longer name of another object (`Cozy Bear Loader`);
  a later valid occurrence counts;
- it is in NFKC form (a look-alike such as the Kelvin sign is refused) and
  not an ATT&CK identifier (`G0016`) or a rejected or held entity name.

Only ATT&CK spellings of the object's own identifier are candidates. A
sentence such as `X (aka Y)` publishes nothing: the report cannot impose an
alias. OpenCTI matches objects on import by name and alias, so a wrong alias
could rename an existing object, which is why only ATT&CK spellings are accepted
(measured on a throwaway instance, see `docs/eval/object-aliases-975.md`).

A spelling that a baseline object carries as its name or an alias is refused as
an alias of a generated object (`other_object_name`). Conversely, an object
generated under a name which a baseline object carries as name or alias merges
into that baseline object. The baseline objects keep their aliases as received.
An object holds at most 16 aliases.

A spelling the report writes has a sentence in the ledger, even when a shipping
row also carries it; a spelling that only a shipping row carries has none. The
sentence is the window of at most 300 characters on each side of the spelling,
marked `...` where it is cut.

The pipeline run and the finalize name the spellings that do not ship, and such a
name keeps no alias: a row the mode leaves out is refused with its reason
(`rejected_by_analyst` when the analyst rejected it, `held_for_review` when it is
held, `not_reviewed` when it is pending in `reviewed_only`); a name held by the
type verification of a run is `held_for_review`; an active deny row is `denied`,
whether the LLM returned the name or only the text holds it. A name carried by
several rows keeps the first reason in that order. A name that a shipping row
carries as well is refused too: the shipping row still ships. Deny rows match the
name whatever their type, since an alias is a name: a deny row for a malware also
refuses the same spelling as an actor's alias, which only refuses. Only callers
outside those two paths pass no names: then a spelling that no shipping row
carries is refused as `not_checked`.

To keep a name out of the aliases, reject its row or add a deny row. A deleted
row, or a row merged into another, leaves no decision against its name: if the
report writes it, it can ship as an alias. The deny list is re-read at the
start of every run and every finalize (once per bundle), so rows activated by
another process while the API runs are used by the next bundle, without a
restart.

The mapping ledger records each spelling considered in `object_aliases`:
`attack_text` (written in the report) or `attack_row` (carried by a row), its
sentence when there is one, and the outcome or refusal reason. The reasons are
`ambiguous_attack_name`, `other_object_name`, `part_of_other_name`, `in_url`,
`not_nfkc`, `invisible_characters`, `generic_or_short`, `attack_identifier`,
`rejected_by_analyst`, `denied`, `held_for_review`, `not_reviewed`, `not_checked`
and `alias_limit`.

## Governed object properties, each value with its citation (#975 lot 2, ADR-0139)

Beyond `name` and `aliases`, Stage 4 writes the STIX 2.1 properties the report
itself states (`pipeline/object_properties.py`): `malware_types`,
`capabilities`, `implementation_languages`, `architecture_execution_envs` and
`is_family` on a `malware`; `threat_actor_types`, `primary_motivation`,
`secondary_motivations`, `sophistication`, `resource_level`, `roles` and
`goals` on a `threat-actor`/`intrusion-set`; `tool_types` on a `tool`;
`indicator_types` and `kill_chain_phases` on an `indicator`.

The common rule: **a value is written only when the report gives it, with the
sentence that says it, and only in the STIX 2.1 open vocabulary** (the
`stix2.v21.vocab` lists plus the producer extensions ADR-0139 records:
`financial-gain`/`espionage` for motivations, `rust` for implementation
languages; `apply_to_object` refuses any value outside the property's
vocabulary whatever the source). "Non précisé" writes nothing.
Every written value carries its citation in two places: on the object as
`x_ctiparsor_citations = {property: {value: sentence}}` (a custom property —
OpenCTI drops every `x_` on import, the citation stays in the bundle file and
the ledger), and in the mapping ledger as `objects[<id>].properties`. A test
(`tests/test_issue_975.py::test_no_governed_value_without_a_citation_located_in_the_report`)
walks every built bundle and asserts no governed value lacks a citation located
in the report text.

Values come from two sources, in confidence order: a deterministic lexicon
matched on the object's mention sentences only, then one closed question per
entity (`build_stix_bundle(object_property_infer=...)`, injected like Stage
4c's inferer, `None` by default so the mapping stays network-free) whose answer
is constrained by an enumerated JSON schema (`models/schemas.py`, the #955
mechanism). A question answer whose citation does not locate verbatim in the
report is dropped and counted in `llm_stats`
(`object_property_citation_unlocatable`), an out-of-vocabulary value likewise
(`object_property_value_out_of_vocab`), and every extra field the model returns
is counted, not dropped (`object_property_ignored_field.<name>`).

`is_family` is required by STIX 2.1 on every `malware`, so it defaults to
`true`; it becomes `false` only on a cited sentence ("a precise sample of X",
"this variant", …). `indicator_types` is no longer hardcoded to
`malicious-activity`: the observable's role (#958) maps `malicious` to it with
the role's sentence as citation, and an Indicator with no citable value ships
without the property. `kill_chain_phases` is set when a mention sentence of the
indicator names an ATT&CK phase, cited under `kill_chain_phases:mitre-attack/<phase>`.

**Every one of these properties is off by default, except `is_family`** (`true`, which STIX 2.1 requires): a property is
written only once its precision was measured and published, and none was yet (#975).
`OBJECT_PROPERTY_<NAME>=true` (e.g. `OBJECT_PROPERTY_MALWARE_TYPES=true`) writes one anyway, as described above.
`OBJECT_PROPERTIES=false` disables the pass, whatever the other settings say. The record of a run lists the properties
it wrote.
Measurement (needs-eval): once the annotated sample of #933 exists, per property
`pipeline/object_properties.precision_report(extracted, gold)` gives
justes/fausses/absentes and the precision; the threshold is fixed in advance at
`PRECISION_MIN = 0.80`, and `MEASURED_PRECISION` lists the properties that reach it. Until the
#933 data lands, the executable measurement is the inline annotated sample of
`tests/test_issue_975.py`:

    SKIP_HEAVY_MODELS=1 pytest -q tests/test_issue_975.py -k precision

In the review UI, the focused entity's properties are shown with their
citations and its aliases (`frontend/src/pages/Review.tsx`, panel
`entity-stix-properties`, read from the bundle ledger); rejecting the entity's
row removes the object and its properties from the next bundle.

## Context in descriptions (ADR-0093)

OpenCTI shows a STIX `description` as GitHub-flavoured Markdown, so the
descriptions Stage 4 writes are Markdown. The code is in
`pipeline/edge_justification.py` (relationships), `pipeline/report_markdown.py`
(the Report), `pipeline/object_mentions.py` (named objects) and
`pipeline/markdown_text.py` (escaping).

- **Relationships.** A title (the source and target names in bold, the verb in
  code; no ids, since relationship ids are random), a `**Claim:**` line when the
  report denies the link, gives it as probable or as a hypothesis, places it in the
  past or attributes it to a third party (OpenCTI drops the `x_assertion_*`
  properties at import, #954), the sentence the report
  quotes as a blockquote when it states the link, a `**Why:**` sentence that
  depends on how CTIParsor built the link, then `**Evidence:**` (the grade) and
  `**Confidence:**` (0–100). A policy rule or a targeted location says that it is
  CTIParsor's model, not a claim of the report.
- **The Report.** `## Source document` (file name, SHA-256, the document's
  publication date and source when it has one, and that the original file is
  attached), `## What CTIParsor extracted` (the count of each object type), and
  `## Document text` (the extracted text, one line at a time, escaped). A
  Markdown source file (`.md`) is made literal too, so its links and images do
  not become live in OpenCTI.
- **Named objects.** A malware, threat actor, intrusion set, campaign, tool,
  infrastructure or attack-pattern without a description of its own gets
  `Mentioned in *<report name>*:` and up to three sentences of the report that
  name it, one of its aliases, or a form ATT&CK knows for it ("Cozy Bear" for
  APT29). A technique is also searched by its bare ATT&CK id ("T1059.001"). A
  name the gazetteer policy reviewed as an ordinary word follows its rule: a
  CONTEXT form ("ping") is not searched, a CASE form ("Silence") needs an
  initial capital. Names under three characters are ignored, and a sentence is
  cut at 400 characters. An object kept from a baseline (ADR-0090) keeps its
  own description.
- **Techniques.** An attack-pattern's `description` always combines the two
  kinds of text a consumer must not confuse (ADR-0107): the report's sentences
  that justify the technique — the quote Stage 3f verified first, then the
  mention sentences above, each a blockquote — followed by the extractor's own
  summary under `**Model summary:**`, marked as the model's, not a claim of the
  report. The summary is escaped, defanged and cut at 400 characters like a
  quote: the model can copy hostile report content into it (raw HTML, a
  `javascript:` link), and the description is rendered as Markdown (security
  review of #976).
- **Escaping.** What GFM would turn into a link is defanged as CTI reports do
  (`hxxp://`, `www[.]`, `a[@]b.c`): a backslash alone does not stop remark-gfm's
  autolinks. Every other Markdown character of the report that would act is
  backslash-escaped, `=` included (OpenCTI highlights `==text==`). Observables
  and indicators keep the live values.
- **Upsert.** OpenCTI replaces a stored description when an import of at least
  the same confidence carries one, so a later report can replace these sentences
  (ADR-0093, Consequences).

## Detection rules embedded in the report itself

CTI reports — especially from Mandiant / Google Threat Intelligence Group —
often publish a literal YARA, Suricata, Snort, or Sigma rule alongside their
write-up, not just a description of the malware. These have nothing to do
with your local rule corpora or the Detections tab's ranking (that's a
separate feature, see [Rule proposals](detection-coverage.md#6-read-the-proposals))
— a rule quoted in the report text is extracted and represented
directly in the exported bundle as its own `indicator` SDO (`pattern_type`
set to the matching format, `pattern` holding the rule text verbatim — STIX
2.1's native mechanism for this, no workaround needed), auto-linked to any
malware or tool already named elsewhere in the report whose name appears in
the rule's own title.

Verified on a real Google TIG report that embeds four YARA rules: all four
came through as indicators, each linking correctly to a malware family the
same report named elsewhere. YARA and Suricata/Snort extraction reuse this
project's own corpus parsers unchanged (`pipeline/detection/yara_atoms.py`,
`suricata_atoms.py`); Sigma needed new logic — a grow-then-shrink YAML
boundary search, since YAML has no delimiter that survives being embedded in
prose the way YARA's braces do — and is fail-closed: a candidate that doesn't
parse as a valid rule yields nothing rather than a guess. Design:
[ADR-0042](adr/0042-embedded-yara-rules-as-indicators.md).

A YARA rule ships only if it compiles, and only when `yara-python` is installed.
OpenCTI refuses a YARA Indicator that `yara.compile()` rejects, and then every
edge to it. Without `yara-python` the rule ships unchecked: the ledger records
`pattern_check: "unverified"`, and OpenCTI may refuse it. Before compiling, Stage 4
repairs two kinds of damage the report's layout causes. It joins back a `meta`
string that a wrapped line cut, and it adds an `import` the report declares
outside the rule. The compile runs with `include` disabled, so the server never
opens a file the report names. A rule that includes a file cannot be checked on
its own, and it is refused. A rule that still does not compile is left out
(`rule_does_not_compile`, or `rule_too_large` for a rule above 65,536
characters), and the Graph page lists it with the compiler's
message ([ADR-0067](adr/0067-quoted-yara-rules-ship-only-if-they-compile.md)).
Sigma, Suricata and Snort rules go through the parsers OpenCTI uses for them,
when those parsers are installed. Without one, the rule ships unchecked, as a
YARA rule does.
A rule typed `snort` by its context but accepted only by Suricata's parser
ships as `suricata`
([ADR-0070](adr/0070-quoted-sigma-suricata-snort-rules-ship-only-if-opencti-parses-them.md)).

## Enriched bundle (ADR-0090)

A job in `enrich` mode is given the analyst's STIX 2.1 bundle with its report
(on by default; `STIX_ENRICHMENT_ENABLED=false` turns it off). Its exported bundle is the
analyst's bundle merged with what CTIParsor extracted, and Stage 4 builds it
after graph completion (Stage 4b). A `full` job's bundle is built as before.
Design: [ADR-0090](adr/0090-enriching-an-existing-stix-bundle.md).

### What ships

- **Baseline objects, as received.** Every baseline object the bundle keeps is
  written as it was received, with its own `created_by_ref` and
  `object_marking_refs`. CTIParsor adds neither its TLP/PAP marking nor its
  author to them. They are written from their parsed JSON, not through a stix2
  round trip, which alters foreign objects (invariant I2). The ledger gives each
  one the origin `baseline`, with status `matched` when the document states it
  and `only` when it does not.
- **CTIParsor objects that match a baseline object are not shipped.** The
  baseline object stands in for them, and every reference to them is rewritten.
  A CTIParsor object with the same id as a baseline object is that baseline
  object. The mapping ledger records the replacement with reason `baseline_match`.
  An entity or relationship the alias merge had already merged keeps that merge
  in `merged_via` (issue #416).
- **Files known by their name only.** A CTIParsor `file` with no hash of its own
  is merged into the baseline's file when exactly one baseline file carries
  that name, and is then not shipped. When two baseline files carry the name,
  nothing merges and the CTIParsor file ships as its own object beside them. A
  name that only a name-only Indicator carries (no file object) merges nothing.
  A file with a hash of its own is never merged on its name. Before this rule
  (ADR-0090 lot 7) a name-only file never merged.
- **Indicators and objects matched by content.** A CTIParsor name-only Indicator
  `[file:name = …]` is not shipped when the baseline's file of that name has a
  kept Indicator stating the same name and no hash; that one stands in for it.
  A CTIParsor course of action with the same name (case and spacing folded), or a
  detection-rule Indicator (a `pattern_type` other than `stix`) with the same
  pattern text (whitespace folded), is not shipped when exactly one kept baseline
  object has that content. With two such baseline objects, nothing merges and the CTIParsor object ships beside them.
- **Relationships.** A CTIParsor relationship that becomes a self-loop, or that
  repeats a baseline relationship's source, verb and target, is dropped. The
  mapping ledger records it under `removed`, kind `relationship`, as
  `self_loop_after_baseline_merge` or `duplicate_after_baseline_merge`; the
  `replaced_by` of a duplicate names the edge kept. In the ledger, a removed
  relationship's `source_ref` and `target_ref` follow each end onto the object
  that replaced it (issue #416).
- **Rejected objects.** A baseline object is left out when every row the analyst
  linked to it is rejected; a pending row keeps it. Whatever references it leaves
  too. Each one is recorded in the mapping ledger as `removed`, kind `baseline`: the
  object with reason `baseline_rejected`, and what references it with
  `baseline_refs_closure:<id>`, where `<id>` is the excluded or already dropped
  object it references.
- **CTIParsor copy of a rejected object.** A CTIParsor object whose id the analyst
  rejected, with no kept baseline object of its value to take its place, is not
  shipped, and neither are the relationships that name it (reason
  `baseline_rejected`, issue #414). A CTIParsor copy of a kept baseline object of the
  same value merges onto that object instead.
- **Report.** With a chosen Report in the baseline, CTIParsor re-issues that one
  (below) and builds no Report of its own, with two exceptions. If the analyst
  rejected the chosen Report, it is not re-issued, and CTIParsor builds its own
  Report instead. If the re-issue would list no reference (none of its references
  ships and the document adds none), it is not re-issued, and the ledger records
  `baseline_report_empty`. In either case CTIParsor builds its own Report only when
  the document states at least one object of the enriched bundle, since a STIX
  Report needs one reference. Without a chosen Report, CTIParsor
  builds its own Report, with `x_ctiparsor_enrichment` recording the baseline's
  `baseline_sha256`, its bundle id, the build time, the counts and the synthesis
  statistics.
- **Scope.** A relationship between two objects in scope is in scope even when
  the Report does not list it. A CTIParsor bundle given back as its own baseline
  therefore round-trips with the same ids.

### What the intake leaves out

Before the merge, the intake excludes baseline objects
([ADR-0090](adr/0090-enriching-an-existing-stix-bundle.md), D3). Each exclusion
has one reason:

- `baseline_invalid`: the `id` or `type` is missing or malformed, or the object
  fails the STIX 2.1 parser or schema checks. An Indicator whose pattern is too
  complex to read is refused too.
- `baseline_older_version`: the id has a copy with a later `modified` in the
  bundle, and the older copy is excluded.
- `baseline_rule_refused`: a YARA, Sigma, Suricata or Snort Indicator that its
  checker refuses. A rule whose checker is not installed is kept, with a warning.
- `rule_too_large`: a YARA Indicator above 65,536 characters, which is not compiled.
- `baseline_id_collision`: an object takes the id of CTIParsor's author identity
  (with another name or identity class) or of its TLP or PAP marking (with
  another level).
- `baseline_refs_closure`: an object references an excluded object, directly or
  through another object excluded this way.

When the bundle has a chosen Report, only that Report, the objects it references
and the relationships between them are imported. The other objects are counted,
not listed. A bundle with no Report keeps every object in scope.

### The re-issued Report (upsert)

The chosen Report keeps its `id`, so OpenCTI's import updates the Report it
already holds instead of adding a second one. Only these properties change:

- **`object_refs`**: the references to baseline objects that ship, in their
  order, then what CTIParsor adds and the document states: its new objects and
  relationships, and the baseline objects and relationships the Report does not
  list that the document states (#413). An ATT&CK or composed edge is not stated, and is not
  added. A reference to an
  object that does not ship is not carried into this list; the mapping ledger's
  entry for the Report lists it under `removed_refs`.
- **`modified`**: the build time, to the millisecond. When the Report's own
  `modified` is not earlier than the build time, it is that value + 1 ms, since
  OpenCTI discards an update that is not newer than the stored object.
- **`external_references`**: the Report's own, plus CTIParsor's
  `original_document` reference (file name and SHA-256 of the uploaded file),
  added once.
- **`x_ctiparsor_enrichment`**: as described above.
- **`x_opencti_files`**: the source file, as an entry with `no_trigger_import:
  true` (ADR-0093), so OpenCTI attaches it to the Report on import. It is added
  unless the Report as received already holds a file of the same name, and its
  other entries are kept. This is an addition to the list ADR-0090 §6 gives.

`id`, `created`, `created_by_ref`, `confidence`, `name`, `description`, `published`
and the markings are the Report as received. The `description` is the baseline's,
not CTIParsor's Source document block (ADR-0093).

The ledger records the re-issue with origin `baseline_report_upsert`, with
`added_refs` (a count) and `removed_refs`.

### Confidence and the OpenCTI importer

CTIParsor does not change the Report's `confidence`. OpenCTI adds the upsert's
missing references only when the applied confidence, the import's confidence
capped by the importing user's maximum, is at least the stored object's
confidence (ADR-0090 §6, from OpenCTI's source). The importing user's ceiling
must therefore be at least the Report's confidence. Below it, the additions are
ignored and no error is raised.

Checked on a running OpenCTI (ADR-0090, check A4, lot 7): OpenCTI
**7.260930.0**, in a throwaway instance (`docker/opencti-test/`), **12 of 12
expectations hold** (the final run, with the final code, on a fresh instance).

- The analyst's bundle, then the enriched one, import as admin with nothing
  refused. The Report keeps the baseline's id: one Report, holding its 16
  references, each baseline object
  present once, and all 23 objects of the bundle present.
- The enriched bundle imports as a user whose maximum confidence is 50, below
  the Report's 85, with no error. The additions are not made: the Report keeps
  its 9 original references.
- The rejected bundle (WellMess removed) imports as admin with nothing refused,
  and the Report still references WellMess: OpenCTI never removes a reference
  on an upsert.

A non-admin importer needs, besides knowledge create and update:

- `SETTINGS_SETMARKINGS`: without it, every object carrying a marking is refused
  (FORBIDDEN_ACCESS, then MISSING_REFERENCE_ERROR);
- `KNOWLEDGE_KNUPLOAD`: the source document artifact;
- `SETTINGS_SETKILLCHAINPHASES`: attack patterns with kill chain phases;
- a maximum confidence at least the Report's confidence.

OpenCTI gives some objects its own `standard_id` (an intrusion set's, from its
name) and keeps the bundle's id in `x_opencti_stix_ids`, so an id in the bundle
and the same object's id in OpenCTI can differ. The relationship ids are drawn at random
when a job is first built; a rebuild keeps them from the stored bundle (#1848). The
attack-pattern ids of techniques the analyst annotated by hand (those no LLM TTP
already built) are still drawn at random and change between two builds of one job.
OpenCTI attached the new ids to the existing objects as aliases, with no duplicate. Every other attack-pattern id is
computed: the ATT&CK id when there is one (a CAPEC id does not count), else the
name.

### What a relationship's `confidence` means (ADR-0134, #934)

The `confidence` of a `relationship` is the **score of whatever produced the edge**, not a calibrated
probability that the link is true. Measured curves, with denominators and ECE, are published in
[docs/eval/confidence-calibration-2026-12-17.md](eval/confidence-calibration-2026-12-17.md) and reproducible
from an existing run with `python -m evaluation calibration`. On the in-house jeu the 90-100 tranche of
relations measures a precision of 0.347 (268 found, 93 correct); the auto-accept tier at 0.90 measures
0.40-0.45 there, 0.53 on AnnoCTR dev — never 0.90. No precision threshold is promised for any score
(ADR-0094).

What the score does decide:

- a relation the report **states in a quoted sentence** (`x_evidence_text` present, `stated`) keeps the
  LLM's own score, which may reach 1.0 — measured over-confident (0.32 in the 90-100 tranche);
- every **inferred** edge — Stage 4b (`attack-reference`, `transitive`, `long-distance`) or a
  detection-rule title — is capped at 0.89, just below the review UI's auto-accept tier
  (`AUTO_ACCEPT_LEVEL`, `pipeline/decisions.py`); a policy pin or a co-mention `targets` product
  ships no confidence at all and an indicator association ships 0.8, so none of them reaches the
  tier either. Neither the auto-accept nor an OpenCTI rewrite decision therefore treats an inferred
  edge as near-certain (`MODE_CONFIDENCE_CAP` in `pipeline/calibration.py`, ADR-0134).

### What an SDO's `confidence` means (ADR-0144, #1149)

Every SDO the export builds from a review row — actor, malware, tool, location,
identity, campaign, infrastructure, incident, attack-pattern, vulnerability —
carries a `confidence` (0-100), stamped at export time
(`pipeline/bundle_export.py`), computed from the row alone:

- a row an analyst accepted on its own ships at **95**;
- else the row's `source`: a deterministic ATT&CK dictionary (`gazetteer`,
  `cyner`) starts at **80**, the LLM at **50** (**30** when the name has no
  mention in the report text, #966), any other or unknown source fails closed at
  **40**;
- **+5 per mention** of the value in the report's original text, capped per
  source at **89 / 69 / 59** — every non-human cap below the auto-accept tier
  of 0.90, the same policy as ADR-0134's edge caps.

Like a relation's score, it is a **policy value, not a measured probability**
(#934). What it decides in OpenCTI: an import rewrites a stored object only when
the applied confidence — min(the import's confidence, the importing user's
maximum) — is at least the stored object's (ADR-0090 §6). Measured on OpenCTI
7.261215.0: an SDO imported **without** `confidence` by an admin (maximum 100)
renames, re-describes and re-aliases an object curated at 90; the same import
with `confidence: 10` changes nothing. With the stamp, a less sure bundle can
no longer rewrite a better curated object. That includes its markings: when
the stored object is surer, the TLP and PAP of the bundle are not added to it
(seen on 7.261215.0 and 7.261224.0). Objects kept from a baseline in
enrich mode ship **as received** — their `confidence` is never touched
(ADR-0090 I2); SROs keep Stage 4's own score and SCOs carry none.

### A rejection in OpenCTI

Rejecting a baseline object removes it from CTIParsor's bundle and from the
Report's `object_refs` in that bundle. OpenCTI never removes a reference on an
upsert outside a full synchronisation, so a Report OpenCTI already holds keeps
the reference to the rejected object. Removing it takes an explicit call to
OpenCTI's API, which CTIParsor does not make.

## Where each property of the Report comes from

The Report is the one object every other object of the bundle is listed in. Where each of its properties
comes from, as the code sets it (Stage 4 unless stated):

| Property | Comes from |
|---|---|
| `name` | the file name without its extension, with each character other than a letter, digit, `_` or `-` replaced by `_` |
| `published` | the source date of the document (`x_source_published`), at midnight UTC, when it is usable; otherwise the build time (ADR-0120) |
| `created`, `modified` | the build time, one clock reading per build |
| `report_types` | always `["threat-report"]` |
| `description` | `report_description`: a "Source document" block (file name, SHA-256, publication date, whether the file is attached), the count of each object type, then the text as it was read (ADR-0093) |
| `external_references` | first `original_document` (file name and SHA-256), when the file name is known; then the source's publisher (`source_name` is the publisher), or `source_page` with the address alone, from the captured page or the analyst (#978) |
| `x_opencti_files` | the source file itself, base64, when its bytes are known; OpenCTI attaches it on import |
| `x_opencti_reliability` | the reliability the analyst chose, as OpenCTI's label, for example `B - Usually reliable` (#978); absent when none was chosen |
| `confidence` | not set by CTIParsor; a re-issued baseline Report keeps the one it had (ADR-0090) |
| `object_refs` | the objects the document states, and the baseline objects kept for the Report |
| `object_marking_refs` | the TLP and PAP markings of the job, on every object |
| `created_by_ref` | the CTIParsor identity, on every SDO and SRO |
| `x_source_published` | the document's date and where it came from (`value`, `source`, `detail`); never a file-metadata date |
| `x_synthesis_stats` | the counters of the pin pass and of Stage 4b |
| `x_ctiparsor_enrichment` | a Report CTIParsor builds in enrichment mode (ADR-0090); a re-issued Report has its own |
| `x_ctiparsor_export_mode`, `x_ctiparsor_review_summary`, `x_ctiparsor_validation` | stamped when the bundle is built for export: the mode, the rows per review state, Stage 5's verdict |

A source the page or the analyst did not state is not written: no publisher is guessed from a host name or a
title. A re-issued baseline Report (ADR-0090) keeps its own `external_references` and reliability; the source
of the job is not added to it.

## Ids and dates across rebuilds (#1848)

A rebuild of a job keeps what did not change from the bundle stored for it (ADR-0066, amended
2027-01-02). The relationships and the Report keep their ids, and each object keeps its `created`.
A Report's `published` and an Indicator's `valid_from` keep the stored value when both builds
took it from the build time. An object keeps its `modified` when it says the same. An object that
left the stored bundle and comes back gets a new id.

## What the mapping ledger records

The mapping ledger ([ADR-0061](adr/0061-bundle-view-and-mapping-ledger.md))
records what Stage 4 did with each input, and why. The reasons below are the
ones it gives for what is left out or refused. The enrich-mode reasons are
listed under [What ships](#what-ships).

- **`not_a_uri`** (entity, dropped). A URL that is not a valid URI yields no
  observable and no Indicator. The check is the `uri` format of RFC 3986, which
  needs `rfc3986-validator` installed: without it, every value passes.
- **`outranked_type`** (entity, dropped). When several sources type one name as
  malware, threat actor, tool or campaign, the name keeps the type of its
  best-ranked source. The other types are dropped before Stage 4 (including those
  Stage 2 already resolved away, #397; not for a job run before migration 15), with
  `sources`, `kept_types` and `kept_sources`
  ([ADR-0092](adr/0092-one-type-per-name-before-stage-4-by-source-rank.md)).
  Best rank first: `analyst`, `manual` and `baseline_stix`; then `ioc` and
  `gazetteer`; then `semantic` and `llm`; then `cyner` and `gliner`; then
  `spacy` and `alias_list`. Any other source ranks last. A campaign ranks after
  every source except the analyst's. Equal ranks all stay.
- **`ambiguous_name`** (relationship, dropped). When an end names objects of
  several types, the row's verb picks the pair
  ([ADR-0091](adr/0091-a-name-that-denotes-several-objects-resolves-by-the-verb.md)).
  If no pair, or more than one pair, fits the verb, the row does not ship. The
  ledger row carries `source_candidates` and `target_candidates`, the candidate
  ids.
- **IoC association** (a dropped `indicator` entry, `input` `ioc_association`).
  An association that cannot become an `indicates` edge is recorded, with one of
  these reasons:
  - `ioc_not_in_bundle`: the value is no observable, and it names no object in
    the bundle;
  - `malware_not_in_bundle`: no object of the malware's name is in the bundle;
  - `no_pattern`: the value names an object that is not an observable, or no
    pattern can be built on it;
  - `ambiguous_name`: the malware's name denotes several objects, and not
    exactly one of them can be indicated by an Indicator.

  An IoC with an observable and a pattern keeps its Indicator, unless it is
  benign. Only the `indicates` edge is missing.
- **`held_for_review`** on a relationship (`outcome` `dropped`). It would ship as a `related-to` that nobody decided
  ([ADR-0146](adr/0146-retain-llm-related-to.md)): `detail` says whether the model asked for it, wrote a verb STIX does
  not have, or a verb STIX does not list for these two types. It waits in Review. An analyst's acceptance, a pinned rule
  or the analyst's own bundle ships it. A `related-to` the long-distance step proposes is listed under `refused` with
  the reason `generic_link`.
- **`refused`** (top-level key). A relationship that an analyst rejected
  (`rejected_by_analyst`), or that is held for review (`held_for_review`,
  [ADR-0082](adr/0082-what-the-model-could-not-decide-waits-for-an-analyst.md)),
  is not built back by any builder: not the IoC association's `indicates` edge
  (origin `ioc_association`), not the targets product (`targeted_location`), not
  a pinned rule (`policy_pin`), and not graph completion (`completion_transitive`,
  `completion_reference`, `completion_long_distance`). Each refused triple is
  listed once, with its `origin` and `reason`. The reverse of a `related-to` or
  `duplicate-of` triple is refused too. The key is absent when nothing is
  refused ([ADR-0013](adr/0013-graph-completion.md), amendment of 2026-10-26).
  The targets product is built only when the report names one threat actor,
  counted after the alias merge of graph completion; with two or more, no product edge is built and each pair is listed here with
  `origin` `targeted_location` and `reason` `ambiguous_actor`. A `targets` row
  the report states ships whatever the number of actors; a pair whose edge
  the bundle has (a row, a pinned rule, graph completion) is not listed.

## Export modes, and the verdict in the bundle (ADR-0111, #929/#930)

The export (finalize and download) stamps the serialized bundle — Stage 4's own
output is unchanged, so `contract/stix.json` does not move:

- `x_ctiparsor_review_status` on every object built from a review row
  (`human` / `automatic` / `unreviewed`, per the row's `accepted` +
  `decision_origin`);
- on the Report, `x_ctiparsor_export_mode`, `x_ctiparsor_review_summary` and
  `x_ctiparsor_validation`.

**Two export modes** (`pipeline/decisions.py`, one predicate family — no reader
duplicates the SQL):

| mode | ships | predicate |
|---|---|---|
| `all` (default) | accepted rows, and pending rows not held back | `SHIPS` |
| `reviewed_only` | only rows with a recorded positive decision (`accepted = 1`) | `REVIEWED_ONLY` |

The installation default is `EXPORT_MODE` (`all` — the historical behaviour,
`.env.example` section 8). A report overrides it with
`POST /api/jobs/{id}/finalize?mode=reviewed_only` (persisted in the build
record), and either export is downloadable per report with
`GET /api/jobs/{id}/bundle?mode=…` — built on demand from the current rows,
never stored, answered with the `X-Export-Mode` header.

In `reviewed_only` the unreviewed rows are filtered **before** Stage 4: a
relationship whose end is not reviewed is not built and its triple is refused
to every completion engine (ledger reason `not_reviewed`, beside
`rejected_by_analyst` / `held_for_review`); an Indicator is built only from a
shipped observable, so one whose observable is not reviewed never exists; and
a final sweep drops anything that would still reference a missing id (ledger
reason `dangling_ref`), so the bundle has **no dangling reference** — no
relationship with a missing end, no `object_refs` entry outside the bundle.
Every row the mode left out is a `dropped` ledger entry with its reason. The
ledger of the on-demand export is served by
`GET /api/jobs/{id}/bundle/ledger?mode=…`.

**The verdict travels with the file** (option A): the Report carries
`x_ctiparsor_validation` — Stage 5's verdict for that very bundle — and the
HTTP behaviour is unchanged (`X-Bundle-Validation` header, 409 on `invalid`;
an `invalid` bundle is written with its `_invalid` suffix, stamped `invalid`,
never served). Stage 5 judges the bundle before the property is stamped; an
`x_` property cannot change a schema verdict (STIX 2.1 allows custom
properties). A stored bundle from before ADR-0111 is stamped on the fly at
download with the stored verdict, or `unknown`. Option B (409 on
`unverified`/`unknown` without an explicit parameter) is reserved for a major
version (docs/support-policy.md). `/metrics` counts stored bundles per verdict
in `ctiparsor_bundles{validation=…}`.

Objects kept from a baseline ship as received (ADR-0090, invariant I2) and are
not stamped; edges synthesized by Stage 4b/4c or a pinned rule are not review
rows — their provenance stays `x_inference_rule` / `x_policy_rule`.

**Limit of the self-describing file:** in a `reviewed_only` export where no row
is reviewed (a 100 % pending job), Stage 4 emits no Report — the vendored OASIS
STIX 2.1 schemas require a non-empty `object_refs` on a Report (key absent or
empty ⇒ `invalid`), and the bundle-level provenance (author identity,
markings) stays out of `object_refs` by design (audit B 8.4.2), so there is
nothing valid to reference. The downloaded file then carries no
`x_ctiparsor_*` property; only the `X-Export-Mode` / `X-Bundle-Validation`
headers say the mode and the verdict (ADR-0111, consequences).

### Navigator layer

Review → **Navigator layer** downloads a JSON layer for Enterprise, Mobile or ICS.
The [Navigator route](api.md) uses the same stored or on-demand bundle as the STIX download.
An attack-pattern's `x_mitre_domains` identifies its matrices; when the field is
absent, empty, or not a list, the layer uses the kill chain names in
`kill_chain_phases`. Each valid tactic in the
selected matrix gets a separate entry. Unknown tactic phases are counted in the
description. A technique with no valid tactic is left out and counted as skipped:
Navigator would show an entry without a tactic under every tactic. An
unscored parent is added, under the sub-technique's tactics, to expand it, only if
the parent's ID exists in the selected matrix's ATT&CK index.

Score `1` means the technique ships. Green is analyst reviewed, blue automatically
reviewed, and amber unreviewed (including objects with no recorded review status).
The technique's description is exported as a comment of at most 500 characters.
When patterns share a technique and tactic, one entry keeps the comment and
colour of the strongest review (analyst reviewed, then automatically reviewed,
then unreviewed). Its metadata lists up to 10 distinct contributing STIX IDs in
sorted order, only IDs of the form `attack-pattern--<UUID>`. `Other STIX IDs`
counts any additional distinct IDs, including malformed ones. A pattern's ATT&CK
ID is the `external_id` of an `external_references` entry whose `source_name`
names a shipped matrix — `mitre-attack`, `mitre-mobile-attack` or
`mitre-ics-attack`, as MITRE's own Enterprise, Mobile and ICS bundles write it —
and whose ID matches `T####` or `T####.###`. Patterns with no known domain, no
such ATT&CK ID, or conflicting ATT&CK IDs are omitted and
counted in `X-Navigator-Skipped` and the layer description. A pattern in the selected
domain whose ID is absent from that domain's index is counted under
`technique not in the ATT&CK index`, and one that names none of its tactics under
`no valid tactic for this domain`. Techniques in other matrices are left out.
`X-Navigator-Techniques` counts scored entries.

The UTF-8 JSON file targets Navigator 5.3.2 and layer format 4.5.
`versions.attack` is the major version of the stored bundle's recorded ATT&CK
release or, for an on-demand export, the application's current ATT&CK release.
The corresponding track's index validates tactics and determines which parents
can be expanded. If the recorded release is unknown or its track is not shipped,
a stored export uses the running index and warns with `attack-index-mismatch`.
If the release is missing or non-numeric, `versions.attack` is omitted and the
route warns with `attack-release-unknown`. `X-Navigator-Warning` lists applicable
warnings separated by commas.

If the selected index supplies no tactics for the requested domain, the route
returns 503 (`ATT&CK index unavailable`). An available matrix with no techniques
in the bundle still returns an empty layer; Review downloads it and shows a notice.

### Bundle consistency checks (#963)

The graph's **Consistency** panel shows the checks of the stored bundle.
The checks are informative and do not change Stage 5's verdict or the bundle.

| Rule | Finding | Severity |
|---|---|---|
| L01 | Dangling STIX references in the checked fields; standard TLP markings are exempt | Warning |
| L02 | Distinct **named SDOs** (malware, threat-actor, tool, intrusion-set, campaign, identity…) with the same type and full name after case folding and whitespace normalization; named SCOs (e.g. two `file` objects with the same `name` but different hashes) are not duplicates | Warning |
| L03 | Same normalized name across types | Info for malware/tool, warning for other pairs |
| L04 | Relationship verb changed to `related-to` in the mapping ledger | Info |
| L05 | Duplicate or reverse-direction relationships with the same verb | Warning for duplicates, info for reverse direction |
| L06 | `pattern_type: stix` indicator without a `based-on` edge to an observable, unreferenced observable, or domain object without a relationship (excluding report, identity and STIX metadata) | Info |
| L07 | End date before start date, or indicator validity ending at its start | Warning |
| L08 | Relationship with neither an evidence label nor a known inference origin in the ledger, excluding relationships received in the baseline | Info |
| L09 | `attack-pattern` without `kill_chain_phases`, with the reason the ledger gives (#976), excluding those received in the baseline | Info |

A bundle without a readable `objects` array has a `bundle_error` and no rules
are evaluated. For a readable array, malformed entries and unparseable dates
have separate counters. L07 compares only STIX 2.1 timestamps of the form
`YYYY-MM-DDTHH:MM:SS[.fraction]Z`; numeric timezone offsets are unparseable.
For versions sharing a STIX ID, the last usable entry in `objects` order
supplies the fields checked by lint, matching the graph's ID lookup. The API
returns up to 100 findings per rule with exact counts and flags for truncated
lists. A finding's object ID longer than 256 characters is cut to its first
256 characters and returned with the number of characters removed.

L04 and L08 are not evaluated if the ledger is absent, its JSON cannot be
decoded, or its checked fields are malformed. Lint requires the current integer
`version` (no booleans), an `objects` map whose entries have nonempty string
`origin` values, and a `relationships` list. Each relationship row must have a
`changes` list and may have a string or null `stix_id`. Each change must have a
nonempty string `kind`; verb changes also require string `from`, `to`, and
`reason` values. L09 reads `no_tactic` in the entries of `objects`; without a readable ledger it still lists the
techniques, and says that no reason is given. Other ledger fields are not checked. L04 only sees Stage 4
verb changes recorded in the ledger; downgrades inside `_add_relationship` are
not recorded.
