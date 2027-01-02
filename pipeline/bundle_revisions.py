"""Bundle staleness: which pipeline fixes a stored bundle predates.

BUNDLE_AFFECTING lists the commits that changed what Stages 1 to 5 output, with
the scope of each fix (ADR-0086).  git_rev_of() reads the revision a run was
built at, is_ancestor() and resolve_commit() ask git about it, and stale_entries()
and audit_staleness() compare those revisions with the list.
"""

# pipeline/bundle_revisions.py
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # the job-store connection type (ADR-0045); annotation only
    from api.db_backend import DBConnection

#: Revisions after which Stage 4/5 can emit different objects for the same input.
#:
#: A bundle built at a revision that is an ANCESTOR of one of these entries was
#: built by a pipeline that lacked the fix, and is stale with respect to it.
#:
#: Append one entry per output-affecting fix (CONTRIBUTING.md carries the rule).
#: Do NOT add commits that only touch the frontend, tests, docs or tooling:
#: comparing against HEAD instead was rejected in ADR-0035 precisely because it
#: marks every commit as invalidating and so never returns to green.
#:
#: The fourth field is the fix's scope, which decides whose revision is judged
#: (ADR-0086).  "mapping": the fix changes Stages 4/5 only, so a finalize at a
#: revision that has it rebuilds the bundle with it; the revision that built
#: the stored bundle counts, not the run's.  "extraction": the fix changes
#: Stages 1-3, maybe 4 too; a finalize rereads the rows a run wrote and cannot
#: add what the run never extracted, so both the run's revision and the
#: build's must have it, and only a new run clears it.  When in doubt, pick
#: "extraction": it never claims a rebuild fixed what it cannot.
BUNDLE_AFFECTING: tuple[tuple[str, str, str, str], ...] = (
    ("31d6a17e", "2026-12-19",
     "Rejecting a baseline observable now also drops every object referencing it through any _ref/_refs field "
     "(e.g. a network-traffic whose dst_ref points at the rejected IP), and lint L01 checks SCO ref fields "
     "(src_ref, dst_ref, resolves_to_refs, …) so no dangling ref ships in a validated bundle (#1258)",
     "mapping"),
    ("eaee534", "2026-08-28",
     "Stage 4 no longer emits a relationship whose endpoints resolve to the same object",
     "mapping"),
    ("3a25f45", "2026-09-29",
     "Relationship dates keep their precision: month/year dates move from start_time/stop_time "
     "to x_temporal_assertions (ADR-0063)",
     "extraction"),
    ("51539c2", "2026-10-18",
     "A CyNER threat actor written as ordinary language is dropped, and a spaCy location must be "
     "able to be a place name: \"the United States\" now ships as United States (ADR-0088)",
     "extraction"),
    ("f64452d", "2026-10-18",
     "Under RE2 a no-break or thin space is whitespace too: ASNs, spaced defangs, Windows paths, alias "
     "lists, list items, Stage 3f quotes, YARA imports and Sigma rule boundaries next to one (ADR-0049)",
     "extraction"),
    ("8c61bd9", "2026-10-18",
     "RE2 and re read \\d, \\w and \\b alike: no address, ASN, Windows path or port cut out of a word "
     "(o@evil.com out of joão@evil.com); alias names, version filters and YARA rule names read every "
     "script (ADR-0049)",
     "extraction"),
    ("b4ed740", "2026-10-20",
     "A Stage 3f selection answer cut off at the output-token limit keeps its complete, checked "
     "choices instead of sending every candidate of the chunk to review (ADR-0072)",
     "extraction"),
    ("0177c07", "2026-10-24",
     "A quoted YARA rule with an include directive is refused without the server reading the file; "
     "it used to compile when the file existed",
     "mapping"),
    ("ffb84c4", "2026-10-25",
     "A URL that is not a valid URI (a redacted host, a bracket or a space left in it) gets no url "
     "observable and no Indicator; it used to make the bundle fail Stage 5",
     "mapping"),
    ("2e6502a", "2026-10-26",
     "Code audit fixes: a malformed LLM item drops that item, not the chunk; registry keys and Unix "
     "paths lose the sentence after them; TTP candidates and selection; an association's Indicator "
     "spells the IoC as the report does; a campaign named like a malware ships; confidence rounds",
     "extraction"),
    ("80b9e84", "2026-10-26",
     "A name typed two ways keeps one object per type; each relationship end resolves to the type its "
     "verb fits, else the row is dropped as ambiguous_name; the actor x target edges leave the actor, "
     "not a malware of the same name",
     "mapping"),
    ("3dd9ee5", "2026-10-26",
     "A name typed as more than one of malware, threat actor, tool and campaign keeps its best-ranked "
     "source's type (analyst, gazetteer, LLM, then CyNER/spaCy; a campaign after all but the analyst's); "
     "the others are dropped as outranked_type",
     "mapping"),
    ("468880d", "2026-10-26",
     "Graph completion no longer adds back a relationship the analyst rejected or one held for review: "
     "not by the transitive step, ATT&CK reference grounding or long distance (ADR-0013, amended)",
     "mapping"),
    ("58c5128", "2026-10-26",
     "The actor x targeted country/sector product and pinned policy rules no longer build a "
     "relationship the analyst rejected or one held for review (ADR-0013, amended)",
     "mapping"),
    ("b4792ae", "2026-10-26",
     "An IoC association no longer builds its Indicator's indicates edge to a malware when the analyst "
     "rejected that relationship or it is held for review; the Indicator still ships (ADR-0013, amended)",
     "mapping"),
    ("c913f51", "2026-10-30",
     "Each relationship's description says why it exists (its quote moves to x_evidence_text); the "
     "Report's description is Markdown and the Report attaches the source file (x_opencti_files); a named "
     "object without a description quotes the report's sentences that name it (ADR-0093)",
     "mapping"),
    ("afd23ce", "2026-11-01",
     "A technique no Stage 3 entry lists (every technique offline) gets OpenCTI's standard id instead "
     "of a random one, and a bare ATT&CK id is named after its technique: T1059.001 no longer renames "
     "the analyst's PowerShell in OpenCTI (ADR-0066)",
     "mapping"),
    ("92aa06b", "2026-11-02",
     "A URL capture runs on its DOM text instead of its PDF archive (ADR-0029); Stage 2 keeps a CVE of "
     "8 to 12 digits and a host name of more than five labels whole, drops a CVE glued to a word, and "
     "refangs me@[.]evil[.]com to me@evil.com",
     "extraction"),
    ("5a0504e", "2026-11-02",
     "Stage 2 extracts a domain on one of IANA's 8 TLDs of more than 12 letters, and a lower-case "
     "ATT&CK id the bundled index holds (t1059.001 becomes T1059.001)",
     "extraction"),
    ("defb855", "2026-11-03",
     "Stage 2 extracts a domain on an IDN TLD written as its A-label whole (test.xn--p1ai, where it "
     "gave test.xn)",
     "extraction"),
    ("d8ff98a", "2026-11-04",
     "Stage 2 refang/URL fixes and gazetteer span/Unicode fixes, and Stage 3b/3c validation fixes, "
     "change which entities, relationships and IoC associations a run extracts",
     "extraction"),
    ("b8e0a38", "2026-11-04",
     "Stage 2b keeps both ATT&CK homonyms of different types on one span in every policy mode, and "
     "Stage 3b keeps relationship endpoints the text carries only defanged or that the NER knows",
     "extraction"),
    ("a2c4f40", "2026-11-05",
     "Stage 2b's regex path checks boundaries on the original text; quotes joined by [...] and quotes "
     "of Markdown-linked text are located (TTP grades); Stage 3e no longer downgrades every relationship "
     "when the second provider fails; relationship descriptions name user-account and network-traffic",
     "extraction"),
    ("ea73a05", "2026-11-05",
     "HTML inline tags no longer split URLs, an oversized paragraph is cut on a space without a "
     "paragraph break in the overlap; Stage 4b keeps the dates of a duplicate edge after an alias "
     "merge; the baseline merge keeps rules whose literals differ only in spaces apart",
     "extraction"),
    ("250261e", "2026-11-05",
     "Finalize no longer brings back an LLM campaign whose row the analyst deleted or renamed",
     "mapping"),
    ("543f449", "2026-11-06",
     "A file and a mutex sharing a name are two SCOs with their own Indicators, and URLs whose paths "
     "differ in case stay two observables (Stage 2 and Stage 4); a deleted LLM technique stays out",
     "extraction"),
    ("b8dd115", "2026-11-07",
     "The gazetteer context policy (apply mode) reads a contracted negation before an alias cue as "
     "a negation, and an apposition whose type noun follows a preposition no longer types the name",
     "extraction"),
    ("36691d0", "2026-11-06",
     "A network-traffic and an IPv4 entity for one host share one ipv4-addr; a flow's Indicator "
     "pattern names its protocol, and observables sharing a pattern share one Indicator",
     "mapping"),
    ("8afe783", "2026-11-07",
     "Batch #376-#470, extraction: Stage 3f preamble/quotes/passages, reasoning prefix, 3d gap "
     "grading, consensus off on none; gazetteer line breaks, URL ends, CASE forms, ids before "
     "alias cues; Enterprise-first technique names; BM25 -ss stemming; GLiNER casing; no-break "
     "spaces in names; lowercase countries; CIRCL misses; figure blocks; 2c corpus cache",
     "extraction"),
    ("4b964df", "2026-11-07",
     "Batch #376-#470, mapping: deny rows on the LLM lists of the CLI bundle; the patched Snort "
     "parser; explicit targets rows; long-distance completion on SDOs only; user-content hosts "
     "get Indicators; the re-issued baseline Report lists stated objects",
     "mapping"),
    ("f5a4b49", "2026-11-07",
     "Quoted YARA rules: comments, section keywords in literals and regexes after matches no "
     "longer cut a rule apart, and a meta string wrapped after a backslash is rejoined without a "
     "space (#425-#427, #435)",
     "mapping"),
    ("471acd5", "2026-11-07",
     "With consensus on, a triplet the second model proposes only as gap keeps its confidence and "
     "evidence label instead of the agreement boost (#399)",
     "extraction"),
    ("351bd4a", "2026-11-07",
     "Baseline merge: a CTIParsor object whose id the analyst excluded is left out with the "
     "relationships naming it, and a kept twin absorbs the copy of an excluded entry (#414); the "
     "techniques a canonical rule inherits are recomputed at every dedup pass (#432)",
     "mapping"),
    ("3e2b444", "2026-11-07",
     "Extraction: FTP URLs keep their path, a quoted URL keeps its trailing punctuation, values "
     "differing by outer spaces are one value, a promoted canonical is stripped, a VLM answer "
     "followed by a note is read, a captured page keeps its inline data: images, and Stage 3f "
     "removes a technique whose quote is not in the report (#493, #496, #497, #507, #508, #509, #511)",
     "extraction"),
    ("3e2b444", "2026-11-07",
     "Mapping: the baseline merge keeps URL path case and compound Indicators apart and re-issues "
     "a baseline edge with what its duplicate adds; long-distance inference drops <think>; sentence "
     "spans index the text exactly; blank YARA and bad-port Snort rules are refused, bracketed "
     "Snort addresses accepted (#483, #484, #492, #503, #506, #517, #519, #520)",
     "mapping"),
    ("e4dc07e", "2026-11-08",
     "A Windows system file in its own directory, a standard Unix file or registry key, a GUID, a "
     "device name or a messenger handle keeps its observable without an Indicator (ADR-0095)",
     "mapping"),
    ("65fe436", "2026-11-08",
     "Stage 3d relationship verification and the Stage 3doc whole-document relation pass run by "
     "default (ENABLE_STIX_VERIFICATION, ENABLE_DOCUMENT_LEVEL_RELATIONS)",
     "extraction"),
    ("84fa746", "2026-11-08",
     "Stage 3f technique verification runs by default (ENABLE_TTP_VERIFICATION)",
     "extraction"),
    ("48ae014", "2026-11-08",
     "The Anthropic defaults move to claude-sonnet-5-5 (text) and claude-haiku-5-5 (figures)",
     "extraction"),
    ("61b2c02", "2026-11-12",
     "Stage 2d (CyNER) is off by default: malware and threat actors that only CyNER proposed "
     "no longer ship unless CYNER_ENABLED=true (ADR-0099)",
     "extraction"),
    ("ba8ac7a", "2026-11-12",
     "Stage 2e (GLiNER) asks for sectors and countries by default: the identities and locations "
     "it finds ship, unless GLINER_ENTITY_TYPES is set to an empty value (ADR-0098)",
     "extraction"),
    ("74eddfd", "2026-11-13",
     "OCR_LANG defaults to auto: a scanned page is read in the languages of its script, found by "
     "Tesseract's script detection, instead of English alone; OCR_LANG=eng restores the old reading",
     "extraction"),
    ("ce9e464", "2026-11-14",
     "The actor × targeted country/sector `targets` edges are built only when the report names one "
     "threat actor; with several, only the `targets` rows the report states ship (ADR-0101)",
     "mapping"),
    ("d8d90e9", "2026-11-14",
     "Extraction: an alias list keeps its last name after an Oxford comma and starts on an accented "
     "capital, and an annotation in parentheses is not an alias; CyNER spans lose a trailing "
     "separator and a failed batch is retried by chunk; GLiNER offsets and casing; Stage 3 keeps "
     "an entry with a null field or a MITRE id alone and keeps a second chunk's quote; Suricata and "
     "YARA atoms (bracketed headers, trailing comments, noise, comment-only imports); gazetteer "
     "apostrophes (ADR-0102; #766-#770, #772-#776, #796-#800, #803)",
     "extraction"),
    ("cd467cf", "2026-11-14",
     "Mapping: one id, one object (two TTPs with one MITRE id, two spellings of a registry key, "
     "AS12345 and 12345, a File named like a host), a network-traffic host of the right type, native "
     "relationship dates kept when an LLM conflict is on a role the analyst set, a baseline URL "
     "with capitals found in the text (ADR-0102; #777-#782, #784, #786, #802)",
     "mapping"),
    ("05e3a0c", "2026-11-14",
     "A network-traffic destination written against an arrow without spaces (tcp/443->evil.com, "
     "udp/53=>1.2.3.4) is read: an entity whose text holds one now yields a network-traffic object "
     "(#860)",
     "mapping"),
    ("4e96de6", "2026-11-15",
     "The title of a network rule embedded in a report is read up to the rule's own closing "
     "parenthesis: options written in a trailing comment no longer set it (#797 follow-up)",
     "mapping"),
    ("684d36d", "2026-11-15",
     "Extraction: chunks keep to max_chars with their separator; a figure cut by the page edge is "
     "judged on what is visible; h[tt]ps[://], fxp[:]//, {dot} and {at} are refanged; a URL's final "
     "dot and user-info no longer make a domain or an email; multicast and IPv4-mapped addresses; "
     "an empty Stage 3f selection followed by an answer; the Stage 4c prompt bound; evidence-span "
     "spacing; Sigma tags, domain atoms and CVE underscores (ADR-0103; #898-#906, #909-#921)",
     "extraction"),
    ("c70ac78a", "2026-12-19",
     "Multiple primary motivations are kept (secondary_motivations no longer wiped), internal *_review fields leave "
     "the LLM wire schema, and observables of figures split across chunks (plus figure-only host entities) are "
     "re-qualified source=figure:N confidence 0.85 on the full report text (#1274)",
     "extraction"),
    ("02927d1", "2026-11-22",
     "Stage 3: provider errors retried (timeouts, 408/409/429/5xx), a chunk with no readable answer "
     "gets a second try instead of being saved as done, and IoCs over the 30 cap are offered by "
     "turns across types; Snort rules with quoted ';' or ',' and nested IP lists now parse "
     "(#789-#793, #968-#970)",
     "extraction"),
    ("310d7528", "2026-12-19",
     "Stage 2e GLiNER windows are sized in tokens under the 384-token model limit (GLINER_CHUNK_TOKENS=320): text "
     "bands previously skipped between character chunks are now read, which can add GLiNER entities and mentions "
     "(#1245)",
     "extraction"),
    ("f42dd75", "2026-11-22",
     "ATT&CK ids written in a report: a tactic gives no attack-pattern, a revoked id becomes its "
     "successor's with the written id kept as a reference, an unknown one is held for review; "
     "Stage 1 with no readable text fails the run (ADR-0104; #980, #982)",
     "extraction"),
    ("87ee0263", "2026-12-19",
     "Stage 3 LLM parsing keeps scanning past a leading JSON object that carries no known key: answers that used to "
     "parse as an empty result (prologue object) now count as extraction_invalid and can trigger the second pass "
     "(#1242)",
     "extraction"),
    ("e536129", "2026-11-23",
     "Stage 2b: a name two ATT&CK entities share goes to the one its context names, and the "
     "other no longer blocks a mention of its own (ADR-0105; #914)",
     "extraction"),
    ("fc7a59aa", "2026-12-19",
     "Baseline remap now tries every kept indicator (duplicate exact patterns remap too, fewer duplicate Indicators "
     "ship) and the worker pass 2 stamps export props with the ledger, so kept baseline reports keep "
     "x_ctiparsor_export_mode/x_ctiparsor_validation (#1270)",
     "mapping"),
    ("acfd56f", "2026-11-23",
     "Stage 2 IoCs: no IPv4 after a version word, no technology name as a domain, no "
     "imphash/JA3/commit as a file hash; Windows paths with %VAR% or spaces, SHA-512, IPv4 "
     "ranges and new file extensions are extracted (#972, #973)",
     "extraction"),
    ("e39534c8", "2026-12-19",
     "Stage 3d blind verification keys by (source, verb), keeps earlier non-empty quotes and no longer holds every "
     "claim under blind+hold_non_statement; stage3_settings gains the verification flags so the stage 3 checkpoint "
     "fingerprint moves with them. Default flags off: default bundles unchanged (#1269)",
     "extraction"),
    ("61d3fea", "2026-11-24",
     "Technique retrieval (select mode) also proposes Mobile and ICS candidates for a report that "
     "names those domains; the revoked table covers the three domains (#979)",
     "extraction"),
    ("98691055", "2026-12-19",
     "With COREF_RESOLUTION enabled, SROs now carry x_coref_chain (span-filtered anaphor resolution, persisted via "
     "relationships.coref_chain_json, migration v0033); default off, bundles unchanged (#1268)",
     "mapping"),
    ("dd75c9f", "2026-12-05",
     "An exported attack-pattern carries its ATT&CK tactics (kill_chain_phases, all of them, as "
     "MITRE's bundle lists them), its x_mitre_* properties, and the report sentence that justifies "
     "it in its description, quote first then the model's summary marked as such (ADR-0107; #976)",
     "mapping"),
    ("bbea62ce", "2026-12-19",
     "Two-pass candidate pairs validate mention offsets against the chunk text: pairs whose entities live outside "
     "the current chunk are now produced instead of dropped, and inter-chunk offset collisions no longer create false "
     "pairs; only affects TWO_PASS_RELATIONS=true multi-chunk reports (#1267)",
     "extraction"),
    ("3d905cc", "2026-12-06",
     "Stage 4b's ATT&CK reference-grounding edges are withheld from the exported bundle by default "
     "(completion.reference off) and listed in the mapping ledger's withheld list (ADR-0106; #666)",
     "mapping"),
    ("09ecf640", "2026-12-19",
     "CVE and ATT&CK ids are stripped before dedup in Stage 4: a whitespace-padded value (ex. 'CVE-2024-1234 ') now "
     "produces a single vulnerability with clean name/external_id/NVD URL instead of a duplicate object pair that "
     "failed Stage 5 validation (#1264)",
     "mapping"),
    ("e3e0c59", "2026-12-13",
     "A new Report uses the source publication date when known and carries the threat-report type "
     "(ADR-0120; #978)",
     "mapping"),
    ("c257d3a4", "2026-12-19",
     "Stage 4 keys URL observables by their case-preserving URL key in value_to_sco/ioc_associations/"
     "verify_ioc_coverage: two URLs differing only in path case now yield two SCOs, two indicators and "
     "total_iocs=2 instead of sharing one indicator (#1263)",
     "mapping"),
    ("21ffbe46", "2026-12-14",
     "Stage 3t (off by default, ADR-0121): with ENABLE_ENTITY_TYPE_VERIFICATION=true each entity "
     "candidate's type is verified against a citation located word-for-word in the report, and an "
     "entity without a valid citation is held for review with its reason instead of shipping "
     "(#949)",
     "extraction"),
    ("b8b2f466", "2026-12-19",
     "stated_in folds ligatures and Unicode normalization (NFKC) in words(): citations containing ligatures or "
     "decomposed accents now match PDF text, so 3d/3f/4c evidence that was 'quote not found' can verify (#1252)",
     "extraction"),
    ("a59c481e", "2026-12-16",
     "Stage 1 reads the Word headers, notes, text boxes and tracked insertions, the HTML encodings and "
     "table rows, and the text pages of mixed PDFs it lost (ADR-0123; #983)",
     "extraction"),
    ("27b2febc", "2026-12-19",
     "find_mentions lowercases names and text per character on both sides, so names containing U+0130 (ex. İstanbul) "
     "get their 'Mentioned in …' description and citations again (#1250)",
     "mapping"),
    ("bf689326", "2026-12-17",
     "Threat actors, malware and tools carry as aliases the other ATT&CK spellings the report writes "
     "(ADR-0132; #975)",
     "mapping"),
    ("e8bf8319", "2026-12-19",
     "Stage 3d verdicts: a duplicated n holds the claim for review (first verdict kept, conflict counted) and the "
     "modality word must appear as a whole word in the quote (may no longer matches mayhem); affected claims move to "
     "review instead of shipping (#1244)",
     "extraction"),
    ("b52a8bd2", "2026-12-17",
     "Confidence is capped per production mode: a non-stated mode (including LLM edges without a cited "
     "sentence and rule-title edges) never reaches the 0.90 auto-accept tier (ADR-0134; #934)",
     "mapping"),
    ("0f3e741f", "2026-12-19",
     "Stage 3d paragraph_first filters the widened pass by claim identity, not by triple value: a second claim with "
     "the same triple is re-verified on the whole text instead of disappearing; only affects "
     "STIX_VERIFY_PARAGRAPH_FIRST=true (#1243)",
     "extraction"),
    ("c10bd912", "2026-12-18",
     "The Stage 3 extraction prompt gains a coreference-notes section (\"None.\" while COREF_RESOLUTION=off), so "
     "the prompt fingerprint and the exported bundle change (ADR-0121; #951)",
     "extraction"),
    ("66bda3a5", "2026-12-19",
     "A domain-with-path LIKE pattern escapes the path's _ and % (STIX 2.1 §9.6), so an Indicator pattern "
     "no longer matches any character at an underscore or any suffix at a percent (#1200)",
     "mapping"),
    ("6756d36a", "2026-12-18",
     "Objects can carry cited governed properties (is_family only on a cited sample, indicator_types from the "
     "cited role/lexicon, malware_types, kill_chain_phases…) with x_ctiparsor_citations (ADR-0139; #975)",
     "mapping"),
    ("7703ba0c", "2026-12-19",
     "Indicators of embedded rules (YARA/Suricata/Snort/Sigma) carry the report's publication date as "
     "valid_from instead of the build time, like the IoC indicators (#1219)",
     "mapping"),
    ("0849e3be", "2026-12-19",
     "A relationship's assertion status (ADR-0119) survives the worker INSERT and the finalize rebuild: a "
     "relation denied by its own citation ships with x_assertion_polarity=denied instead of affirmed, and an "
     "analyst PATCH survives finalize (#1194)",
     "mapping"),
    ("ea282907", "2026-12-21",
     "Stages 3d and 3t send no response_format schema with an array root to the OpenAI-compatible providers: "
     "a server that requires an object root refused every 3d and 3t call with a 400, and vLLM's answers are no "
     "longer constrained there (as before #955)",
     "extraction"),
    ("86156e15", "2026-12-21",
     "Stage 2 keeps a domain listed on its own when it is also the host of a URL or an e-mail of the report; "
     "every occurrence was dropped",
     "extraction"),
    ("5b8f9a3f", "2026-12-21",
     "A malware, tool, threat actor or campaign the report only names to deny it ('we did not observe "
     "Mimikatz') is held for review instead of shipped",
     "extraction"),
    ("c9470ba9", "2026-12-22",
     "ATT&CK-known groups (gazetteer id G…) ship as intrusion-set instead of threat-actor, which changes their "
     "STIX id (ADR-0066); infrastructure objects and multiple campaigns per report are produced, verbs "
     "beacons-to/exfiltrates-to fall back to communicates-with, and x_synthesis_stats gains "
     "related_to_downgrades (ADR-0142; #977)",
     "extraction"),
    ("674c3883", "2026-12-22",
     "Two URLs whose paths differ only by case in one chunk both ship (#1390), and a path written without a scheme "
     "is kept beside an e-mail of the same domain (#1391)",
     "extraction"),
    ("126323af", "2026-12-22",
     "In enrich mode a URL whose path differs only by case from the analyst's one no longer shares its review "
     "decision: `/a` beside `/A` is `new` instead of auto-accepted `baseline_stix`, and `/A` is no longer counted "
     "present in the report when only `/a` is cited (#1422)",
     "extraction"),
    ("4ed9ec31", "2026-12-23",
     "A `related-to` that nobody decided is held for review instead of shipping: the model asked for it, or wrote a "
     "verb STIX does not have or does not list for the two types (#1153, ADR-0146)",
     "mapping"),
    ("bca7d6eb", "2026-12-23",
     "Of two URLs whose paths differ only by case, each Indicator cites its own sentence and lists its own mentions, "
     "and takes the role the report gives it, not the other one's (#1421)",
     "extraction"),
    ("f94462c6", "2026-12-23",
     "An IoC association ships with a sentence, a table row or a title that links it, a row or a title that names "
     "one threat adds its own, and an association nothing in the report links is held for review (#1144, ADR-0151)",
     "extraction"),
    ("ede6fd34", "2026-12-23",
     "A name typed as malware, threat actor, tool or campaign no longer also ships as an infrastructure, and the "
     "relationships that cite it are no longer dropped as ambiguous_name (#977, ADR-0092)",
     "extraction"),
    ("1509c762", "2026-12-23",
     "Wrapped 32+32 SHA-256 hashes in tables and labelled sections are rejoined using column/section headers "
     "and document-wide corroboration instead of emitting two false MD5s (#1375)",
     "extraction"),
    ("318b407c", "2026-12-24",
     "An IPv6 range (2001:db8:42::/48) is one ipv6-addr with its prefix, where it gave nothing or a host the "
     "report does not name (#1385)",
     "extraction"),
    ("d7c41a97", "2026-12-12",
     "Every named entity carries its positions in the report (x_ctiparsor_mentions), and a name an extractor "
     "located is no longer refused by the fuzzy check of Stage 3b (#966; entry added on 2026-12-24, #1509)",
     "extraction"),
    ("320dfec4", "2026-12-26",
     "A file name with spaces is read under a \"File name\" column heading, a CVE of an impossible year is "
     "refused, and the quote of a very long value starts with it (#1376, #1661, #1647)",
     "extraction"),
    ("ba21b5ab", "2026-12-24",
     "A domain the report writes defanged is kept when it reads like a technology name: asp[.]net beside "
     "ASP.NET (#1392)",
     "extraction"),
    ("d18962b9", "2026-12-25",
     "A dotted name whose suffix is no top-level domain (agent.pdb, net.webclient) is no longer a domain, "
     "a bare filename is read in any script, and a fragment of a longer filename is refused (#1374, #1376)",
     "extraction"),
    ("38e6f1be", "2026-12-07",
     "The role the report gives an IoC (victim, reference, seized host, researcher...) is read from its passage, "
     "and an observable that is not hostile gets no Indicator (#958)",
     "extraction"),
    ("c4e64376", "2026-12-26",
     "\"Us\" opening a sentence is no longer the location United States, and a .txt or .md file in UTF-16 is "
     "read as text (#1628, #1652)",
     "extraction"),
    ("3b754aa7", "2027-01-02",
     "A .txt or .md file in Windows-1252, without a byte order mark, keeps its accented letters: it was read as "
     "UTF-8 with replacement characters (#1867)",
     "extraction"),
    ("4e6a3d7a", "2026-12-26",
     "An address of the wrong family is no observable, and a technique named with and without its ATT&CK id is "
     "one attack-pattern (#1674, #1684)",
     "mapping"),
    ("0d4e1fc2", "2026-12-26",
     "The passage an analyst selected is the first mention of an entity that ships under its ATT&CK name (#1396)",
     "mapping"),
    ("d3582b8a", "2026-12-26",
     "An Indicator of an IP range matches the addresses in it (ISSUBSET), and the description of a relationship "
     "says when the report denies it, doubts it, places it in the past or attributes it to a third party "
     "(#1385, #954)",
     "mapping"),
    ("b75baa71", "2026-12-26",
     "A statement and a denial of one relationship are no longer merged: each keeps its own dates, and the "
     "denial goes to review with its quote (#1406)",
     "extraction"),
    ("76425711", "2026-12-26",
     "The relationship check asks for the context of a claim only when its option is on, and a failure of the "
     "consensus pass keeps the result of the first model (#1551, #1648)",
     "extraction"),
    ("041c8b4b", "2026-12-27",
     "With COREF_RESOLUTION on, the relationship check reads what \"the group\" refers to, and a relationship whose "
     "quote can mean two entities goes to review; off by default, bundles unchanged (#951)",
     "extraction"),
    ("b476a497", "2026-12-28",
     "With COREF_RESOLUTION on, French references are resolved too, \"the group\" left out by the model between two "
     "names is kept as ambiguous, and an empty \"it\" holds no relationship; off by default, bundles unchanged (#951)",
     "extraction"),
    ("fd292c48", "2026-12-27",
     "An exact quote of a word that a PDF cuts at the end of a line is found: the relationship or the technique it "
     "supports is no longer held back or dropped for it (#1759)",
     "extraction"),
    ("f395d90d", "2026-12-27",
     "Two passages that state one relationship with a different certainty, or from a different source, are no longer "
     "merged: the surest ships with its own dates, the other waits for review (#1406)",
     "extraction"),
    ("6f1f49af", "2026-12-27",
     "x_ctiparsor_mentions holds every occurrence of a name found by CyNER or GLiNER, each once, and is also on an "
     "object that ships under another name than the report writes; STIX_MENTIONS=false leaves it out (#966)",
     "extraction"),
    ("52cd90f7", "2026-12-27",
     "A property of a STIX object whose precision was never measured is no longer written: malware_types, "
     "primary_motivation, indicator_types and the others, except is_family (ADR-0139 amended; #975)",
     "mapping"),
    ("9d97947c", "2026-12-27",
     "A relationship is marked x_assertion_epoch=past only when its quote holds a year or a word such as "
     "'previously'; a verb in the past tense alone gives current (#954)",
     "extraction"),
    ("04f42e4c", "2026-12-28",
     "The model marks a relationship as past only when the report says it was over before the activity described; a "
     "verb in the past tense is current (#954)",
     "extraction"),
    ("9ff39ca8", "2026-12-28",
     "The lists and names quoted in the prompts are enclosed like the report text; with TTP_MODE=verify a technique "
     "without a clear verdict is held for review; only well-formed ATT&CK and CAPEC ids become references",
     "extraction"),
    ("6d9bb13a", "2026-12-28",
     "The source file's name is escaped as Markdown in the Report's original_document reference, and at most "
     "500 quoted detection rules of a report are checked and exported; a YARA rule over 65,536 characters "
     "is left out, also from a baseline bundle",
     "mapping"),
    ("4afad56b", "2026-12-29",
     "A relationship the report says has ended ships as past, no longer as denied; \"may have\" is hypothetical, no "
     "longer probable; French words of time place a relationship in the past (#1835)",
     "extraction"),
    ("41093ffd", "2027-01-02",
     "A relationship the report denies is no longer a premise of transitive inference: \"M does not use A\" and "
     "\"A exploits V\" no longer ship an affirmed \"M targets V\" (#1864)",
     "mapping"),
    ("7ba50297", "2027-01-02",
     "#1393: the quote of an indicator far into a list without full stops holds that indicator, "
     "not the start of the list; a denial past the 400th character of a sentence is read", "extraction"),
)


def git_rev_of(run_config_json: str | None) -> str | None:
    """Extract git_rev from a run_config_json string, returning None on any failure."""
    if run_config_json is None or run_config_json == "":
        return None
    try:
        data = json.loads(run_config_json)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    rev = data.get("git_rev")
    if isinstance(rev, str) and rev.strip():
        # Stripped: a padded rev reaches `git merge-base` as an unknown object,
        # which returns "undecidable" rather than the true answer we have.
        return rev.strip()
    return None


_SHA = re.compile(r"[0-9a-f]{7,40}")


def is_ancestor(rev: str, descendant: str, repo_root: Path | None = None) -> bool | None:
    """Check if rev is an ancestor of descendant using git merge-base.

    Both must be commit ids: a stored revision is data, and one starting with
    `-` would reach git as an option.  Anything else is "unknown" (None).
    """
    if not (_SHA.fullmatch(rev or "") and _SHA.fullmatch(descendant or "")):
        return None
    cwd = repo_root or Path(__file__).resolve().parent.parent
    try:
        result = subprocess.run(  # noqa: S603 — two commit ids checked above
            ["git", "merge-base", "--is-ancestor", rev, descendant],  # noqa: S607 — git from PATH
            cwd=cwd,
            timeout=10,
            capture_output=True,
            text=True
        )
        if result.returncode == 0:
            return True
        elif result.returncode == 1:
            return False
        else:
            return None
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None


def resolve_commit(sha: str, repo_root: Path | None = None) -> str | None:
    """The full id of the commit `sha` names, or None when git cannot say.

    Same guard as `is_ancestor`: `sha` must be a commit id.  A short and a long
    id of one commit resolve to the same string.
    """
    if not _SHA.fullmatch(sha or ""):
        return None
    cwd = repo_root or Path(__file__).resolve().parent.parent
    try:
        result = subprocess.run(  # noqa: S603 — a commit id checked above
            ["git", "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}"],  # noqa: S607 — git from PATH
            cwd=cwd,
            timeout=10,
            capture_output=True,
            text=True
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip() or None


def _predates(rev: str | None, entry_sha: str, repo_root: Path | None) -> bool:
    """Is `rev` a strict ancestor of the entry's commit?

    A strict ancestor: `git merge-base --is-ancestor X X` succeeds, but a bundle
    built at the entry's own commit already has its fix.  When either id cannot
    be resolved, the ancestor verdict stands.  A None revision judges nothing.
    """
    if rev is None or is_ancestor(rev, entry_sha, repo_root) is not True:
        return False
    resolved = resolve_commit(rev, repo_root)
    return resolved is None or resolved != resolve_commit(entry_sha, repo_root)


def stale_entries(rev: str | None, repo_root: Path | None = None, *,
                  build_rev: str | None = None) -> list[tuple[str, str, str, str]]:
    """Return the BUNDLE_AFFECTING entries the stored bundle lacks.

    `rev` is the run's revision, `build_rev` the revision that built the stored
    bundle (None: the run's own).  A "mapping" entry is judged on `build_rev`
    only; an "extraction" entry on both (stale when either predates it).
    """
    built = rev if build_rev is None else build_rev
    stale = []
    for entry in BUNDLE_AFFECTING:
        entry_sha, scope = entry[0], entry[3]
        judged = (built,) if scope == "mapping" else (rev, built)
        if any(_predates(r, entry_sha, repo_root) for r in dict.fromkeys(judged)):
            stale.append(entry)
    return stale


def audit_staleness(conn: DBConnection, repo_root: Path | None = None) -> list[dict]:
    """Audit all jobs for bundle staleness, returning a list of status dicts.

    `git_rev` is the run's revision, `build_rev` the revision that built the
    stored bundle (None when no build record was stored); `unknown` is True
    only when neither is known."""
    cursor = conn.execute("SELECT id, run_config_json, bundle_build_json FROM jobs ORDER BY id")
    results = []
    for row in cursor:
        job_id = row[0]
        git_rev = git_rev_of(row[1])
        build_rev = git_rev_of(row[2])
        stale = stale_entries(git_rev, repo_root, build_rev=build_rev)
        unknown = git_rev is None and build_rev is None
        results.append({
            "job_id": job_id,
            "git_rev": git_rev,
            "build_rev": build_rev,
            "stale": stale,
            "unknown": unknown
        })
    return results
