# Annotation guide — in-house evaluation set (version 3)

The in-house set measures what AnnoCTR cannot: the application reading the
**original file** (PDF, DOCX, HTML), IoCs, relationships, and cases where a
report mentions a behaviour without saying it happened. See
`evaluation/inhouse.py` for the file format and ADR-0060 for the protocol.

## 1. Before you start

* One folder per report: `data/eval/inhouse/<doc_id>/source.<ext>` and
  `gold.json`. `python -m evaluation preannotate <file> --doc-id <id>` creates
  both. The draft is the pipeline's output: **it is biased towards what the
  pipeline already finds.** Read the whole report and add what it missed,
  not only delete what it got wrong.
* Annotate a layer **completely or not at all**, then list it in `layers`.
  A layer that is not listed is not annotated and is not scored — an
  unannotated fact is not an absent fact.  A layer **listed with an empty
  list** is annotated empty on purpose and IS scored: every prediction on it
  is a false positive.
* Set `status` to `gold` only after a full pass. Note `annotator`,
  `annotated_at` and the time you spent (in `note`, free text).
* Pick reports that differ: short/long, PDF/DOCX/HTML, IoC tables, scanned
  pages, figures, several actors. A set of similar reports measures one case
  many times.

## 2. IoCs (`iocs`)

* Annotate every indicator the report gives **as an indicator of this
  activity**: IP, domain, URL, e-mail, hashes, CVE, file names and paths,
  registry keys, mutexes.
* Write the **refanged** value (`evil[.]com` → `evil.com`), hashes as given
  (case is ignored when scoring).
* Include IoCs that sit in tables, appendices, figures and screenshots —
  those are exactly what ingestion loses.
* An address of a legitimate service, or of a compromised site, that the attacker uses for the attack is an IoC, with
  the role `legitimate_abused` (section 8). Do **not** annotate an address that the report only compares with, or calls
  benign (`update.microsoft.com` beside its lookalike); add it to `negatives` if the pipeline is likely to pick it up.

### 2.1 Observables that are not IoCs (`observables`)

A report often lists, in an IoC table or a YARA rule, values that are real
but indicate nothing: a detection on them would fire on every machine. Put
them in `observables`, not in `iocs` (ADR-0095):

    "observables": [{"type": "file", "value": "C:\\Windows\\System32\\rundll32.exe",
                     "why": "legitimate", "quote": "..."}]

* `why: legitimate` — a file or registry key every system of its kind has:
  a Windows binary or DLL in its own directory or bare (`rundll32.exe`,
  `comsvcs.dll`, `kernel32.dll`), a standard key (`...\CurrentVersion\Run`,
  `...\Winlogon\SpecialAccounts\UserList`), a standard Unix file
  (`.bash_history`).
* `why: no-ioc-type` — a value no IoC type fits: a Telegram handle, a GUID,
  a device name (`\\.\EPMNTDRV`). Give it a descriptive `type`
  (`telegram_handle`, `guid`, `device`).
* `quote` — the sentence or table cell that names it.
* Stays an IoC: a system name **outside its directory**
  (`C:\Users\Public\svchost.exe`, a masquerade), a near name (`schtask.exe`),
  a file given with a hash, a key the attacker created
  (`...\Services\EvilSvc`), and a store the attacker copied: the SAM,
  SECURITY and SYSTEM hives (`HKLM\SAM`), `ntds.dit`, an LSASS dump.
* Same value in `iocs` and `observables`: never. If the report uses the same
  name both ways (the real `rundll32.exe` and a dropped copy), the IoC is the
  copy's path or hash.

The `observables` list is part of the `iocs` layer: annotate it with that
layer, completely. The scorer counts an extracted observable neither as a
hit nor as a false positive, and reports how many the bundle wrongly turned
into an Indicator (`observables.as_indicator`).

## 3. Named entities (`entities`)

Same definitions as AnnoCTR's guidelines (in the AnnoCTR repository):

* `malware` — software written for malicious purposes (Emotet, SUNBURST).
* `tool` — legitimate or dual-use software used maliciously (Cobalt Strike,
  PsExec, AnyDesk, a "malicious Excel builder").
* `threat_actor` — a group or operator (APT29, TA505, FIN7).
* `campaign` — a named campaign.

Give the name as written most often in the report in `value`, every other
name used for the same thing in `aliases` (Solorigate for SUNBURST). One
entry per real-world thing, not per mention.

**Which type, when two seem right:**

| The report shows | Annotate |
|---|---|
| a program written for malicious purposes | `malware` |
| an offensive tool that security teams use too (Cobalt Strike, Mimikatz, Metasploit, Impacket) | `tool` |
| a legitimate program that the attacker brings or runs (a remote access agent, an archiver) | `tool` |
| a command of the system that the attacker runs | `tool` |
| a service on the internet that the attacker abuses (a file sharing site, a messaging API) | `tool`; an address of it that the report gives is an IoC with the role `legitimate_abused` |
| the same program, used by the victim or the defenders only | nothing |

**One entry or two:** another spelling, a version or a short form of the name is an alias ("Nacre 2.0", « Nacre, aussi appelé
Perle »), except for Industroyer and Industroyer2 (section 9). Another program made from the first, which the report names and describes apart, is a second entry, linked by
`variant-of` when the report says so. "Similar to Nacre" is neither an alias nor a variant.

## 4. Techniques (`techniques`)

* `kind: explicit` — the report names the technique or its ATT&CK id.
  `kind: implicit` — it describes the behaviour without naming it ("the
  loader downloads the second stage" → T1105).
* Use the most specific id the text supports: T1566.001 only if it says the
  e-mail carried an attachment, T1566 otherwise.
* `quote`: the sentence that shows the technique **being used in this
  intrusion**. If you cannot find one, it is probably not a technique of this
  report.
* Use the current ATT&CK ids (the scorer maps older ones, e.g. T1562 → T1685).

## 5. Relationships (`relations`)

* `source`, `type`, `target`, with the STIX verbs the pipeline emits:
  `uses`, `targets`, `attributed-to`, `indicates`, `communicates-with`,
  `drops`, `downloads`, `exploits`, `variant-of`, `related-to`.
* Only relationships the text states; direction matters
  (`APT29 uses WellMess`, not the reverse).
* Both ends must be entities or IoCs you annotated above.
* **Two entities mentioned in the same sentence are NOT a relationship.** A
  co-mention alone never validates a relation: annotate the relation only when
  the report states the link (or an external base verifies it, see
  `enrichment` below). The scorer never infers one either — a predicted edge
  between two merely co-cited entities counts as a false positive.
* Every relation carries an **`assertion`** (gold format v2, mandatory):
  * `assertion: "stated"` — the report states the relation, with the `quote`
    that shows it. `relations.stated` holds the
    pipeline to exactly these. `relations.covered` leaves out `targets` and the
    detection rules.
  * `assertion: "enrichment"` — the relation is verifiable in an external
    base (ATT&CK, a public database) but is ABSENT from the report. It must
    carry a `provenance`: `{"source": ..., "version": ..., "ref_id": ...}`
    (`ref_id` optional), and it never carries a report `quote` — never
    invent one for an enrichment. Enrichments are scored only in
    `relations.with_enrichment`.

## 6. Negative cases (`negatives`)

The most useful entries per minute spent. Add every sentence where a
technique or relationship is **mentioned but not asserted**:

* `why: negated` — "no persistence mechanism was observed", "the sample does
  not communicate with a C2".
* `why: recommendation` — mitigations and defensive advice: "enable MFA",
  "monitor for PowerShell execution".
* `why: generic` — background or examples not about this activity: "actors
  often use phishing", a description of another group's past campaign.

Format: `{"kind": "technique", "id": "T1547", "quote": "...", "why": "negated"}`
or `{"kind": "relation", "triple": ["APT29", "uses", "Mimikatz"], ...}`.
The score counts how many of them the pipeline wrongly outputs.

On a relation marked `negated`, a second field, `kind_detail`, says what the sentence does:

* `explicit_denial` — the report says that the link does not exist: "Orion did not use Nacre".
* `inconclusive` — the report looks at the link and leaves it open: "the evidence is not enough to attribute it to Orion".
* no field — the relation has not been ruled on, or the report does not speak of the link.

A person sets it after reading the sentence. `why: negated` never becomes a denial by itself, and the field changes no
verdict: it says how to read one ([negative-relations-1407.md](negative-relations-1407.md)). A technique has none, because
a STIX technique carries no polarity.

**Partial negation, in French too:** read what the negation bears on.

| Sentence | Negative case? |
|---|---|
| « Orion n'a pas utilisé Nacre » | yes: it denies the use |
| « Orion n'a utilisé Nacre que sur les serveurs » | no: it states the use |
| « Orion n'utilise pas seulement Nacre » | no: it states the use |
| « Orion n'a pas utilisé Nacre sur les serveurs » | no when the report states the use elsewhere; without that, the sentence leaves it open: `inconclusive` |

## 7. Agreement

For 3 to 5 reports, a second annotator annotates **independently** (from the
source file, not from your gold), stored apart in
`data/eval/inhouse-second/<doc_id>/gold.json` (same format). Compare with
`python -m evaluation agreement <gold_a.json> <gold_b.json>`: per layer, the
F1 of one annotation against the other, plus the **`pair`** of annotators —
`human/human`, `human/ai` or `ai/ai`, deduced from each gold's `annotator`
(a name starting with `ai:` is an AI). A gold that an AI wrote and a person
ruled on in part says `"prepared_by": "ai"`, and its side is `ai-assisted`,
not `human`. The levels are distinct: an
`ai/ai` pair measures two models against each other, not a human agreement.
Disagreements usually point to this guide, not to the annotator — fix the
guide, bump its version, and note the version in each `gold.json`.

Without a second person, re-annotate 2 or 3 reports yourself a few weeks
later. That measures consistency, not agreement; report it as such.

## 8. Optional fields (added on 2026-12-27)

These keys go on the entries you already have. Each one is for a question that the four layers cannot answer. They
are all optional, one by one: **an entry without the key was not annotated, and is left out.** A field that no entry
carries is not scored, never scored zero. The layer scores of `inhouse-score` do not read them. With `--from bundle`, it
gives them a score apart, under `fields`: the four words of `status`, the dates of a relationship, and the role of
an IoC (does it become an Indicator?). `default` beside each says what the usual value
alone would get. The other fields have no counterpart in a bundle, and the report says so.
`inhouse-compare` does not compare these scores.

| On | Key | Value | Example |
|---|---|---|---|
| `iocs` | `role` | what the address or file is in this report: `malicious`, `victim`, `legitimate_abused`, `neutralized`, `reference`, `undetermined` | `"role": "neutralized"` for a sinkholed domain |
| `iocs` | `places` | for a value written several times, one `{quote, role, dates}` for each place, in the order of the text | see below |
| `entities` | `role` | `subject` (the report is about it), `secondary` (it takes part), `mention` (only cited) | `"role": "mention"` for a group named in a comparison |
| `entities` | `type_quote` | the sentence that says what the thing is, or `false` when no sentence says it | `"type_quote": "X is a backdoor written in Go."` |
| `entities`, `relations` | `dates` | a list of `{role, date}`; role is `start`, `end`, `during` or `observed` | `[{"role": "observed", "date": "2022-04"}]` |
| `relations` | `status` | the four words below, together | see below |
| `relations` | `anaphora` | `false`, or which end the sentence names by "the group", "it", "this malware" | `{"end": "source", "words": "the group"}` |
| `techniques` | `level` | how the quote carries the id: the three words below | `{"fit": "ambiguous", "other": "T1189"}` |

* **Dates.** Write only what the text gives: `2022`, `2022-04` or `2022-04-08`. "In April" with no year is no date. An
  empty list says that you looked and that the report gives none.
* **`places`**: judge each place with its own sentence. Two places may differ, and even contradict each other: write both, and
  do not choose. The dates keep the precision of the text, and an empty list says that this place gives none. `role`, beside
  `places`, stays the answer for the whole report.
* **`status`** has four keys, all needed: `polarity` (`affirmed`, `denied`), `modality` (`certain`, `probable`,
  `hypothetical`), `epoch` (`current`, `past`) and `source` (`report`, `named_third_party`). For a third party, add
  `source_name`. It is not the `assertion` of section 5, which only says whether the report states the relation.
* **`level`** has `fit`. `supported`: a detail of the text supports this very id; for a parent technique, no detail selects
  one of its sub-techniques. `ambiguous`: another technique fits as well, and `other` gives its id. `listed`: the report
  gives the id in its own ATT&CK table, and the quote alone would not lead to it. If the quote supports only the parent, or
  selects a sub-technique that you did not choose, correct the id instead.
* **A role you cannot decide** is `undetermined` for an IoC. For an entity, leave the key out.
* Annotate a field on **all** the entries of a report, or say in `note` which ones you took and why. A sample chosen
  because the pipeline was wrong there measures nothing.

```bash
python -m evaluation.gold_fields check                  # the values, and the source files against the manifest
python -m evaluation.gold_fields coverage               # what is annotated, and what is left
python -m evaluation.gold_fields compare A.json B.json  # two annotators of one report
```

`compare` gives an `agreement` per field, on the entries that both annotated, and `null` when there are none.
`type_quote` is free text: it is counted, not compared.

### 8.1 Two lists beside the layers (added on 2026-12-29)

They are keys of `gold.json` itself. **An absent list was not annotated. An empty one says that the report has none.**

**`organisations`**: `{name, role, quote}`, one entry for each organisation and role. A longer or shorter
form of the same name ("Lab Y", "Lab Y Research") is the same organisation.

| `role` | Who |
|---|---|
| `targeted_organisation` | a named organisation that the text says was attacked or targeted |
| `targeted_sector` | a kind of organisation or an industry that was attacked or targeted |
| `targeted_country` | a country or a region that was attacked or targeted |
| `report_author` | who wrote or published this report |
| `vendor` | the maker of a product named in the text, not attacked itself |
| `source` | another organisation whose findings the text uses |

Only the first three can be the target of `targets`. "An energy provider" with no name is a sector. A country named only as
the origin of an actor, or as the place of a server, has no entry.

**`recommendations`**: `{action, kind, target, quote}`, one entry for each sentence that tells a defender what to do.

- `explicit_target`: the sentence, or the title it stands under, names the malware, the technique, the vulnerability or the
  address it is against. `target` is that name as the report writes it.
- `general`: it names none ("keep backups"). `target` is `null`. A link from this advice to a threat of the report is an
  error.

A detection rule, the description of an attack and a title are not advice.

**A GHSA identifier is not a CVE.** Write the pair only when the report itself states it.

## 9. Rulings

Decisions of the maintainer. Where one differs from a section above, the ruling holds.

**Settled on 2026-11-07**, applied to the gold then, written here on 2026-12-27:

* **System command or utility that the report shows the attacker using** (`certutil`, `dd`, `ssh`): a `tool`.
* **Malware or group cited only as history**: an entity when the report links it to the actor. Not one when the name appears
  only in a list of tests.
* **Possible capability** ("may", "could"): annotated, as an exception to "being used in this intrusion" of section 4. The
  doubt goes in `status.modality` (section 8) when the item is a relationship.
* **ATT&CK Mobile techniques**: annotated, when the report is about phones.
* **File name alone and full path of the same file**: two IoCs when the report gives both.
* **Versions of a malware**: aliases of the family. Industroyer and Industroyer2 stay two entries.
* **A script and the malware it launches, shown together only in a figure**: a relationship when the figure shows the link.
* **State service, or one of its units, to which a group is attributed**: a `threat_actor`.

**Settled on 2026-12-27, new in version 3**, most of them after a second annotation showed that two readers differ
([annotation-agreement-2026-12.md](annotation-agreement-2026-12.md)):

* **Source of `uses`**: the group. The script is the source only when it is itself annotated as malware.
* **Loader and payload**: `drops` when the report says that the loader drops, decrypts or launches it. `related-to` otherwise.
* **`indicates`**: for the hash **and** the file name, when the report ties them to the malware. A name in the same table, or
  a file expected later, is not a tie.
* **Depth of the techniques**: one for each behaviour that a sentence describes, at the most precise level the text allows.
  Nothing for an intention that the author guesses.
* **ATT&CK ICS techniques**: annotated, in the whole set, with the id current in the index of the project.
* **`epoch: past`**: the report says that the relationship was over before the activity it describes: an earlier campaign, a
  former member, a tool since replaced. A verb in the past tense is not enough, nor is the date of the activity itself.
* **A negative case contradicted elsewhere**: no negative for a technique that the same report shows in use. The score works on
  the whole report, and would count a right answer as an error.
