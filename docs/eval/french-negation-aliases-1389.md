# French Negation and Alias Formulations Evaluation (#1389)

Deterministic French negation, alias-list extraction, context-aware entity
typing, and comparison-vs-alias conflict signaling for CTIParsor. This report
documents the rules added to `pipeline/entity_negation.py` and
`pipeline/stage2g_alias_list.py`, their ADR-0132 compliance, measured results
on annotated French development cases and English controls, and the explicit
limits of this change.

For the surrounding extraction stages, see [pipeline.md](../pipeline.md). For
offline language detection and scope warnings, see
[language-detection-685.md](language-detection-685.md). For the alias policy
that forbids auto-merging or publishing report-claimed aliases without analyst
validation, see
[ADR-0132](../adr/0132-object-aliases-come-from-attack-spellings-the-report-writes.md).

## Scope and Invariants

- **Zero text translation and zero offset shift.** Neither module translates
  source text or modifies citation offsets. All extracted names, contexts, and
  conflict-signal spans index directly into the untouched original report text
  (including straight `'`, typographic `’`, accented letters, no-break spaces
  `\xa0`, `\n`, and `\r\n`).
- **ADR-0132 compliance.** French alias extraction never auto-merges entities
  from report prose. Emitted candidates keep `confidence = 0.55` and
  `source = "alias_list"` so they land in the analyst review queue. Comparison
  and distinction phrasing is withheld from alias extraction and surfaced as
  explicit conflict signals for downstream checks (`#1384`).
- **RE2 compatibility.** New module-level regexes in
  `pipeline/stage2g_alias_list.py` compile through `compile_pattern(..., re.ASCII)`
  with no `\s`, `\w`, `\d`, lookarounds, or backreferences.

## French Negation Rules (`pipeline/entity_negation.py`)

French denial patterns run alongside the existing English rules (public
signatures `NAMED_TYPES`, `denied_presence`, and `hold_denied_names` are
unchanged):

- **Author observation denials:** `nous n'avons (pas|jamais)( non plus)?
  (observé|identifié|trouvé|vu|détecté|constaté|relevé|découvert)`,
  `l'(analyse|enquête|équipe|investigation) n'a (pas|jamais) ...`,
  `notre (analyse|enquête|équipe|investigation) n'a (pas|jamais) ...`,
  `les (chercheurs|analystes|enquêteurs) n'ont (pas|jamais) ...`, and
  `nous ne (disposons|possédons) d'aucune (preuve|trace|indice|signe) de/d'`.
- **Actor denials:** `(les )?(attaquants|acteurs|opérateurs|adversaires|intrus|
  groupe|ils|elles) n'(ont|a) (pas|jamais)
  (utilisé|déployé|installé|déposé|exécuté|livré)`.
- **No-evidence denials:** `(aucune|sans aucune|pas de)
  (preuve|trace|indice|signe|indication) (de|d'|du|de la|des)` and
  `aucune (preuve|trace|indice|signe|indication) que/qu' <name>
  (ait été|a été|soit|était|fut|ont été|aient été) <participle>`.
- **Passive denials:** `<name> n'(a|ont) (pas|jamais) été <participle>`
  (excluding `détecté(e)(s)` to avoid turning missed detection into denial),
  including coordinated subjects (`Brume et Orage n'ont pas été utilisés`).
- **Elisions and accents:** handles `'` and `’`, elided prefixes (`d'Orage`,
  `l'outil Brume`), accented entity names (`Éclair`), and line breaks.
- **Target/agent/purpose guards (`_NOT_QUALIFIED`):** blocks denials followed
  by `contre`, `pour`, `par`, `vers`, `sur`, `comme`, `avec`, `auprès de`,
  `afin de`, `afin d'`, or `en tant que` so sentences such as *« Brume n'a pas
  été utilisé contre Azur »* or *« Brume n'a pas été détecté par l'antivirus »*
  leave the entity undenied.
- **Bounds, inability, partial negation, and clauses:** adds French temporal
  and spatial bounds (`depuis`, `avant`, `auparavant`, `jusqu'à`, `hors de`,
  `en dehors de`, `sauf`, `encore`, `n'avons plus` / `plus observé` while
  keeping `pas non plus observé` denied, `lié`/`relié`, `variantes`,
  `échantillons`, `versions`, and `pendant` except `pendant l'/cette/notre
  (analyse|enquête|intrusion|incident|investigation)`), partial-negation
  guards (`seulement`, `uniquement`), past-participle verbs (so `n'avons pas pu
  observer` is not a denial), and French clause breaks (`mais`, `cependant`,
  `toutefois`, `pourtant`, `tandis que`, `alors que`, `bien que`, `quoique`,
  `plutôt que`, `parce que`, `car`).
- **Later affirmative mention:** `denied_presence()` still requires *every*
  mention of the name to be denied.

## French Alias and Comparison Rules (`pipeline/stage2g_alias_list.py`)

- **1-to-1 French accent folding (`_fold_fr_for_match`).** French diacritics
  fold to their ASCII base (preserving case) and `’`/`‘` fold to `'` in a
  same-length matching view only. Non-French non-ASCII word characters (such
  as `á` in `áka`) still map to `z`/`Z` through the untouched English
  `_masked()` helper so `"áka"` never triggers English `"aka"`.
- **French alias markers** (inline and parenthetical, with straight/typographic
  apostrophes, `\xa0`, and line-break safety):
  - `également connu(e) sous le nom (de|d')`
  - `aussi connu(e) sous le nom (de|d')`
  - `connu(e) sous le nom (de|d')`
  - `également appelé(e)`
  - `aussi appelé(e)`
  - `appelé(e) aussi`
  - `anciennement connu(e) sous le nom (de|d')`
  - `anciennement appelé(e)`
  - `anciennement`
  - Multiple aliases split on `,`, `/`, `et`, and `ou`.
- **Context-aware entity typing:** inspects only the immediate same-line,
  same-clause prefix before the anchor (plus any leading descriptor stripped
  from a Title-Case sentence start such as `L'outil ` or `Troie ` after
  `cheval de `):
  - Software/malware cues (`le logiciel`, `ce logiciel`, `un logiciel`,
    `du logiciel`, `le maliciel`, `le malware`, `le rançongiciel`,
    `le ransomware`, `la porte dérobée`, `le cheval de Troie`, `le chargeur`,
    `le programme`, `la souche`, `la famille de malwares`, `the malware`,
    `the software`) -> `EntityType.MALWARE`.
  - Tool cues (`l'outil`, `cet outil`, `un outil`, `de l'outil`,
    `l'utilitaire`, `the tool`) -> `EntityType.TOOL`.
  - Default (groups/actors/unqualified) -> `EntityType.THREAT_ACTOR`.
- **Comparison and distinction conflict signals (`AliasConflictSignal`,
  `extract_alias_comparison_signals`):**
  - `inspiré(e) (de|d')`, `basé(e) sur`, `dérivé(e) (de|d')`, `similaire à` ->
    `relation_kind="comparison_not_alias"`.
  - `distinct(e) (de|d')`, `différent(e) (de|d')` ->
    `relation_kind="distinct_not_alias"`.
  - None of these constructs are emitted by `extract_alias_list_entities()`.
    Each `AliasConflictSignal` carries exact unmodified `(start, end)` offsets
    and serializes via `to_dict()` for `#1384`.

## Measured Evaluation Results

Executed deterministically against the worktree with
`SKIP_HEAVY_MODELS=1 ~/.cache/ctiparsor-ci312/bin/python` (no LLM calls, no
network). The evaluated cases correspond to the annotated French development
examples and English controls in `tests/test_issue_1389.py`.

### Negation Attribution

| Split | Correctly Denied (TP / Total) | Missed Denials (FN) | Wrongly Discarded Affirmations (FP) | Correctly Kept (TN / Total) |
| --- | ---: | ---: | ---: | ---: |
| French dev (`fr_neg`) | 34 / 34 | 0 | 0 | 32 / 32 |
| English control (`en_neg`) | 4 / 4 | 0 | 0 | 4 / 4 |

### Alias Extraction and Typing

| Split | Exact Sentences | Correct Names & Types | Erroneous Aliases (FP) |
| --- | ---: | ---: | ---: |
| French dev (`fr_alias`) | 10 / 10 | 21 / 21 | 0 |
| English control (`en_alias`) | 3 / 3 | 10 / 10 | 0 |
| English non-alias controls (`áka`, `ás`, unrelated parens) | — | — | 0 |

### Comparison vs. Alias Rejection (`fr_compare`)

| Metric | Result |
| --- | ---: |
| Rejected by `extract_alias_list_entities()` | 7 / 7 |
| Surfaced by `extract_alias_comparison_signals()` with expected kind | 7 / 7 |
| Exact unmodified span contains both anchor and related name | 7 / 7 |

### Stage 4 Bundle-Level Effect (No LLM)

Sample mixed French report:

> Nous n'avons pas observé Brume lors de l'incident. Azur n'a pas été utilisé
> contre Ciel. Le logiciel Orage, également connu sous le nom de Pluie, a été
> analysé. Le logiciel Orage, inspiré d’Éclair, partage des routines réseau.

| State | Bundle Objects (`malware` / `tool` / `threat-actor`) | Held (`entity_review`) | Conflict Signals |
| --- | --- | --- | --- |
| Before (English-only denial, `alias_list` forced to `threat_actor`) | `Brume`: `malware`, `Azur`: `malware`, `Orage`: `threat-actor`, `Pluie`: `threat-actor` | none | none |
| After (`hold_denied_names` + context-aware French alias rules) | `Azur`: `malware`, `Orage`: `malware`, `Pluie`: `malware` | `Brume` | `('Orage', 'Éclair', 'comparison_not_alias', 'Orage, inspiré d’Éclair')` |

## Explicit Limits

- **Small hand-authored development suite.** These counts verify deterministic
  rule behavior and guards on synthetic French and English examples; they do
  not establish real-world corpus precision or recall. Final evaluation on an
  annotated corpus belongs to `#933`.
- **Language detection and mixed/unknown scope.** This module applies French
  rules regardless of document-level language classification; unknown/mixed
  language detection and scope warnings remain tracked in
  [language-detection-685.md](language-detection-685.md).
- **OCR quality is separate (`#679`).** Garbled apostrophes, broken diacritics,
  or noisy Tesseract output are not repaired here.
- **UI translation is separate (`#1152`).** This change adds English code,
  reasons, and documentation alongside French extraction patterns only.
- **Deferred bundle revision entry.** Adding these modules to
  `BUNDLE_AFFECTING` in `pipeline/bundle_revisions.py` is intentionally
  deferred while concurrent issue `#1392` owns that file.
- **No automatic entity merge.** Emitted aliases remain at `confidence = 0.55`
  for analyst review, and comparison signals are exposed for `#1384` rather
  than altering STIX relationships or merging objects automatically.
