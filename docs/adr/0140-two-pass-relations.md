# ADR-0140 — Extraction des relations en deux temps : paires candidates, puis question fermée par paire (issue #964)

**Status:** Accepted (2026-12-19) — décision en fin de document : rejet motivé de l'adoption par défaut, le switch `TWO_PASS_RELATIONS` est livré en opt-in (défaut `false`), delivered on main with `evaluation/two_pass_964.py` and `tests/test_issue_964.py`
**Date:** 2026-12-19
**Relates to:** issue #964, [ADR-0057](0057-document-level-relation-extraction.md) (passe document 3doc, inchangée ici), [ADR-0060](0060-evaluation-protocol.md) (protocole de mesure), issue #955 (schémas contraints par appel), [ADR-0061](0061-bundle-view-and-mapping-ledger.md) (extensions projet de `stix_rel_spec.py`), [ADR-0082](0082-what-the-model-could-not-decide-waits-for-an-analyst.md) (revue), [ADR-0119](0119-the-assertion-status-of-a-relationship.md) (#954), `pipeline/stage3_llm.py`, `pipeline/orchestrator.py`, `pipeline/stix_rel_spec.py`, `evaluation/two_pass_964.py`, `tests/test_issue_964.py`

## Context

Un appel par morceau demande aujourd'hui cinq choses à la fois au modèle :
relations, entités nouvelles, TTPs, campagne, associations d'IoC
(`_SYSTEM_PROMPT`, 35 verbes autorisés dans l'invite).  Le ticket #964 évalue la
séparation en deux temps, à la façon de l'état de l'art cité (AZERG découpe
détection d'entités / typage / détection de paires liées ; TACTIC-KG montre
qu'une équipe d'agents spécialisés dépasse un appel unique) :

- **étape A** : entités inchangées (étapes 2 + entités nouvelles du LLM) ;
- **étape B** : paires candidates = entités co-présentes dans la même phrase ou
  le même paragraphe, filtrées par ce que STIX 2.1 permet entre leurs types
  (`stix_rel_spec.py`) — le nombre de paires est le coût en appels ;
- **étape C** : question fermée par paire (en petits groupes) : quel verbe parmi
  ceux permis pour CETTE paire — énumération par paire de types, schéma contraint
  #955 — ou « aucun », avec citation verbatim.  « Aucun » est une réponse normale
  et attendue.

Contraintes de compatibilité : mêmes structures de sortie
(`LLMEnrichmentResult`), même vérification 3d ensuite, la passe document (3doc)
reste pour la longue distance.

## Design livré (opt-in, défaut off)

`TWO_PASS_RELATIONS=true` (lu par `two_pass_relations_enabled()`, défaut false)
passe chaque chunk de `enrich_chunk` en `rel_mode="two_pass"` :

1. **Étape A** — l'appel d'extraction garde tout sauf `relationships`/`rel_review` :
   les prompts sont dérivés byte-exact des literals existants
   (`_SYSTEM_PROMPT_TWO_PASS`, `_USER_PROMPT_NO_RELS_TEMPLATE`) et le schéma
   `extraction_response_schema_no_rels()` retire les deux champs (le provider ne
   peut plus les émettre, `additionalProperties: false`).
2. **Étape B** — `candidate_relationship_pairs(text, entities, cap)` : occurrences
   des entités (mentions #966 quand elles existent, sinon scan `MentionIndex`),
   co-présence même phrase d'abord, même paragraphe sinon, filtre
   `specific_verbs_between(stix_a, stix_b)` non vide dans au moins une direction
   (les paires où STIX n'autorise que le `related-to` universel ne valent pas une
   question), tri par proximité puis position, **cap `TWO_PASS_PAIR_CAP` = 24
   paires par chunk**.  L'univers des paires = entités regex du chunk + listes
   gazetteer/CyNER/sémantiques du document (comme reçoit `enrich_chunk`) + entités
   nouvelles de l'appel A localisées par leur citation #966.
3. **Étape C** — `classify_relationship_pairs(text, pairs, llm_fn)` : groupes de
   `TWO_PASS_GROUP_SIZE` = 8 paires par appel ; schéma
   `pair_verdict_response_schema(pairs)` = un branche `anyOf` par (paire,
   direction) dont l'énumération de `verb` est exactement
   `allowed_verbs_between(...) + "aucun"`.  Le verdict `direction="backward"`
   inverse les extrémités ; un verdict dont le verbe n'est pas autorisé dans la
   direction choisie est largué et compté (`pair_verdict_not_allowed`), jamais
   réparé — idem pour une `direction` ou un `evidence_label` hors énumération,
   et pour une citation que le texte ne contient pas (`stated_in`, le même
   contrôle mot à mot que 3d applique aux citations : `pair_verdict_quote_not_in_text`).
   Les verdicts deviennent des `RelationshipExtracted` ordinaires
   (`evidence_text` = la citation), ajoutés à `result.relationships` **avant
   Stage 3d**, qui les vérifie exactement comme les autres (même `_verify_call`,
   même gate egress — `tests/test_egress.py::_GATED_CALL_LLM` inchangé).
4. **Sortie / 3doc** : `LLMEnrichmentResult` inchangé, `_merge_results` inchangé
   (dedup (source, verbe, cible) commun), `enrich_document_relations` (3doc)
   inchangé — il reste la passe longue distance.

Empreinte et checkpoint : `all_prompts_fingerprint()` couvre les 4 nouveaux
blocs de prompt (BASE `8d7fa4eb09fbed5f` → `9388992576561d4b` avec la feature) ;
`stage3_settings()` gagne `rel_mode` + `two_pass {pair_cap, group_size}` et les
schémas `extraction_no_rels`/`pair_verdict` dans `json_schema.calls`, donc un
checkpoint Stage 3 ne reprend jamais à travers le switch.  Stats `llm_stats` :
`pair_candidates`, `pair_over_cap`, `pair_chunks_capped`, `pair_calls`, `pair_pairs`, `pair_call_ok/_unparsed/_failed/
_empty`, `pair_verdict_not_allowed`, `pair_verdict_quote_not_in_text`, `pair_relations`, reprises dans le détail
du rapport d'étape « 3 » (`details["two_pass"]`).  Si la variante est adoptée,
le commit devra être porté dans `BUNDLE_AFFECTING` (scope `extraction`,
`pipeline/bundle_revisions.py` — hors claims de #964, laissé au commit final).

## Measurement

Protocole ADR-0060 : réglage (coût) sur AnnoCTR dev, mesure (P/R) sur le jeu
interne (`evaluation/annoctr.py` : AnnoCTR n'annote aucune relation).  Harnais :
`python -m evaluation.two_pass_964 {cost,run,score}` (nouveau script, `evaluation/
__main__.py` inchangé), sorties dans `data/eval/two-pass-964/` (git-ignoré).

### Coût du modèle de paires (aucun appel LLM, stages 1-2 réels)

`cost` — AnnoCTR dev, 14 rapports / 52 chunks (les 2 plus gros exclus, stage 2c
trop lent en CPU) ; jeu interne, 8 rapports / 122 chunks.  Cap 24, groupe 8 :

| jeu | chunks | paires capées | paires non capées | appels step-C estimés (paires/8) |
|---|--:|--:|--:|--:|
| AnnoCTR dev (14 docs) | 52 | 862 | 2 916 | 116 (~2,2/chunk) |
| interne (8 docs) | 122 | 997 | 1 600 | 165 (~1,4/chunk) |

Lecture : le cap 24 ne garde que 30 % des paires sur dev (62 % sur l'interne) ;
`industroyer2-eset-2022` passe de 681 à 168 paires (cap atteint sur ses 7
chunks).  Coût ajouté par chunk : ~1 extraction (inchangé) + ~1,4 à 2,2 appels de
paires en moyenne — **le two-pass environ triple le nombre d'appels de l'étape 3
par chunk au cap 24**, plus les appels 3d qui portent sur les relations trouvées.
Fichiers : `data/eval/two-pass-964/cost-dev.json`, `cost-inhouse.json`.

### A/B LLM sur le jeu interne (témoin neutre = mode free, mêmes docs, même modèle)

`run --mode free` puis `--mode two_pass` sur 3 rapports internes
(cert-ua, shinyhunters-gcb-2026, industroyer2-eset-2022 ; 63 relations gold
stated au total), modèle `vllm/qwen4-35b-a3b` (serveur vLLM local),
`LLM_TEMPERATURE=0 LLM_SEED=964`.  Budget de base égal par construction : les
deux bras font exactement **17 appels d'extraction** (un par chunk à signaux,
`extraction_calls` identique) ; le bras two_pass ajoute les appels de paires.
`score` compare contre le gold (strict + undirected-untyped, micro), les
relations inventées (prédites hors gold), et le coût contre
`WORKER_JOB_TIMEOUT` (1800 s) :

| bras | P strict | R strict | F1 strict | inventées | appels provider | jetons prompt/completion | secondes (total / max doc) |
|---|--:|--:|--:|--:|--:|--:|--:|
| free (témoin) | 0.105 | 0.190 | **0.136** | 102 | 59 | 240k / 90k | 1522 / 527 |
| two_pass | 0.032 | 0.064 | **0.042** | 122 | 92 (+39 paires) | 296k / 82k | 1659 / 748 |

Par document (strict F1 / undirected-untyped F1) :

| doc | gold | free F1 | two_pass F1 | free u/u | two_pass u/u | appels free→two_pass | s free→two_pass |
|---|--:|--:|--:|--:|--:|--:|--:|
| cert-ua | 35 | 0.102 | 0.054 | 0.644 | 0.324 | 15→26 | 495→748 |
| industroyer2-eset-2022 | 15 | 0.310 | 0.062 | 0.340 | 0.133 | 24→43 | 501→525 |
| shinyhunters-gcb-2026 | 13 | 0.000 | 0.000 | 0.000 | 0.000 | 20→23 | 527→386 |

Détail des paires (étape B/C réelle, cap 24/chunk) : 286 candidates au total
(96 + 22 + 168), 39 appels de paires, 60 relations produites par les paires
(17 + 4 + 39), 6 réponses illisibles (`pair_call_unparsed`), 0 verdict hors
énumération (`pair_verdict_not_allowed`).  Tenue : les deux bras restent sous
`WORKER_JOB_TIMEOUT` (max 748 s < 1800 s).  Fichiers :
`data/eval/two-pass-964/{free,two_pass}/docs/*.json`, `score.json`.

Lecture : sur cet échantillon et ce modèle, le two-pass **perd en précision
(0.105 → 0.032) et en rappel (0.190 → 0.064) tout en coûtant +66 % d'appels**
(59 → 92) et +9 % de secondes ; les relations inventées montent (102 → 122).
Le cap 24/chunk est atteint partout (286 candidates = 24 × ~12 chunks capés),
le modèle répond mal à la question fermée par paire à ce volume, et 3d hérite
d'un plus grand nombre de claims à vérifier.  Aucun des trois documents ne
montre de gain, ni strict ni undirected-untyped.

## Decision

**Rejet motivé de l'adoption par défaut** (le switch `TWO_PASS_RELATIONS` reste
livré, défaut `false`) : sur 3 rapports internes (63 relations gold stated) avec
`vllm/qwen4-35b-a3b` à graine fixée et budget d'extraction égal (17 appels dans
les deux bras), le two-pass fait F1 strict 0.042 contre 0.136 au témoin, avec
+39 appels de paires (+66 %) et +122 relations inventées.  L'état de l'art cité
par le ticket (AZERG) obtient ses F1 84-95 % avec des modèles **ajustés** sur la
tâche de liaison de paires ; un modèle généraliste non ajusté ne rattrape pas
la perte de contexte de l'appel libre.  **Adoption partielle non retenue** :
aucun sous-ensemble de paires de types ne se dégage sur un échantillon aussi
petit.  Le code reste en opt-in pour re-mesurer sur les 5 autres rapports
internes et avec un modèle ajusté ou plus grand.

## Alternatives rejetées

- Un appel par paire (sans groupes) : coût = nb de paires exactement, mais
  overhead d'appel ×1 par paire — rejeté au profit des groupes de 8
  (`TWO_PASS_GROUP_SIZE`), le schéma anyOf par (paire, direction) gardant
  l'énumération fermée par paire.
- Filtrer les paires sur `related-to` aussi : rejeté — le verbe universel §3.7
  est permis entre tous les objets, il ne dit rien de la paire et n'inviterait
  que cette réponse ; le filtre garde les paires avec au moins un verbe
  *spécifique* (`specific_verbs_between`).
- Laisser l'appel d'extraction produire aussi des relations libres en two-pass :
  rejeté — ce serait deux sources concurrentes pour la même tâche et la
  comparaison à budget égal perdrait son sens ; le schéma `extraction_no_rels`
  retire le champ du wire.

## Consequences

- Opt-in : sans `TWO_PASS_RELATIONS`, prompts, schémas, fingerprint et sortie sont
  ceux de BASE (les tests 955/962/670/stage3/orchestrator passent inchangés).
- En two-pass, les relations d'un chunk viennent des questions par paires + de
  3doc ; les paires au-delà du cap par chunk ne sont pas demandées (biais de
  rappel connu, quantifié par le coût non capé ci-dessus).
- Le nombre d'appels 3d peut monter (plus de relations candidates à vérifier) :
  mesuré dans le tableau A/B.

## Not measured / reste ouvert

- A/B sur les 5 autres rapports internes (apt44, cert-polska, greyvibe ×2,
  intelsq1, ~257 relations gold de plus) : non tournés ici (temps LLM, ~2 h
  par bras au rythme mesuré) — le harnais reprend par document
  (`run --mode ... --docs ...` est resumable).
- Le modèle de coût (`cost`) compte les entités pré-LLM ; en run réel les
  entités nouvelles du LLM élargissent l'univers (286 candidates mesurées
  contre ~200 estimées sur les 3 docs) — le cap 24 sature de toute façon.
- Cap 24 / groupe 8 non sweepés : le coût non capé est publié (2 916 paires sur
  dev 14 docs contre 862 capées) pour régler sans relancer les stages 1-2.
- Effet sur `rel_review` (ADR-0082) et sur le bundle final (Stage 4, scope
  `BUNDLE_AFFECTING` si adoption il y avait) : non scoré ici.
- La question par paire a montré 6/39 réponses illisibles avec ce modèle :
  un schéma plus petit (groupe 4) ou un exemple few-shot dans `_PAIR_SYSTEM`
  restent à évaluer si le two-pass est re-mesuré.
