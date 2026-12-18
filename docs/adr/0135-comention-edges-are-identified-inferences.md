# ADR-0135 — Les arêtes de co-mention (acteur × cible) sont des inférences explicitement identifiées

**Status:** Accepted (tranche le ticket #667, 2026-12-17)
**Date:** 2026-12-17
**Deciders:** maintainer (décision tranchée dans ce ADR, mesure publiée ci-dessous)
**Amends:** ADR-0101 (le produit mono-acteur restait une inférence au label `reported` — « known limit »), ADR-0013 (amendement 2026-10-26), ADR-0093 (le « Why »), ADR-0106 (mécanisme du flag par défaut off)
**Relates to:** issues #666, #670, #709 (dépendances livrées), [ADR-0134](0134-confidence-score-policy.md) (pas de seuil de confiance), [ADR-0111](0111-reviewed-only-export-and-bundle-verdict.md), `docs/contracts.md`, `contract/stix.json`, `docs/eval/relation-fp-taxonomy-2026-12-13.md` (classe `co_mention`)

## Context

Le produit « targets » de Stage 4 relie le seul acteur de menace du rapport à
chaque entrée de ses listes `targeted_countries` et `targeted_sectors`
(origin `targeted_location` dans le ledger).  Les deux listes sont séparées :
**rien dans le rapport ne prouve chaque paire**, et pourtant l'arête partait
avec `x_evidence_label="reported"` seul — un label qui se lit comme
l'assertion du rapport, alors que ce n'est **pas une validation humaine**
(ADR-0101 avait déjà supprimé le produit multi-acteurs pour ce motif et laissé
le cas mono-acteur en « known limit »).  Le score du pilote ne s'étend pas à
tout corpus (ADR-0134 : aucune promesse de précision par tranche de score,
ADR-0094).

Le ticket #667 demande de trancher entre **(a) candidates exclues par défaut**
ou **(b) inférences explicitement identifiées**, en préservant relations
citées, pins explicites et objets baseline, sans seuil de confiance arbitraire,
avec TP/FP/FN publiés par méthode.  La consigne de triage (12 nov 2026) ajoute :
**« Aucun changement de contrat/default adopté par ce ticket seul. »**

## Measurement (protocole ADR-0060, aucune extraction relancée)

Les cinq runs enregistrés sous `data/eval/inhouse-runs` qui ont un bundle
validé (`qualified-vllm-inhouse-1`, `qualified-vllm-inhouse-2`,
`inhouse-bundle-candidate`, `inhouse-bundle-5aa3e32`, `inhouse-bundle-0.6.0`)
prédatent ADR-0101 : leurs bundles portent encore le produit cartésien
multi-acteurs (1 430–1 480 arêtes de co-mention sur les 8 rapports).  Chaque
SRO `relationship` du bundle est classée par `evaluation.calibration.relation_mode`
(la même classification que la commande `calibration`), résolue vers les noms
du gold exactement comme `inhouse.score_bundle`, et matchée contre les
relations « stated » du gold.  Script de mesure : rejouable depuis la racine du
dépôt (`SKIP_HEAVY_MODELS=1 python <script>`, script tenu hors du dépôt avec le
rapport de la feature).

Run de tête `qualified-vllm-inhouse-2` (8 rapports, 287 triplets gold stated,
2 161 triplets shipped ; recoupement avec le `score-bundle.json` enregistré :
tp 128 / fp 2 107 / fn 192, la différence venant de la branche de gold
comptée) :

| méthode (`relation_mode`) | shipped | TP | FP | précision |
|---|---:|---:|---:|---:|
| `co_mention_targets` | 1 385 | **0** | 1 385 | **0.0000** |
| `attack-reference` | 350 | 4 | 346 | 0.0114 |
| `stated` | 333 | 92 | 241 | 0.2763 |
| `indicator_association` | 157 | 35 | 122 | 0.2229 |
| `transitive` | 40 | 3 | 37 | 0.0750 |
| `rule_title` | 3 | 0 | 3 | 0.0000 |
| **toutes méthodes** | 2 161 | 134 | 2 134 | 0.0591 |
| **FN (gold stated, non shipped)** | 157 | | | recall 0.4605 |

`inhouse-bundle-candidate` donne le même ordre de grandeur
(`co_mention_targets` 1 364 / TP 0 / FP 1 364 ; toutes méthodes 2 122 shipped,
TP 140, FP 2 064, FN 151).  Les 1 480 arêtes de co-mention de ces bundles sont
toutes dans les `object_refs` de leur Report.  Lecture : à l'échelle cartésienne
(avant ADR-0101), la co-mention n'a **aucun** TP sur le jeu in-house — cohérent
avec la mesure d'ADR-0101 (1 354 arêtes, 0 match), et avec la réserve d'ADR-0101
(le gold ne tient qu'un `targets`, la figure mesure aussi un écart au gold).

**Contre-factuel de l'option (a)** (mêmes runs, arêtes `co_mention_targets`
retirées de l'export) — `qualified-vllm-inhouse-2` : 807 shipped, TP 130,
FP 677, **P 0.1611**, R 0.4530, FN 157 ; `inhouse-bundle-candidate` : 782
shipped, TP 136, FP 646, **P 0.1739**, R 0.4739, FN 151.  L'exclusion
supprimerait ~1 350 FP à recall égal (la co-mention n'avait aucun TP), mais
sur des runs pré-ADR-0101.

**Effort de revue.** 1 828 des 2 161 arêtes shipped ne sont pas `stated`
(à lire par un analyste).  Sous l'option (a), les 1 354 triplets de co-mention
passeraient de « shipped, non relu » à « candidats retenus » dans le ledger :
mêmes arêtes, même charge de revue, moins de recall.

**Non exécutable ici (identifié, avec sa commande).**  La table par méthode
pour un run **post-ADR-0101** (produit mono-acteur seul, flag on/off) demande de
rejouer l'extraction (les listes `targeted_*` ne sont pas dans les enregistrements
de run) : `python -m evaluation inhouse-run --name inhouse-667-<date>` (poste avec
le provider LLM qualifié, hors `SKIP_HEAVY_MODELS`), puis
`python -m evaluation inhouse-score --name inhouse-667-<date> --from bundle`,
puis le script de mesure ci-dessus sur ce run.  Aucun gain n'est présupposé
d'ici là.

## Decision

**(b) — les arêtes du produit acteur × cible sont des inférences explicitement
identifiées**, jamais des arêtes « reported » non qualifiées ni des candidates
silencieuses.  Mécanisme : un flag de complétion
`"completion": {"comention_identify": true}`, **off par défaut** (comme
`reference`/ADR-0106) — ce ticket seul n'adopte aucun changement de default.

Quand le flag est on, Stage 4b estampille chaque arête du produit présente dans
le graphe (`pipeline/comention_provenance.py`) :

- `x_inference_rule="co-mention:actor-target-lists"` — le préfixe rejoint
  `NOT_STATED_BY_THE_REPORT` : l'arête **sort des `object_refs` du Report** et
  le ledger la marque `outside_report: true`, comme les arêtes MITRE et
  transitives ;
- `x_evidence_label="inferred"` — le grade le plus faible, comme toute
  inférence de Stage 4b ;
- **aucune confidence n'est ajoutée ni modifiée** (le produit n'en embarque
  pas) : pas de seuil arbitraire ; si un score arrivait un jour, le plafond
  existant `co_mention_targets` = 0.89 d'ADR-0134 s'applique, jamais le seuil
  d'auto-accept ;
- le « Why » de la description (ADR-0093) dit explicitement : *Co-mention
  inference (ADR-0135): the report names X among its threat actors and Y among
  its targets, but no sentence of the report states this pair — the two lists
  do not prove each edge, and this link is not a validation by anyone.*

**Préservé par construction** (le prédicat `is_comention_product_edge` exige
`reported` + aucun quote + aucune confidence + aucun `x_inference_rule` +
aucun `x_policy_rule`, et avec les types : source `threat-actor`, cible
`location`/`identity`) : les **relations citées** (une ligne du rapport
porte toujours sa confidence, et sa quote quand le LLM en a copié une), les
**pins explicites** (`x_policy_rule`, label `assessed`), les associations IoC
(confidence 0.8), les arêtes des moteurs (elles ont un `x_inference_rule`), et
les **objets baseline** (ils fusionnent après Stage 4b, jamais vus ici).  Le
passage n'ajoute jamais d'arête : un triplet refusé par un analyste ou retenu
pour revue (`forbidden`) n'est pas dans le graphe et ne peut pas revenir.

Le flag off produit un bundle **identique octet par octet** à l'avant (vérifié
sur le scénario de référence gelé `apt_report` : `test_stage4_reference.py`
reste vert sans régénération).

## Alternatives rejetées

- **(a) Candidates exclues par défaut.**  Le contre-factuel mesuré ci-dessus la
  rend attractive (P 0.059 → 0.161 sur le run pré-ADR-0101), mais (i) la consigne
  de triage interdit à ce ticket seul un changement de default, (ii) la
  mesure date d'avant ADR-0101 et la table post-ADR-0101 n'existe pas encore
  (commande ci-dessus), (iii) exclure par défaut cacherait des liens non
  ambigus (un seul acteur) sans gain mesuré.  L'option (a) reste disponible :
  il suffira de passer le default du flag (ou d'un flag d'exclusion) après la
  mesure post-ADR-0101.
- **(c) Un seuil de confiance sur ces arêtes.**  Refusé : aucun seuil de
  précision n'est promis (ADR-0094) et le produit n'embarque pas de score
  (ADR-0134) ; ajouter un seuil serait un seuil arbitraire.
- **(d) Changer le label par défaut sans flag.**  Refusé : ce serait un
  changement de contrat/default adopté par ce ticket seul, et le bundle gelé
  de `test_stage4_reference.py` deviendrait caduque sans mesure.

## Consequences

- **Default inchangé** : aucun `BUNDLE_AFFECTING` pour ce commit (la référence
  gelée reste valide).  Quand un opérateur active le flag, le bundle change
  (label, `x_inference_rule`, `object_refs` du Report, description) : un
  `BUNDLE_AFFECTING` scoped « mapping » accompagnera ce changement de default.
- **Contrats** : `contract/stix.json` ne bouge pas (`x_evidence_label` et
  `x_inference_rule` sont des `string` ; `inferred` est dans le vocabulaire
  documenté de `docs/contracts.md`).  **Pas de migration** : aucun schéma de
  base n'évolue (les arêtes du produit n'ont pas de ligne DB).  **Rollback** :
  flag off = sortie identique à l'avant (vérifié) ; sinon procédure
  sauvegarde/restauration du bundle selon le ticket.
- **Limites connues** : (i) le produit construit **après** la fusion d'alias
  (deux graphies d'un même acteur ramenées à un par Stage 4b) est ajouté après
  `complete_graph` et n'est pas estampillé au niveau du SRO — sa description
  garde le texte `targeted_location` honnête d'ADR-0101 ; à corriger côté
  Stage 4 (fichier claimé par une autre feature de la vague) ; (ii) avec
  `graph_completion` off (ablation ADR-0059), rien n'est estampillé ; (iii) une
  arête produit dont le verbe a été overridé par un pin garde le verbe épinglé
  mais reste estampillée (détection par les types, pas par le verbe).
- **Tests** : `tests/test_issue_667.py` (20 tests : défaut inchangé, stamping,
  préservation des cités/pins/refus/alias, prédicat, Why, stats) ; suites
  existantes stage4/4b/ledger/lint/justification/decisions/rel_spec :
  152 + 309 tests verts, référence gelée incluse.

## Not measured

La table TP/FP/FN par méthode sur un run post-ADR-0101 avec le flag on
(commande ci-dessus) ; l'effet du flag sur la précision n'existe pas par
construction (les arêtes restent dans le bundle, seules leurs métadonnées de
provenance changent — TP/FP/FN du bundle inchangés, `object_refs` du Report
réduits des seules arêtes estampillées).
