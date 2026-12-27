# Courbe de fiabilité de la confiance (2026-12-17)

Issue #934, ADR-0134. Toute la mesure vient de la commande, depuis des runs existants, sans aucune extraction relancée (`SKIP_HEAVY_MODELS=1`) :

```
python -m evaluation calibration --name nerswap-e2e-cand          # AnnoCTR dev (16 rapports)
python -m evaluation calibration --name ner-train-raw-1ef9638      # AnnoCTR train (70 rapports)
python -m evaluation calibration --inhouse qualified-vllm-inhouse-1   # jeu interne, bundles (8 rapports)
python -m evaluation calibration --inhouse inhouse-bundle-candidate   # run du 0,347 publié (2026-11)
```

Rapports JSON : `data/eval/calibration-<run>.json` (git-ignoré) ; table isotonique apprise sur AnnoCTR train+dev puis mesurée sur le jeu interne : `data/eval/calibration-isotonic-934.json`.

> **Correction du 2026-12-26 (#1580, #1581).** Les couches `iocs`, `malware` et `threat_actor`, et tous les totaux d'auto-accept de cette page, sont trop hauts. L'outil comptait comme correct tout IoC absent du gold, et chaque répétition d'une entité déjà trouvée. Les runs sont les mêmes ; seul l'étiquetage change, et il suit maintenant `inhouse.score` et `metrics.score_entities`. Les tableaux plus bas gardent les valeurs du 2026-12-17.
>
> | run | couche | précision publiée | précision corrigée | ECE corrigée |
> |---|---|---:|---:|---:|
> | qualified-vllm-inhouse-1 | iocs | 427/435 (0,982) | 169/427 (0,396) | 0,604 |
> | qualified-vllm-inhouse-1 | malware | 115/428 (0,269) | 96/428 (0,224) | 0,598 |
> | qualified-vllm-inhouse-1 | threat_actor | 29/77 (0,377) | 19/77 (0,247) | 0,602 |
> | inhouse-bundle-candidate | iocs | 320/328 (0,976) | 160/320 (0,500) | 0,500 |
> | inhouse-bundle-candidate | malware | 117/417 (0,281) | 98/417 (0,235) | 0,597 |
> | inhouse-bundle-candidate | threat_actor | 29/78 (0,372) | 20/78 (0,256) | 0,596 |
> | inhouse-bundle-candidate | tool | 65/95 (0,684) | 63/95 (0,663) | 0,280 |
> | AnnoCTR dev | malware | 36/93 (0,387) | 34/93 (0,366) | 0,441 |
> | AnnoCTR dev | threat_actor | 15/31 (0,484) | 14/31 (0,452) | 0,436 |
> | AnnoCTR train | malware | 175/718 (0,244) | 153/718 (0,213) | 0,633 |
> | AnnoCTR train | threat_actor | 85/476 (0,179) | 63/476 (0,132) | 0,730 |
>
> | auto-accept à 0,90, après plafonds | publié | corrigé |
> |---|---|---|
> | AnnoCTR dev | 47/83 (0,566) | 44/83 (0,530) |
> | AnnoCTR train | 365/759 (0,481) | 343/759 (0,452) |
> | qualified-vllm-inhouse-1 | 640/936 (0,684) | 372/928 (0,401) |
> | inhouse-bundle-candidate | 540/823 (0,656) | 370/815 (0,454) |
> | qualified-vllm-inhouse-1, avec tables isotoniques | 513/706 (0,727) | 255/698 (0,365) |
>
> **Ce qui ne tient plus.** La couche IoC n'est pas calibrée : 0,40 à 0,50 de précision pour une confiance de 1,0. Les tables isotoniques ne font plus monter la précision du palier 0,90 ; elles la font baisser de 0,401 à 0,365, parce qu'elles sortent des entités et gardent tous les IoC.
>
> **Ce qui tient.** Les couches `relations`, `techniques`, `identity`, `location` et `campaign` ne changent pas, donc le plafond par mode de production (ADR-0134), mesuré sur les relations, non plus.

**Unité.** Un élément = une entité du run (avec sa source de production et sa confiance), une technique prédite, ou une relation distincte du bundle exporté (attributs de la première occurrence, dans l'ordre du bundle). **Correct** : entité partageant une forme normalisée avec une entité gold de même type (paire stricte de `metrics.score_entities`) ; IoC refangé/normalisé présent dans le gold `iocs` (moins les `observables` gold) ; technique dont le parent canonique est une technique gold ; relation dont le triplet normalisé (extrémités résolues aux noms gold, comme `inhouse.score_bundle`) est un triplet gold *stated*. **Tranches** de confiance 0-100 par dizaines, `90-100` au-dessus de 0,90, `none` sans score. **ECE** = Σ (n/N)·|précision − conf moy/100| sur les éléments scorés.

**Disponibilité.** Les runs AnnoCTR n'écrivent pas de bundle : la couche relations n'y a pas de confiance enregistrée (mesurée sur les runs internes à bundles uniquement). AnnoCTR n'annote pas de couche IoC : la couche iocs n'est mesurée que sur le jeu interne. Les techniques LLM (lignes `ttps`) n'ont pas de confiance enregistrée dans les runs (`none`) ; seules les techniques avec une ligne entité (source `ioc`, confiance 1,0) ont un score.

## AnnoCTR dev — run `nerswap-e2e-cand` (16 rapports)

| couche | n | correct | précision | ECE |
|---|---:|---:|---:|---:|
| identity | 80 | 29 | 0.3625 | None |
| location | 76 | 40 | 0.5263 | 0.1716 |
| malware | 93 | 36 | 0.3871 | 0.4188 |
| techniques | 175 | 102 | 0.5829 | 0.6522 |
| threat_actor | 31 | 15 | 0.4839 | 0.3939 |
| tool | 38 | 12 | 0.3158 | 0.445 |

| couche | source | tranche | n | correct | précision | conf moy |
|---|---|---|---:|---:|---:|---:|
| identity | llm | none | 80 | 29 | 0.362 |  |
| location | llm | none | 14 | 6 | 0.429 |  |
| location | spacy | 70-79 | 62 | 34 | 0.548 | 72.0 |
| malware | cyner | 70-79 | 10 | 1 | 0.100 | 74.8 |
| malware | cyner | 80-89 | 8 | 3 | 0.375 | 83.1 |
| malware | cyner | 90-100 | 8 | 2 | 0.250 | 94.8 |
| malware | gazetteer | 80-89 | 10 | 2 | 0.200 | 88.0 |
| malware | gazetteer | 90-100 | 28 | 24 | 0.857 | 92.0 |
| malware | llm | none | 4 | 2 | 0.500 |  |
| malware | spacy | 60-69 | 25 | 2 | 0.080 | 60.0 |
| techniques | ioc | 90-100 | 23 | 8 | 0.348 | 100.0 |
| techniques | unrecorded | none | 152 | 94 | 0.618 |  |
| threat_actor | cyner | 70-79 | 3 | 0 | 0.000 | 78.7 |
| threat_actor | cyner | 80-89 | 5 | 3 | 0.600 | 87.3 |
| threat_actor | cyner | 90-100 | 5 | 3 | 0.600 | 96.9 |
| threat_actor | gazetteer | 80-89 | 6 | 2 | 0.333 | 88.0 |
| threat_actor | gazetteer | 90-100 | 5 | 4 | 0.800 | 92.0 |
| threat_actor | llm | none | 7 | 3 | 0.429 |  |
| tool | gazetteer | 80-89 | 2 | 2 | 1.000 | 88.0 |
| tool | gazetteer | 90-100 | 14 | 6 | 0.429 | 92.0 |
| tool | llm | none | 22 | 4 | 0.182 |  |

**Auto-accept à 0,90 (dev)** : n=83, correct=47, précision=0.5663 — par couche {'malware': {'n': 36, 'correct': 26}, 'tool': {'n': 14, 'correct': 6}, 'threat_actor': {'n': 10, 'correct': 7}, 'techniques': {'n': 23, 'correct': 8}}.

## AnnoCTR train — run `ner-train-raw-1ef9638` (70 rapports)

| couche | n | correct | précision | ECE |
|---|---:|---:|---:|---:|
| location | 325 | 143 | 0.44 | 0.28 |
| malware | 718 | 175 | 0.2437 | 0.6028 |
| techniques | 212 | 187 | 0.8821 | 0.1179 |
| threat_actor | 476 | 85 | 0.1786 | 0.6839 |
| tool | 36 | 5 | 0.1389 | 0.7723 |

**Auto-accept à 0,90 (train)** : n=759, correct=365, précision=0.4809 — par couche {'threat_actor': {'n': 194, 'correct': 42}, 'malware': {'n': 325, 'correct': 133}, 'tool': {'n': 28, 'correct': 3}, 'techniques': {'n': 212, 'correct': 187}}.

## Jeu interne — run `qualified-vllm-inhouse-1` (8 rapports, bundles exportés)

| couche | n | correct | précision | ECE |
|---|---:|---:|---:|---:|
| campaign | 8 | 1 | 0.125 | None |
| iocs | 435 | 427 | 0.9816 | 0.0184 |
| malware | 428 | 115 | 0.2687 | 0.5572 |
| relations | 2235 | 128 | 0.0573 | 0.7116 |
| techniques | 300 | 206 | 0.6867 | 0.32 |
| threat_actor | 77 | 29 | 0.3766 | 0.5364 |
| tool | 100 | 65 | 0.65 | 0.28 |

Toutes tranches, toutes couches :

| couche | source | tranche | n | correct | précision | conf moy |
|---|---|---|---:|---:|---:|---:|
| campaign | llm | none | 8 | 1 | 0.125 |  |
| iocs | ioc | 90-100 | 435 | 427 | 0.982 | 100.0 |
| malware | cyner | 70-79 | 79 | 10 | 0.127 | 75.0 |
| malware | cyner | 80-89 | 83 | 15 | 0.181 | 85.6 |
| malware | cyner | 90-100 | 109 | 52 | 0.477 | 94.5 |
| malware | gazetteer | 80-89 | 11 | 1 | 0.091 | 88.0 |
| malware | gazetteer | 90-100 | 29 | 20 | 0.690 | 92.0 |
| malware | llm | none | 33 | 15 | 0.455 |  |
| malware | spacy | 60-69 | 84 | 2 | 0.024 | 60.0 |
| relations | attack-reference | 80-89 | 347 | 1 | 0.003 | 85.0 |
| relations | co_mention_targets | none | 1379 | 0 | 0.000 |  |
| relations | indicator_association | 80-89 | 157 | 35 | 0.223 | 80.0 |
| relations | rule_title | 90-100 | 3 | 0 | 0.000 | 90.0 |
| relations | stated | 50-59 | 1 | 0 | 0.000 | 50.0 |
| relations | stated | 70-79 | 6 | 0 | 0.000 | 70.8 |
| relations | stated | 80-89 | 55 | 6 | 0.109 | 81.0 |
| relations | stated | 90-100 | 271 | 86 | 0.317 | 93.2 |
| relations | transitive | 70-79 | 14 | 0 | 0.000 | 74.0 |
| relations | transitive | 80-89 | 2 | 0 | 0.000 | 81.0 |
| techniques | ioc | 90-100 | 50 | 34 | 0.680 | 100.0 |
| techniques | unrecorded | none | 250 | 172 | 0.688 |  |
| threat_actor | alias_list | 50-59 | 5 | 0 | 0.000 | 55.0 |
| threat_actor | cyner | 70-79 | 12 | 3 | 0.250 | 76.0 |
| threat_actor | cyner | 80-89 | 24 | 7 | 0.292 | 85.0 |
| threat_actor | cyner | 90-100 | 14 | 4 | 0.286 | 93.2 |
| threat_actor | gazetteer | 80-89 | 3 | 2 | 0.667 | 88.0 |
| threat_actor | gazetteer | 90-100 | 3 | 2 | 0.667 | 92.0 |
| threat_actor | llm | none | 16 | 11 | 0.688 |  |
| tool | gazetteer | 80-89 | 5 | 4 | 0.800 | 88.0 |
| tool | gazetteer | 90-100 | 25 | 15 | 0.600 | 92.0 |
| tool | llm | none | 70 | 46 | 0.657 |  |

## La tranche 90–100 des relations, avant/après correction

Le run `inhouse-bundle-candidate` (1.0 candidate, fe0b0f3) reproduit exactement la figure publiée dans [relation-false-positives-2026-11.md](relation-false-positives-2026-11.md) : **268 relations trouvées en 90–100, 93 correctes, précision 0,347** (265 `stated` à 0,351 + 3 `rule_title` à 0,0).

| run | tranche 90–100 relations | avant | après plafond par mode |
|---|---|---|---|
| inhouse-bundle-candidate | n/correct (précision) | 268/93 (0.347) : rule_title 3/0, stated 265/93 | 265/93 (0.351) : stated 265/93 |
| qualified-vllm-inhouse-1 | n/correct (précision) | 274/86 (0.314) : rule_title 3/0, stated 271/86 | 271/86 (0.317) : stated 271/86 |

La correction adoptée en code est le **plafond par mode de production** (ADR-0134) : une relation que le rapport n'énonce pas dans une phrase citée (règle de détection, inférence 4b, pin de policy, produit de co-mention) ne porte jamais une confiance ≥ 0,90. Sur le jeu interne, les 3 arêtes `rule_title` à 90 passent à 89 et sortent du palier d'auto-accept ; les relations `stated` gardent le score du LLM. **Précision de la tranche 90–100 des relations : 0,347 → 0,351** (`inhouse-bundle-candidate`), 0,314 → 0,317 (`qualified-vllm-inhouse-1`) — la correction retire du palier 0,90 les arêtes inférées (toutes incorrectes), pas les arêtes énoncées.

## Correction isotonique apprise sur AnnoCTR train+dev, mesurée sur le jeu interne (disjoint)

Tables apprises sur `ner-train-raw-1ef9638` + `nerswap-e2e-cand` (2 260 items AnnoCTR), jamais sur le jeu de mesure, puis appliquées aux 3 583 items du run `qualified-vllm-inhouse-1` :

| (couche, source) | blocs (lo–hi, n, taux) |
|---|---|
| location|spacy | 0.72–0.72, n=387, 0.457 |
| malware|cyner | 0.70–0.70, n=1, 0.000 ; 0.70–0.70, n=1, 0.000 ; 0.70–0.70, n=1, 0.000 ; 0.70–0.70, n=1, 0.000 ; 0.71–0.71, n=1, 0.000 ; 0.71–0.71, n=1, 0.000 … |
| malware|gazetteer | 0.88–0.88, n=51, 0.176 ; 0.92–0.92, n=148, 0.784 |
| malware|spacy | 0.60–0.60, n=122, 0.066 |
| techniques|ioc | 1.00–1.00, n=235, 0.830 |
| threat_actor|alias_list | 0.55–0.55, n=6, 0.000 |
| threat_actor|cyner | 0.70–0.70, n=1, 0.000 ; 0.70–0.70, n=1, 0.000 ; 0.70–0.70, n=2, 0.000 ; 0.70–0.70, n=1, 0.000 ; 0.70–0.70, n=1, 0.000 ; 0.70–0.75, n=54, 0.093 … |
| threat_actor|gazetteer | 0.88–0.88, n=29, 0.517 ; 0.92–0.92, n=43, 0.884 |
| tool|gazetteer | 0.88–0.92, n=52, 0.250 |

| couche | précision | ECE avant | ECE après |
|---|---:|---:|---:|
| iocs | 0.9816 | 0.0184 | 0.0184 |
| malware | 0.2687 | 0.5572 | 0.1144 |
| threat_actor | 0.3766 | 0.5364 | 0.1626 |
| tool | 0.65 | 0.28 | 0.3833 |
| campaign | 0.125 |  |  |
| techniques | 0.6867 | 0.32 | 0.1498 |
| relations | 0.0573 | 0.7116 | 0.7116 |

| auto-accept à 0,90 (jeu interne) | n | correct | précision |
|---|---:|---:|---:|
| avant | 939 | 640 | 0.6816 |
| après (tables AnnoCTR + plafonds) | 706 | 513 | 0.7266 |

## Effet sur l'auto-accept à 0,90

| run | avant n/correct (précision) | après plafonds n/correct (précision) |
|---|---|---|
| AnnoCTR dev | 83/47 (0.5663) | 83/47 (0.5663) |
| AnnoCTR train | 759/365 (0.4809) | 759/365 (0.4809) |
| inhouse qualified-vllm-inhouse-1 | 939/640 (0.6816) | 936/640 (0.6838) |
| inhouse-bundle-candidate | 826/540 (0.6538) | 823/540 (0.6561) |

Avec les tables isotoniques apprises sur AnnoCTR en plus des plafonds (jeu interne) : 939/640 (0.6816) → 706/513 (0.7266) — les 233 éléments d'entités dont le score calibré tombe sous 0,90 sortent du palier, la précision du palier monte de 0,682 à 0,727. Les IoC (confiance 1,0, précision mesurée 0,982) restent bien calibrés et restent dans le palier.

## Lecture

- La confiance **n'est pas une probabilité calibrée** : ECE 0,69–0,71 sur les relations, 0,53–0,56 sur malware/threat_actor (jeu interne) ; seule la couche IoC est à peu près calibrée (ECE 0,02, précision 0,98 à confiance 1,0).
- La tranche 90–100 des relations est à **0,347** de précision (run 2026-11), **0,317** sur le run qualifié 2026-11-14 : elle est faite presque entièrement de relations `stated` notées 0,9–1,0 par le LLM ; les arêtes inférées (attack-reference 0,006, transitive ≈ 0, co-mention 0,0) sont en dessous.
- Au palier d'auto-accept 0,90, la précision mesurée est **0,57 (AnnoCTR dev)**, **0,48 (train)**, **0,65–0,68 (jeu interne)** — jamais 0,90.
- Correction adoptée : plafond par mode de production en code (stage 4 / 4b), mesurée avant/après ci-dessus. **Non corrigé en code** : le score des relations `stated` et des entités — une table isotonique apprise sur le jeu de mesure serait interdite, et aucune confiance de relation n'existe sur AnnoCTR pour l'apprendre ; la table apprise sur AnnoCTR train+dev est publiée ici comme mesure (ADR-0134) sans être  câblée au runtime. ADR-0094 interdit de promettre un seuil de précision : aucun seuil n'est promis.

## Étude suivante (2026-12-27)

[selective-export-934.md](selective-export-934.md) ajuste plusieurs estimateurs sur les relations et les juge sur des
événements qu'ils n'ont jamais vus. Aucun ne trie mieux que le score livré de façon démontrée. Toutes les relations de son
run ont aussi été lues dans les rapports : la précision de la tranche 90-100 y est de 0,41 selon l'annotation et de 0,80
selon les lecteurs, car l'annotation laisse de côté des types entiers de relations.
