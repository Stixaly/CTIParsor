# Banc de mesure des barrières anti-hallucination — verifier-bench-2026-12-13

> **Correction, 2026-12-28.** The figures of 3d and 3e below are not reliable. The bench sent each prompt cut at 32,000
> characters. On the three longest reports, the model did not receive the relationships to judge nor the answer format,
> which come last. A new measurement replaces them (#960).

Date : 2026-12-13. Gold : inhouse sous `data/eval/inhouse` — 8 rapports, 1816 items (308 relations vraies, 1508 mutations), 36 cas negatives. Mode LLM : `auto` (58 appel(s)).

MESURE SEULE (issue #960) : aucun `pipeline/` modifié, aucun seuil changé, aucun changement de bundle. Une barrière `non mesurée` est un état affiché, jamais un score.

## P/R/F1 par barrière

Retenu = la barrière laisse passer la relation (3b : les deux extrémités dans le texte ; 3d : vérifiée avec une quote dans le texte ; 3e : corroborée par le second modèle). Indéterminé (3d, ADR-0082) et non corroboré (3e) comptent comme non retenus.

| Barrière | État | TP | FP | FN | Précision | Rappel | F1 |
|---|---|--:|--:|--:|--:|--:|--:|
| 3b | mesurée | 281 | 1121 | 27 | 0.200 | 0.912 | 0.329 |
| 3d | mesurée | 76 | 111 | 232 | 0.406 | 0.247 | 0.307 |
| 3e | mesurée | 21 | 5 | 287 | 0.808 | 0.068 | 0.126 |

## Comptage par catégorie

| Catégorie | total | vraies | fausses |
|---|--:|--:|--:|
| relation_vraie | 308 | 308 | 0 |
| mauvais_sujet | 317 | 0 | 317 |
| mauvais_objet | 286 | 0 | 286 |
| mauvais_type | 320 | 0 | 320 |
| sens_inversé | 317 | 0 | 317 |
| niee_par_le_texte | 12 | 0 | 12 |
| co_mention_sans_lien | 256 | 0 | 256 |

## Matrice barrière × catégorie (retenus / non retenus)

| Catégorie | 3b retenu | 3b non retenu | 3d retenu | 3d non retenu | 3e retenu | 3e non retenu |
|---|---|---|---|---|---|---|
| relation_vraie | 281 | 27 | 76 | 232 | 21 | 287 |
| mauvais_sujet | 163 | 154 | 9 | 308 | 0 | 317 |
| mauvais_objet | 122 | 164 | 5 | 281 | 2 | 284 |
| mauvais_type | 293 | 27 | 33 | 287 | 0 | 320 |
| sens_inversé | 290 | 27 | 22 | 295 | 0 | 317 |
| niee_par_le_texte | 12 | 0 | 0 | 12 | 0 | 12 |
| co_mention_sans_lien | 241 | 15 | 42 | 214 | 3 | 253 |

## Re-baseline — F1 relations du code actuel sur le gold

**Mesuré** — run `inhouse-ref-20261213-qwen4`, 8 rapports scorés (échoués : 0, sans résultat : 0). Relations stricts : TP 48, FP 603, FN 272 — P 0.074, R 0.150, **F1 0.099**.

_même branche relations que inhouse.score, côté stated (triples stricts, bundle_relations si le run en a; enrichments exclus, issue #933)._

## Par document

| Rapport | items | 3b retenus | 3d retenus | 3e retenus |
|---|--:|--:|--:|--:|
| apt44-mandiant-2024 | 643 | 535 | 0 | 0 |
| cert-polska-energy-2025 | 154 | 102 | 0 | 0 |
| cert-ua | 223 | 188 | 68 | 0 |
| greyvibe-withsecure-2026 | 401 | 263 | 0 | 0 |
| greyvibe-withsecure-web | 216 | 172 | 74 | 20 |
| industroyer2-eset-2022 | 95 | 82 | 22 | 5 |
| intelsq1-day0-html | 10 | 4 | 4 | 1 |
| shinyhunters-gcb-2026 | 74 | 56 | 19 | 0 |

Les items détaillés (triple, catégorie, verdicts) sont dans le JSON à côté de ce rapport.
