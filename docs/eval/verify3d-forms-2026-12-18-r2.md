# Variantes de forme de la vérification 3d — verify3d-forms-2026-12-18-r2

Date : 2026-12-18. Échantillon : 5 rapports (cert-ua, greyvibe-withsecure-web, industroyer2-eset-2022, intelsq1-day0-html, shinyhunters-gcb-2026), 89 items, seed 962, cap vrai=4 / mutation=3 par catégorie et par document. Mode LLM : `auto` (seed 962, 18 appel(s) au total). Lots mesurés : [40].

Issue #962 — chaque variante est mesurée seule, le témoin neutre (même échantillon, même graine, variante désactivée) est la ligne `temoin`. Une relation fausse « arrêtée » est non retenue (rejetée ou en revue, ADR-0082).

## Tableau des variantes (par catégorie de relation fausse : arrêtées/total)

| Variante | appels | FP arrêtées | vraies retenues |mauvais_sujet|mauvais_objet|mauvais_type|sens_inversé|niee_par_le_texte|co_mention_sans_lien|
|---|--:|--:|--:|---|---|---|---|---|---|
| temoin | 5 | 52/71 | 13/18 | 14/14 | 13/14 | 3/14 | 10/14 | 3/3 | 9/12 |
| multiclass | 5 | 71/71 | 0/18 | 14/14 | 14/14 | 14/14 | 14/14 | 3/3 | 12/12 |
| blind_paragraph | 8 | 65/71 | 5/18 | 14/14 | 14/14 | 10/14 | 12/14 | 3/3 | 12/12 |

## Détail par variante et catégorie (retenus / indéterminés / rejetés)


### temoin — 5 appel(s)

| Catégorie | total | retenus | indéterminés | rejetés |
|---|--:|--:|--:|--:|
| relation_vraie | 18 | 13 | 5 | 0 |
| mauvais_sujet | 14 | 0 | 0 | 14 |
| mauvais_objet | 14 | 1 | 0 | 13 |
| mauvais_type | 14 | 11 | 0 | 3 |
| sens_inversé | 14 | 4 | 2 | 8 |
| niee_par_le_texte | 3 | 0 | 0 | 3 |
| co_mention_sans_lien | 12 | 3 | 2 | 7 |

### multiclass — 5 appel(s)

| Catégorie | total | retenus | indéterminés | rejetés |
|---|--:|--:|--:|--:|
| relation_vraie | 18 | 0 | 16 | 2 |
| mauvais_sujet | 14 | 0 | 3 | 11 |
| mauvais_objet | 14 | 0 | 4 | 10 |
| mauvais_type | 14 | 0 | 10 | 4 |
| sens_inversé | 14 | 0 | 9 | 5 |
| niee_par_le_texte | 3 | 0 | 1 | 2 |
| co_mention_sans_lien | 12 | 0 | 6 | 6 |

### blind_paragraph — 8 appel(s)

| Catégorie | total | retenus | indéterminés | rejetés |
|---|--:|--:|--:|--:|
| relation_vraie | 18 | 5 | 13 | 0 |
| mauvais_sujet | 14 | 0 | 14 | 0 |
| mauvais_objet | 14 | 0 | 14 | 0 |
| mauvais_type | 14 | 4 | 10 | 0 |
| sens_inversé | 14 | 2 | 12 | 0 |
| niee_par_le_texte | 3 | 0 | 3 | 0 |
| co_mention_sans_lien | 12 | 0 | 12 | 0 |

Les verdicts item par item sont dans le JSON à côté de ce rapport.
