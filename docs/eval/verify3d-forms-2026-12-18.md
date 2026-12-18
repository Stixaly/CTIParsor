# Variantes de forme de la vérification 3d — verify3d-forms-2026-12-18

Date : 2026-12-18. Échantillon : 5 rapports (cert-ua, greyvibe-withsecure-web, industroyer2-eset-2022, intelsq1-day0-html, shinyhunters-gcb-2026), 89 items, seed 962, cap vrai=4 / mutation=3 par catégorie et par document. Mode LLM : `auto` (seed 962, 156 appel(s) au total). Lots mesurés : [40, 10, 5, 1].

Issue #962 — chaque variante est mesurée seule, le témoin neutre (même échantillon, même graine, variante désactivée) est la ligne `temoin`. Une relation fausse « arrêtée » est non retenue (rejetée ou en revue, ADR-0082).

## Tableau des variantes (par catégorie de relation fausse : arrêtées/total)

| Variante | appels | FP arrêtées | vraies retenues |mauvais_sujet|mauvais_objet|mauvais_type|sens_inversé|niee_par_le_texte|co_mention_sans_lien|
|---|--:|--:|--:|---|---|---|---|---|---|
| temoin | 5 | 52/71 | 14/18 | 14/14 | 13/14 | 8/14 | 6/14 | 2/3 | 9/12 |
| batch:10 | 10 | 49/71 | 13/18 | 14/14 | 12/14 | 4/14 | 8/14 | 3/3 | 8/12 |
| batch:5 | 19 | 48/71 | 13/18 | 14/14 | 13/14 | 3/14 | 9/14 | 2/3 | 7/12 |
| batch:1 | 89 | 51/71 | 14/18 | 14/14 | 13/14 | 4/14 | 10/14 | 3/3 | 7/12 |
| cite_first | 5 | 48/71 | 13/18 | 14/14 | 13/14 | 3/14 | 6/14 | 2/3 | 10/12 |
| blind | 5 | 64/71 | 7/18 | 14/14 | 13/14 | 10/14 | 14/14 | 2/3 | 11/12 |
| multiclass | 5 | 71/71 | 0/18 | 14/14 | 14/14 | 14/14 | 14/14 | 3/3 | 12/12 |
| paragraph_first | 8 | 53/71 | 15/18 | 13/14 | 13/14 | 5/14 | 11/14 | 3/3 | 8/12 |
| temoin_3e | 5 | 71/71 | 1/18 | 14/14 | 14/14 | 14/14 | 14/14 | 3/3 | 12/12 |
| consensus_review | 5 | 71/71 | 3/18 | 14/14 | 14/14 | 14/14 | 14/14 | 3/3 | 12/12 |

## Détail par variante et catégorie (retenus / indéterminés / rejetés)


### temoin — 5 appel(s)

| Catégorie | total | retenus | indéterminés | rejetés |
|---|--:|--:|--:|--:|
| relation_vraie | 18 | 14 | 4 | 0 |
| mauvais_sujet | 14 | 0 | 0 | 14 |
| mauvais_objet | 14 | 1 | 0 | 13 |
| mauvais_type | 14 | 6 | 0 | 8 |
| sens_inversé | 14 | 8 | 1 | 5 |
| niee_par_le_texte | 3 | 1 | 0 | 2 |
| co_mention_sans_lien | 12 | 3 | 2 | 7 |

### batch:10 — 10 appel(s)

| Catégorie | total | retenus | indéterminés | rejetés |
|---|--:|--:|--:|--:|
| relation_vraie | 18 | 13 | 5 | 0 |
| mauvais_sujet | 14 | 0 | 0 | 14 |
| mauvais_objet | 14 | 2 | 0 | 12 |
| mauvais_type | 14 | 10 | 0 | 4 |
| sens_inversé | 14 | 6 | 0 | 8 |
| niee_par_le_texte | 3 | 0 | 0 | 3 |
| co_mention_sans_lien | 12 | 4 | 2 | 6 |

### batch:5 — 19 appel(s)

| Catégorie | total | retenus | indéterminés | rejetés |
|---|--:|--:|--:|--:|
| relation_vraie | 18 | 13 | 5 | 0 |
| mauvais_sujet | 14 | 0 | 0 | 14 |
| mauvais_objet | 14 | 1 | 0 | 13 |
| mauvais_type | 14 | 11 | 0 | 3 |
| sens_inversé | 14 | 5 | 1 | 8 |
| niee_par_le_texte | 3 | 1 | 0 | 2 |
| co_mention_sans_lien | 12 | 5 | 2 | 5 |

### batch:1 — 89 appel(s)

| Catégorie | total | retenus | indéterminés | rejetés |
|---|--:|--:|--:|--:|
| relation_vraie | 18 | 14 | 4 | 0 |
| mauvais_sujet | 14 | 0 | 2 | 12 |
| mauvais_objet | 14 | 1 | 2 | 11 |
| mauvais_type | 14 | 10 | 1 | 3 |
| sens_inversé | 14 | 4 | 5 | 5 |
| niee_par_le_texte | 3 | 0 | 0 | 3 |
| co_mention_sans_lien | 12 | 5 | 2 | 5 |

### cite_first — 5 appel(s)

| Catégorie | total | retenus | indéterminés | rejetés |
|---|--:|--:|--:|--:|
| relation_vraie | 18 | 13 | 5 | 0 |
| mauvais_sujet | 14 | 0 | 0 | 14 |
| mauvais_objet | 14 | 1 | 0 | 13 |
| mauvais_type | 14 | 11 | 0 | 3 |
| sens_inversé | 14 | 8 | 1 | 5 |
| niee_par_le_texte | 3 | 1 | 0 | 2 |
| co_mention_sans_lien | 12 | 2 | 3 | 7 |

### blind — 5 appel(s)

| Catégorie | total | retenus | indéterminés | rejetés |
|---|--:|--:|--:|--:|
| relation_vraie | 18 | 7 | 11 | 0 |
| mauvais_sujet | 14 | 0 | 14 | 0 |
| mauvais_objet | 14 | 1 | 13 | 0 |
| mauvais_type | 14 | 4 | 10 | 0 |
| sens_inversé | 14 | 0 | 14 | 0 |
| niee_par_le_texte | 3 | 1 | 2 | 0 |
| co_mention_sans_lien | 12 | 1 | 11 | 0 |

### multiclass — 5 appel(s)

| Catégorie | total | retenus | indéterminés | rejetés |
|---|--:|--:|--:|--:|
| relation_vraie | 18 | 0 | 16 | 2 |
| mauvais_sujet | 14 | 0 | 0 | 14 |
| mauvais_objet | 14 | 0 | 1 | 13 |
| mauvais_type | 14 | 0 | 9 | 5 |
| sens_inversé | 14 | 0 | 7 | 7 |
| niee_par_le_texte | 3 | 0 | 1 | 2 |
| co_mention_sans_lien | 12 | 0 | 5 | 7 |

### paragraph_first — 8 appel(s)

| Catégorie | total | retenus | indéterminés | rejetés |
|---|--:|--:|--:|--:|
| relation_vraie | 18 | 15 | 3 | 0 |
| mauvais_sujet | 14 | 1 | 0 | 13 |
| mauvais_objet | 14 | 1 | 0 | 13 |
| mauvais_type | 14 | 9 | 0 | 5 |
| sens_inversé | 14 | 3 | 2 | 9 |
| niee_par_le_texte | 3 | 0 | 0 | 3 |
| co_mention_sans_lien | 12 | 4 | 2 | 6 |

### temoin_3e — 5 appel(s)

| Catégorie | total | retenus | indéterminés | rejetés |
|---|--:|--:|--:|--:|
| relation_vraie | 18 | 1 | 0 | 17 |
| mauvais_sujet | 14 | 0 | 0 | 14 |
| mauvais_objet | 14 | 0 | 0 | 14 |
| mauvais_type | 14 | 0 | 0 | 14 |
| sens_inversé | 14 | 0 | 0 | 14 |
| niee_par_le_texte | 3 | 0 | 0 | 3 |
| co_mention_sans_lien | 12 | 0 | 0 | 12 |

### consensus_review — 5 appel(s)

| Catégorie | total | retenus | indéterminés | rejetés |
|---|--:|--:|--:|--:|
| relation_vraie | 18 | 3 | 15 | 0 |
| mauvais_sujet | 14 | 0 | 14 | 0 |
| mauvais_objet | 14 | 0 | 14 | 0 |
| mauvais_type | 14 | 0 | 14 | 0 |
| sens_inversé | 14 | 0 | 14 | 0 |
| niee_par_le_texte | 3 | 0 | 3 | 0 |
| co_mention_sans_lien | 12 | 0 | 12 | 0 |

Les verdicts item par item sont dans le JSON à côté de ce rapport.

## Re-mesure (r2)

`multiclass` a été re-mesuré avec le schéma corrigé (`required` suivant le
champ `verdict`) et la combinaison `blind` + `paragraph_first` a été mesurée
sur le même échantillon (seed 962) : voir
[verify3d-forms-2026-12-18-r2.md](verify3d-forms-2026-12-18-r2.md) — multiclass
71/71 FP arrêtées mais 0/18 vraies retenues ; blind+paragraph 65/71 FP pour
8 appels, 5/18 vraies retenues (13 en revue).
