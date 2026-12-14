# Banc de mesure — passe 3t, type des entités nommées vérifié avec citation — entity-type-citation-2026-12-14

Date : 2026-12-14. Gold : inhouse sous `/mnt/c/Users/parra/Documents/tools-NLP/CTIParsor-wt/949/data/eval/inhouse` — 8 rapports, 483 candidats (258 types vrais, 225 faux).

Bras LLM : `off` — témoin neutre (passe désactivée). Graine : LLM_SEED=13 ; provider vllm / modèle qwen4-35b-a3b (une IP littérale, aucune résolution DNS).

MESURE SEULE (issue #949) : aucun `pipeline/` modifié, aucun seuil changé. `non mesuré` est un état affiché, jamais un score.

**Critère d'adoption fixé avant la mesure** (ADR-0121) : défaut ON si (a) fausses_retenues_auto <= 50 % de fausses_retenues_off, (b) correctes_perdues_auto <= 5 % des type_vrai, (c) appels/candidat <= 0,10.

## Dénominateurs par type revendiqué

| Type | items | vrais | faux | correctes retenues | correctes perdues (revue) | correctes retypées | fausses retenues | fausses écartées | retenues pour revue |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| campaign | 63 | 12 | 51 | 12 | 0 | 0 | 51 | 0 | 0 |
| malware | 161 | 104 | 57 | 104 | 0 | 0 | 57 | 0 | 0 |
| threat_actor | 83 | 23 | 60 | 23 | 0 | 0 | 60 | 0 | 0 |
| tool | 176 | 119 | 57 | 119 | 0 | 0 | 57 | 0 | 0 |

## Global

- candidats : 483 (258 vrais, 225 faux)
- correctes retenues : 258 ; perdues (retenues pour revue) : 0 ; retypées : 0
- fausses retenues : 225 ; fausses écartées (revue ou retypées) : 0
- retenues pour revue au total : 0

## Coût

- appels LLM : 0 (échoués : 0, réponses coupées : 0) — 0.0 appel(s)/candidat
- jetons : 0 prompt + 0 sortie
- durée de la passe : 0.008 s
- candidats : 483 ; exemptés (gazetteer non ambigu, un id MITRE + un type) : 0 ; vérifications ok/unparsed/failed : 0/0/0 ; held : 0

## Exemption gazetteer (un id MITRE, un type — #949 point 4)

- candidats du gold que l'exemption épargnerait en production : 42 sur 258 types vrais (0.1628)
  par rapport : apt44-mandiant-2024=15, cert-polska-energy-2025=13, cert-ua=3, greyvibe-withsecure-2026=5, greyvibe-withsecure-web=1, industroyer2-eset-2022=5, intelsq1-day0-html=0, shinyhunters-gcb-2026=0

Les items détaillés (nom, type revendiqué, catégorie, verdict, raison) sont dans le JSON à côté.