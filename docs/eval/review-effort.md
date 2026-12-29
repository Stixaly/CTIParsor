# Mesure initiale de l'effort de revue (issue #946, tranche 1.2)

Mesure du 2026-12-22. Tranche 1.2 seulement : définir les indicateurs, les calculer
depuis le journal existant, produire un premier tableau sur une base réelle. Le
pilote avant/après revue (1.3) est hors tranche. Aucune donnée ne sort de
l'installation : la commande ouvre la base en **lecture seule**
(`SET default_transaction_read_only = on` sur la session).

## Commande

```
python -m evaluation review-effort --db postgresql://user:pass@host/db \
    [--gold data/eval/inhouse] [--pause-threshold 300] [--job <id>] \
    [--json PATH] [--markdown PATH]
```

Un rapport (job) par ligne : décisions journalisées (accept / refus / reset), part
des lignes décidées en lot (`human_bulk`), ajouts manuels, modifications, durée
de revue (span, temps actif, pauses — un écart > `--pause-threshold` secondes entre
deux décisions humaines est une pause), et, quand le nom du fichier correspond à un
document du gold, la précision/le rappel du bundle **après revue** (`accepted = 1`).

## Le détail d'une revue (complété le 2026-12-27)

Pour chaque rapport, `--json` donne aussi :

| Champ | Ce qu'il dit |
|---|---|
| `ordre` | les gestes de l'analyste dans leur ordre : moment, action, type visé. Un lot fait un geste et plusieurs décisions |
| `corrections_par_type` | par type d'entité et de relation : refus, refus annulés, modifications |
| `fiches` | les fiches décidées une à une, celles décidées seulement en lot, et le total |
| `ajouts` | les entités ajoutées, avec ou sans un passage du rapport |
| `corrections_repetees` | la même fiche décidée ou modifiée plusieurs fois, à part des ajouts |

Aucune valeur extraite du rapport n'est dans ce détail.

### La qualité d'un bundle exporté (2026-12-28)

```
python -m evaluation review-effort --bundle export.json --doc <doc_id> [--gold data/eval/inhouse] [--json PATH]
```

La commande note le fichier exporté contre l'annotation du rapport : IoC, entités, techniques et relations. Elle
n'ouvre pas de base. Avec un export fait avant la première décision et un autre après la dernière, on obtient la
qualité avant et après la revue. Le tableau par rapport, lui, compte les lignes acceptées de la base, pas le bundle.

**Correction d'un comptage.** La page de revue accepte et refuse par la même route que les modifications. L'ancien
nombre de « modifications » comptait donc aussi les décisions. Une requête faite à moins de 5 secondes d'une décision
sur la même fiche est maintenant comptée une seule fois, comme décision.

### Ce qui n'est pas mesurable

- **Les fiches examinées.** Ouvrir une fiche sans décider ne laisse aucune trace. Les fiches décidées une à une donnent
  un minimum. Une fiche acceptée en lot n'est pas une fiche lue.
- **L'ordre d'affichage.** La base garde l'ordre des décisions, pas celui des fiches à l'écran (tri, filtres).
- **Ce qui a été modifié.** Le journal d'audit dit quelle fiche a changé et quand, pas quel champ.
- **La relation ajoutée.** Une relation n'a pas de source « manuelle » : seul le nombre de requêtes d'ajout est connu.
- **Le lien avec les erreurs les plus coûteuses (#666, #667).** Il faut savoir quel refus corrige quelle erreur, donc
  des revues humaines et des cas arbitrés. La base de mesure n'en contient aucun.

Trois sessions de revue ont eu lieu le 2026-12-29, selon les règles fixées d'avance dans
[review-pilot-protocol.md](review-pilot-protocol.md). Leurs résultats sont dans
[review-pilot-results-946.md](review-pilot-results-946.md).

## Horodatage des décisions : constat (preuve)

**Oui pour les décisions (accept/refus/reset, y compris en lot) — aucune migration
requise pour cette mesure :**

- `api/migrations/v0006_decision_provenance.py:42-52` : table `review_decisions`
  avec `created_at TEXT NOT NULL` ;
- `pipeline/decisions.py`, `record()` (~lignes 318-341) : un seul statement qui
  fait `UPDATE ... SET accepted=?, decision_origin=?, decided_at=? ...` **et**
  insère dans le journal avec `created_at = decided_at` — la ligne et le journal ne
  peuvent pas diverger ;
- `api/routes/entities.py:295-299, 320-322, 381-384` et
  `api/routes/relationships.py:340-342, 499-504` : tous les appels passent
  `decided_at=now_iso()`, et `api/db.py:173-175` : `now_iso()` = UTC ISO 8601.

La durée d'une session de revue se reconstitue donc depuis le journal :
première → dernière décision `human`/`human_bulk` d'un job, pauses = écarts > seuil.

**Non pour les ajouts manuels et les simples corrections**, qui ne passent pas par
`record()` : `api/routes/entities.py:140-173` (`create_entity`) insère
`source='manual', accepted=NULL` sans ligne de journal ni horodatage de ligne, et
`update_entity` (~lignes 175-310) fait un `UPDATE entities SET ...` sans horodatage
(sauf quand la correction confirme une ligne auto-acceptée, `decisions.edit_confirms`).
Seul `audit_events.at` (`api/migrations/v0020_audit.py`) les horodate, quand la
table existe et n'est pas purgée. La commande les compte via `audit_events` quand
présente, sinon les ajouts manuels d'entités via `entities.source='manual'`, et
affiche `-` pour les modifications.

## Corpus et commandes (base réelle)

Base de mesure locale `ctiparsor_measure` (lecture seule) : 7 rapports en
`for_review`, 392 décisions journalisées, **toutes `auto_policy`** (aucune décision
humaine enregistrée à ce jour). Gold : `data/eval/inhouse` (8 rapports annotés) ;
correspondance par nom de fichier normalisé (`Industroyer2.txt` → doc
`industroyer2-eset-2022`, 2 rapports sur 7).

```
cd <worktree>
SKIP_HEAVY_MODELS=1 python -m evaluation review-effort \
    --db postgresql://ctiparsor:ctitest@127.0.0.1:5433/ctiparsor_measure \
    --gold <checkout>/data/eval/inhouse \
    --json data/eval/review-effort-2026-12-22.json \
    --markdown data/eval/review-effort-2026-12-22.md
```

## Résultats (2026-12-22, base `ctiparsor_measure`)

```
rapport                             déc  acc  ref reset    lot ajout modif span_min actif_min pauses gold
---------------------------------------------------------------------------------------------------------
Industroyer2.txt                     29   29    0     0      -     0     -      0.0       0.0      0 industroyer2-eset-2022
Industroyer2.txt                     63   63    0     0      -     0     -      0.0       0.0      0 industroyer2-eset-2022
attackers-expose-ongoing-ai-tool-u   62   62    0     0      -     0     -      0.0       0.0      0 -
financially-motivated-threat-actor   94   94    0     0      -     0     -      0.0       0.0      0 -
industroyer-v2-old-malware-learns-   20   20    0     0      -     0     -      0.0       0.0      0 -
recovering-active-adfs-signing-key   15   15    0     0      -     0     -      0.0       0.0      0 -
unc6671-rebrands-multi-brand-vishi  109  109    0     0      -     0     -      0.0       0.0      0 -
---------------------------------------------------------------------------------------------------------
TOTAL (7 rapports)                  392  392    0     0      -     0     -      0.0       0.0      0 2 gold

bundle après revue (accepted=1), 2 rapport(s) avec gold :
  entités    P 0.0879  R 0.2353  F1 0.1280  (tp 8, fp 83, fn 26)
  relations  P 0.2667  R 0.4000  F1 0.3200  (tp 12, fp 33, fn 18)
```

Lecture : sur cette base, toute la décision est automatique (`auto_policy`,
seuil 0.90 + échantillon de contrôle) — il n'y a **aucune session de revue
humaine enregistrée**, donc durée 0 et part en lot indéfinie. Les 2 rapports
correspondant au gold in-house `industroyer2-eset-2022` donnent le P/R du bundle
après revue (ici : tout ce qui a été auto-accepté, `accepted = 1`).

Tests déterministes (base synthétique, horodatages connus) :
`SKIP_HEAVY_MODELS=1 CTIPARSOR_TEST_DATABASE_URL=postgresql://ctiparsor:ctitest@127.0.0.1:5433/ctiparsor_f946 python -m pytest -q tests/test_review_effort_946.py`
→ 6 passed (durées active/pauses, comptes accept/refus/reset, part en lot,
ajouts/modifications via `audit_events`, P/R après revue, commande de bout en bout).

## Limites

- **Pas de session humaine sur la base réelle à ce jour** : les colonnes de durée
  sont à 0 par absence de données, pas par calcul faux. La mesure de durée n'est
  prouvée que par les tests synthétiques (tranche 1.2) ; le pilote 1.3 la mesurera
  sur de vraies sessions.
- Ajouts manuels / modifications : non journalisés dans `review_decisions` ; lus
  dans `audit_events` quand la table existe (absente de `ctiparsor_measure`), donc
  colonne `-` ici. Éventuelle migration à réserver par le coordinateur si la 1.3
  exige ces horodatages dans le journal (aucun numéro posé ici).
- Correspondance rapport ↔ gold par nom de fichier normalisé (préfixe jusqu'au
  séparateur) : 2/7 rapports seulement sur cette base ; les noms de fichiers de la
  base de mesure ne sont pas les noms de source du gold (`source.pdf`).
- P/R après revue calculé sur `accepted = 1` (mode `reviewed_only`, ADR-0111) :
  inclut les acceptations automatiques — c'est le bundle tel que livré après la
  passe de revue automatique ; la comparaison avant/après revue humaine relève de
  la 1.3.
- Pas de télémétrie sortante, pas de mesure de productivité individuelle : la
  commande lit une base locale et n'écrit que sur stdout / les fichiers demandés.
