# Note d'écart — verifier-bench 2026-12-19 (issue #1197)

Date : 2026-12-19. Run : `verifier-bench-2026-12-19` (`docs/eval/verifier-bench-2026-12-19.json`,
régénéré par le banc `evaluation/verifier_bench.py`, pas édité à la main). Run de référence :
`verifier-bench-2026-12-13` (`docs/eval/verifier-bench-2026-12-13.json`).

## Défaut corrigé

Dans `build_items`, les trois mutations `mauvais_sujet` / `mauvais_objet` / `mauvais_type` ne
vérifiaient pas que le triple fabriqué n'était pas déjà une relation **vraie** du gold —
contrairement à `sens_inversé` et `co_mention_sans_lien` qui checkent (`cand in triples`).
Exemple de l'issue : gold {APT29 uses SUNBURST, APT29 uses WELLMESS} → le `mauvais_objet` de la
1re relation était (APT29, uses, WELLMESS), relation vraie du gold, étiquetée `vrai=False`
(et volait au passage la clé du triple, si bien que la vraie relation n'apparaissait même plus
comme item vrai). Correction : les trois mutations sautent désormais tout candidat présent dans
les `triples` du gold, comme les deux autres mutations.

## Provenance des données (data/eval absent du checkout)

Le worktree de la branche ne contient pas `data/eval`. Le gold a été lu **en lecture seule**
depuis le checkout principal (`CTIParsor/data/eval/inhouse`, 8 rapports à status gold), et
`data/eval/inhouse-runs` du même checkout pour la re-baseline. Vérification : le code **base**
(HEAD) appliqué à ce gold reproduit item pour item les 1816 items du run publié
2026-12-13 → c'est le même gold. Aucun chiffre n'est inventé ; tout ci-dessous est sorti du banc.

Le run 2026-12-13 était en `--llm auto` (58 appels LLM réels, barrière 3d/3e mesurées). Sans
credentials LLM dans cet environnement, le banc a été rejoué localement en `--llm off` (mode CI)
: 3b mesurée, 3d/3e `non_mesuree` (état affiché, jamais un score). La correction porte sur le
**jeu d'items**, commun aux trois barrières ; les chiffres 3d/3e publiés de 2026-12-13 restent la
référence pour ces barrières, biaisés du même côté (les 12 faux items en moins réduisent d'autant
leurs FP potentiels).

## Cas retirés : 12

| catégorie | retirés |
|---|--:|
| mauvais_objet | 8 |
| mauvais_sujet | 4 |
| mauvais_type | 0 (aucune collision sur ce gold, le check est néanmoins ajouté) |
| **total** | **12** |

Liste (doc, source, type, target) : industroyer2-eset-2022 Sandworm uses SOLOSHRED ;
greyvibe-withsecure-2026 PrincessClub uses PhantomRelay ; cert-ua POWERGAP related-to CADDYWIPER ;
greyvibe-withsecure-web PhantomClick uses PhantomRelay ; greyvibe-withsecure-2026 PhantomMail uses
PhantomRelay ; greyvibe-withsecure-web GREYVIBE uses Ideogram AI ; greyvibe-withsecure-2026 GREYVIBE
uses FallSpy ; cert-polska-energy-2025 Sandworm uses RansomBoggs ; greyvibe-withsecure-2026 GREYVIBE
uses Google Gemini ; greyvibe-withsecure-2026 GREYVIBE uses DAYLIGHT ; apt44-mandiant-2024 APT44 uses
BACKORDER ; greyvibe-withsecure-2026 GREYVIBE uses Impacket. Chacun de ces 12 triples est une
relation annotée du gold de son rapport.

Invariant vérifié sur le JSON publié : **0** item `vrai=False` égal à un triple du gold
(12 avant la correction).

## Écart avant / après (même gold, même mode `--llm off`, rejoué localement)

| mesure | base (local) = publié 2026-12-13 (3b) | corrigé 2026-12-19 |
|---|---|---|
| items | 1816 | 1816 |
| relations vraies (items `vrai=True`) | 308 | **320** |
| mutations | 1508 | **1496** |
| 3b TP / FP / FN | 281 / 1121 / 27 | **293 / 1109 / 27** |
| 3b P / R / F1 | 0.200 / 0.912 / 0.329 | **0.209 / 0.916 / 0.340** |

Le total d'items est constant : les 12 mutations retirées avaient volé la clé de 12 relations
vraies du gold, qui réapparaissent comme items `relation_vraie` (308 → 320, soit la totalité des
320 relations annotées). Effet sur 3b : +12 TP, −12 FP, FN inchangé. Matrice 3b : relation_vraie
retenus 281 → 293 ; mauvais_sujet retenus 163 → 159 ; mauvais_objet retenus 122 → 114
(non retenus inchangés). Le biais contre le vérificateur est supprimé : retenir un triple vrai du
gold n'est plus compté comme une erreur.

3d/3e : `non_mesuree` dans ce run local (`--llm off`, 0 appel LLM). Run 2026-12-13 (auto, 58
appels) : 3d P/R/F1 0.406/0.247/0.307, 3e 0.808/0.068/0.126 — à remesurer en auto sur le jeu
corrigé pour publier leurs nouveaux chiffres.

Re-baseline (F1 relations du code actuel, branche `inhouse.score` côté stated) : run local
`qualified-vllm-inhouse-2` (dernier run enregistré sous `data/eval/inhouse-runs` du checkout
principal) → P 0.015 / R 0.128 / **F1 0.026** ; le run 2026-12-13 référençait
`inhouse-ref-20261213-qwen4` (F1 0.099), absent de ce checkout — l'écart de re-baseline vient du
run de référence disponible, pas d'un changement de code.

## Preuve (tests)

`tests/test_issue_1197.py` (4 tests) : sur la **base**, `test_gold_de_lissue_...` échoue avec
`AssertionError: item faux ('APT29', 'uses', 'WELLMESS') (mauvais_objet) = relation vraie du
gold` ; après la correction, les 4 tests passent, plus les 8 tests existants de
`tests/test_verifier_bench.py` (12 passed au total). Lint `ruff check` : OK sur les deux fichiers.
