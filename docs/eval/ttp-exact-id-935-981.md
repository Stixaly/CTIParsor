# #935 + #981 — écart F1 parent vs identifiant exact, diagnostic publié avant tout changement

Date : 2026-12-17. Worktree `feat/935-ttp-exact-id`, BASE `d23f7c72`.
Outils : `python -m evaluation ttp-errors` (ADR-0072) et le nouveau
`python -m evaluation.ttp_exact_errors` (ce ticket, `evaluation/ttp_exact_errors.py`)
sur le run dev existant `sel-dev-dcd685e` (16 rapports), lu en lecture seule ;
rejeu du budget de l'invite 3f par `ttp_exact_errors --budget-replay`
(retrieval recalculé, déterministe — aucun appel LLM).

## 1. Les deux niveaux sur le même run

| Run | Split | F1 parent (micro) | F1 exact (micro) | TP/FP/FN parent | TP/FP/FN exact |
|---|---|---|---|---|---|
| `sel-dev-dcd685e` (2026-10-11, Qwen3.8) | dev (16) | **0.6087** | **0.2290** | 84 / 63 / 45 | 34 / 134 / 95 |
| `sel-test-dcd685e` (baseline publié) | test (34) | 0.6904 | 0.4146 | — | — |

Écart dev : 0.380. Dénominateurs exacts dev : 129 ids gold scorés, 168 ids prédits.

## 2. Convention d'annotation du gold (décisive)

AnnoCTR annote quasiment toujours au niveau **parent** :

| Split | ids gold parent | ids gold sous-technique |
|---|---|---|
| dev (16 rapports) | **129** | **0** |
| test (34 rapports) | 329 | 3 mentions (2 ids distincts : T1623.001, T1631.001) |

Conséquence : un run qui prédit `T1059.001` là où le gold n'a que `T1059` est
TP au niveau parent et **FN + FP au niveau exact**. L'écart parent/exact mesure
donc d'abord « le pipeline émet-il l'id nu quand le gold n'a que le parent »,
plus que la capacité à choisir la bonne sous-technique.

## 3. Classement des 95 erreurs exactes (dénominateur = 95 ids gold manqués à l'exact)

| Classe | n | % |
|---|---|---|
| parent trouvé, le gold (parent) était candidat mais non sélectionné au 3f | 26 | 27% |
| parent trouvé, jamais retrouvé par la recherche (perdu au 2c) | 24 | 25% |
| parent candidat du rapport mais non sélectionné au 3f (perte 3f pure) | 36 | 38% |
| parent jamais retrouvé (perdu au 2c) | 9 | 9% |

Pour les 50 cas « parent trouvé » : dans **64** cas le run a émis une
**sous-technique sœur** à la place de l'id nu du gold (`pred_sibling_sub`).

False positives exacts (134) : 65 sous-techniques sœurs d'un parent gold
(`fp_wrong_sibling_sub` — TP parent, FP exact), 69 parents entièrement faux
(`fp_new_parent` — FP aux deux niveaux).

Au niveau parent, le même run : 84 trouvés, 39 retrouvés non sélectionnés,
6 jamais retrouvés (plafond candidats 0.954), 56 FP venus des candidats,
7 hors candidats (`ttp-errors.json`).

## 4. Mesures #981

| Question | Réponse mesurée sur dev |
|---|---|
| Candidats retirés par le budget de l'invite 3f (`_fit_candidates`, 32 000 car.) | **0 sur 102 chunks** (0 d'entre eux du gold) — le plafond de 40/morceau (2c) suffit sur AnnoCTR |
| Paires de frères (même parent) présentes dans les candidats offerts | 793 paires dans 77 chunks |
| … dont les 180 premiers caractères de définition sont **identiques** | **0** |
| Sous-techniques sélectionnées par le run et présentes dans l'offert | 249 |
| … dont un frère indiscernable à 180 car. était aussi offert | **0** |
| Erreurs du run : paires (id gold, prédiction fausse du même parent) dont les 180 premiers caractères sont identiques | **0 sur 65** |

> Ajout du 2026-12-26 (#1634) : la dernière ligne vient de `classify_run` sur `sel-dev-dcd685e`. L'outil divisait auparavant par 129, en mélangeant paires et prédictions. Le numérateur était déjà 0, donc la conclusion ne change pas.

**L'hypothèse « 180 caractères = première phrase, frères indiscernables » n'est
pas confirmée sur AnnoCTR dev** : les définitions de sous-techniques diffèrent
dans les 180 premiers caractères. Le budget de l'invite ne retire aucun
candidat sur dev. (La trace des candidats retirés est néanmoins ajoutée au
code — tests `tests/test_issue_935.py` — pour les rapports plus gros que ceux
d'AnnoCTR.)

Retrieval frais à BASE (`python -m evaluation retrieval --split dev --corpus both
--method rrf --k 10,20 --gate on --chunk 10:40 --name f935`, fichier
`data/eval/retrieval-dev-f935.json`) : recall passage k=10 P 0.760 / fenêtre
0.822 / document 0.961 ; par morceau k=10 cap=40 : local 0.868, document
**0.9535** (20,7 candidats/morceau, 6,4 morceaux/rapport) — le plafond candidats
vu par `ttp-errors` (0.9535). La perte au 2c reste donc ~5% des parents gold.

## 5. Simulation hors ligne des règles candidates (mêmes prédictions, rescoring)

Sur `sel-dev-dcd685e`, en appliquant la règle après coup aux `ttp_ids` du run :

| Règle | F1 parent | F1 exact |
|---|---|---|
| témoin (run tel quel) | 0.6087 | 0.2290 |
| R1 repli vers le parent : sous sélectionnée dont le parent était offert mais non sélectionné → parent (42 rétrogradations) | **0.6087** | **0.4167** |
| R2 additif : sous + parent émis ensemble | 0.6087 | 0.4516 |
| R3 rétrogradation dès que le parent est offert (45) | 0.6087 | 0.4211 |

R1 est la règle « repli vers le parent quand la citation ne distingue pas » du
ticket #935, appliquée en code après validation : le parent est compté au
niveau parent dans tous les cas (il l'était déjà via sa sous-technique), donc
le F1 parent est inchangé par construction ; l'exact cesse de porter une
sous-technique que le texte ne distingue pas.

## 6. Mesure réelle avec témoin neutre (2026-12-18)

Deux runs complets sur dev, même serveur (vLLM `qwen4-35b-a3b`, température 0,
seed 13, thinking off, parallélisme 4), même code du worktree — seul
`TTP_PARENT_FALLBACK` diffère :

- témoin `f935-w0-dev` (`TTP_PARENT_FALLBACK=0`, comportement BASE) :
  16/16 rapports, 0 échec, 177 appels provider, 258,4 s/rapport ;
- variante `f935-w1-dev` (`TTP_PARENT_FALLBACK=1`) :
  16/16 rapports, 0 échec, 273,2 s/rapport.

## 7. Résultats des runs

| Run | F1 parent (micro) | F1 exact (micro) | TP/FP/FN exact |
|---|---|---|---|
| `f935-w0-dev` (témoin) | 0.5738 | 0.2240 | 28 / 93 / 101 |
| `f935-w1-dev` (repli parent) | 0.5565 | **0.3682** | 44 / 66 / 85 |

Bootstrap apparié `f935-w1 − f935-w0`, 16 documents, 2 000 resamples
(`ttp_exact_errors --compare`, fichier
`data/eval/ttp-exact-compare-f935-w0-dev__vs__f935-w1-dev.json`) :

| Métrique | diff observée | IC 95% | P(non mieux) |
|---|---|---|---|
| F1 **exact** | **+0.1442** | [+0.0777, +0.2138] | 0.0000 |
| précision exact | +0.1686 | [+0.0958, +0.2660] | 0.0000 |
| rappel exact | +0.1240 | [+0.0536, +0.1944] | 0.0015 |
| F1 parent | −0.0173 | [−0.0694, +0.0216] | 0.7865 |

**Lecture** : le gain à l'identifiant exact est significatif (l'intervalle
exclut 0) ; le F1 parent ne baisse pas significativement (intervalle incluant 0
; le delta ponctuel vient du re-roll du LLM entre les deux runs — sur des
sélections identiques la règle laisse le niveau parent exactement inchangé,
le parent étant déjà compté via sa sous-technique : §5, R1 0.6087 → 0.6087).
Même mesure en rescoring déterministe du run test publié `sel-test-dcd685e`
(0.6904 / 0.4146) : R1 → **0.6904 / 0.5249** (72 rétrogradations).

**Décision** : la variante « repli vers le parent » est retenue comme
correction mesurée, mais le flag reste **off par défaut** :
`TTP_PARENT_FALLBACK=0` dans `stage3f_ttp_select.py` (activable à 1).
Règle de gouvernance (bugrev-935) : aucun changement de default n'est adopté
par le ticket seul — la mesure publiée ci-dessus (exact F1 +0.144, IC 95%
appairé [+0.078, +0.214]) est ce qui justifie un éventuel flip, décision
séparée de l'utilisateur. Coût : la règle s'applique après validation, aucune invite
n'est modifiée → 0 jeton et 0 appel de plus (258,4 vs 273,2 s/rapport = bruit
serveur). La variante « définitions plus longues » (`TTP_DEFINITION_CHARS`)
n'est pas retenue : aucune paire de frères indiscernable à 180 car. mesurée (§4)
et l'index ne stocke que 300 caractères de définition (moyenne 286, max 300) —
passer à 400/800 coûterait ~+600 à +1 100 jetons d'entrée par invite sans
signal de gain.

## 8. Reste ouvert

- README et notes de release avec les deux niveaux côte à côte : README claimé
  par #713 → coordinateur.
- Le split test n'a pas été re-lu pour cette décision (ADR-0060) : mesure dev
  en direct + rescoring offline du run test existant.
- Le compteur `ttp_selection_candidates_not_offered` reste dans `llm_stats` ;
  la trace par morceau des candidats retirés passe par `ttp_review` (run record
  + page review), l'orchestrateur (hors claims de cette feature) n'étant pas
  modifiable ici.
