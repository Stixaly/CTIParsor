# #935 + #981 — écart F1 parent vs identifiant exact, diagnostic publié avant tout changement

> **La décision est au §9 (2026-12-27).** Le repli vers le parent reste coupé : le gain mesuré sur AnnoCTR vient de
> son annotation, et la même règle fait perdre des sous-techniques justes sur le jeu interne.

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

## 9. Trois tirages, jeu interne et décision (2026-12-27)

### Méthode

Le §6 comparait deux runs dont les réponses du modèle différaient aussi. Ici, `evaluation/llm_replay_proxy.py` se
place devant le serveur du modèle : à la même requête, il rend la même réponse. Le témoin et la variante d'un tirage
ne diffèrent donc que par la règle testée. Chaque tirage repart sans réponse gardée.

Modèle `qwen4-35b-a3b`, code de `main` à `8ea37a23e`, étapes 2d et 2e coupées sur AnnoCTR. L'intervalle est un
bootstrap apparié à 95 % sur les rapports entiers, les comptes des trois tirages additionnés par rapport. **Gras** :
l'intervalle laisse zéro dehors.

### Repli vers le parent (#935)

| Jeu | Niveau | Témoin | Avec le repli | ΔF1 |
|---|---|--:|--:|---|
| AnnoCTR dev, 16 rapports, 3 tirages | exact | 0,247 | 0,355 | **+0,108 [+0,071 ; +0,141]** |
| AnnoCTR dev, 16 rapports, 3 tirages | parent | 0,586 | 0,586 | 0 |
| Jeu interne, 8 rapports, bundle, 1 tirage | exact | 0,629 | 0,564 | **−0,065 [−0,103 ; −0,034]** |
| Jeu interne, 8 rapports, bundle, 1 tirage | parent | 0,714 | 0,716 | +0,002 [0 ; +0,005] |

Les deux jeux se contredisent, et la raison est l'annotation :

- AnnoCTR dev n'a **aucune** sous-technique (§2). Remplacer une sous-technique par son parent ne peut qu'y gagner.
- Le jeu interne en a 146 sur 282. Le repli y retire 27 sous-techniques, **dont 21 étaient justes**, et ajoute
  14 parents, dont un seul est dans le gold.

**Décision : le repli reste coupé (`TTP_PARENT_FALLBACK=false`), et le gain du §7 ne justifie plus de l'activer.** Il
ne sert que pour se comparer à un jeu annoté au niveau parent. L'écart entre les deux niveaux sur AnnoCTR (0,586
contre 0,247) mesure d'abord cette convention : sur le jeu interne, il est de 0,714 contre 0,629.

### Présentation des candidats (#981)

Trois tirages sur AnnoCTR dev, une variante à la fois :

| Variante | ΔF1 exact | ΔF1 parent | Jetons d'entrée |
|---|---|---|--:|
| Une phrase de distinction par candidat qui a un parent ou un frère dans la liste | +0,023 [−0,007 ; +0,051] | −0,012 [−0,051 ; +0,019] | +2,4 % |
| 15 candidats au lieu de 40, définition entière et passages plus longs | −0,015 [−0,058 ; +0,018] | **−0,037 [−0,069 ; −0,015]** | −6,5 % |
| Les mêmes 15, ceux du gold placés en tête (oracle) | +0,009 [−0,019 ; +0,033] | +0,008 [−0,022 ; +0,037] | −6,6 % |

- **Phrase de distinction : non retenue.** Le gain n'est pas démontré. Les mots viennent de la définition ATT&CK,
  sans modèle : ce sont ceux qu'aucun voisin de la liste n'emploie.
- **Moins de candidats, mieux décrits : rejeté.** Le niveau parent baisse.
- **Réordonnancement par un modèle croisé : abandonné sans l'installer.** L'oracle lit le gold : aucun modèle de
  classement ne peut faire mieux que lui pour choisir ces 15 candidats. Même lui n'apporte aucun gain démontré sur
  le témoin. De plus, le budget de l'invite ne retire aucun candidat ici (§4).
- **Définition de 400 ou 800 caractères seule : abandonnée** au §7, l'index n'en gardant que 300.

La présentation actuelle reste : 40 candidats, 180 caractères de définition.

### Coût

Moyenne d'un passage sur les 16 rapports AnnoCTR (204 appels). La durée est la somme des appels, qui tournent à
quatre en parallèle.

| Run | Jetons d'entrée | Jetons de sortie | Durée des appels |
|---|--:|--:|--:|
| Témoin | 1 076 587 | 208 818 | 3 518 s |
| Repli vers le parent | 1 076 587 | 208 818 | 3 518 s |
| Phrase de distinction | 1 102 390 | 208 920 | 3 663 s |
| 15 candidats | 1 006 294 | 208 067 | 3 590 s |

Jeu interne, 8 rapports : 377 appels, 2 045 324 jetons d'entrée, 448 571 de sortie et 9 754 s, les mêmes pour le
témoin et le repli. Le repli ne coûte donc rien.

### Limites

- Le modèle n'est pas le modèle qualifié, dont le serveur ne répondait pas.
- Les variantes de #981 ne sont mesurées que sur AnnoCTR, qui n'annote pas de sous-technique : **ce jeu ne peut pas
  montrer un gain dans le choix d'une sous-technique**. Une reprise de la phrase de distinction devrait se faire sur
  le jeu interne.
- Le jeu interne compte huit rapports, avec un seul tirage. Il a servi à plusieurs décisions : ce n'est pas un jeu
  de test vierge.
- Le split test d'AnnoCTR n'a pas été lu.

### Commandes

```bash
python -m evaluation.llm_replay_proxy --upstream <serveur> --dir <dossier du tirage> --port 8991
# VLLM_BASE_URL=http://127.0.0.1:8991 pour toutes les commandes du tirage
TTP_PARENT_FALLBACK=0 python -m evaluation run --split dev --name d935-r1-w0 --disable 2d,2e
TTP_PARENT_FALLBACK=1 python -m evaluation run --split dev --name d935-r1-w1 --disable 2d,2e
python -m evaluation.ttp_select_variants run --variant distinct --name d935-r1-distinct --disable 2d,2e
python -m evaluation.ttp_select_variants compare --pair d935-r1-w0:d935-r1-w1 --pair d935-r2-w0:d935-r2-w1
python -m evaluation.ttp_select_variants compare --inhouse --pair d935-inh-w0:d935-inh-w1
```
