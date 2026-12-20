# ADR-0138 — La forme de la vérification 3d (lot, citation avant verdict, question à l'aveugle, verdict multi-classes, passage restreint, rôle du consensus)

**Status:** Accepted (2026-12-19; mesures publiées, combinaison retenue ci-dessous — delivered on main: the opt-in `STIX_VERIFY_*` / `CONSENSUS_DISAGREE_REVIEW` flags in `pipeline/stage3d_verify.py`, `pipeline/stage3e_consensus.py`, `tests/test_issue_962.py`)
**Date:** 2026-12-18
**Relates to:** issue #962, [ADR-0004](0004-extraction-quality-enhancements.md) (self-verify, aCTIon P3-A), [ADR-0060](0060-evaluation-protocol.md) (protocole de mesure), [ADR-0064](0064-whole-document-relation-steps-read-the-whole-document.md) (lots de 3d), [ADR-0082](0082-what-the-model-could-not-decide-waits-for-an-analyst.md) (revue), [ADR-0119](0119-the-assertion-status-of-a-relationship.md) (#954), issue #670, issue #960 (banc du vérificateur), [ADR-0135](0135-comention-edges-are-identified-inferences.md) (protocole de mesure sans réextraction), `docs/eval/verifier-bench-2026-12-13.md`, `docs/eval/verify3d-forms-2026-12-18.md` (+ `-r2.md`, re-mesure du multiclass à schéma corrigé et de la combinaison blind+paragraph), `evaluation/verify3d_forms.py` (banc)

## Context

L'étape 3d vérifie chaque relation extraite en envoyant au modèle le texte et
la liste numérotée des affirmations, et en demandant une phrase exacte par
affirmation.  Trois choix de forme jouent contre sa sévérité (constat vérifié
sur `main` 2026-11-16, repris du ticket #962) :

- `STIX_VERIFY_BATCH_SIZE=40` : jusqu'à 40 affirmations par appel, un lot
  choisi pour tenir sous le plafond de sortie, pas pour la qualité du jugement ;
- la question contient l'affirmation complète (« X uses Y »), ce qui pousse à
  confirmer — [Chain-of-Verification](https://aclanthology.org/2024.findings-acl.212.pdf)
  (ACL 2024) montre que des questions posées indépendamment de la réponse
  initiale donnent des faits plus exacts, et [Let Me Speak Freely?](https://arxiv.org/html/2408.02442v3)
  que l'ordre des champs compte ;
- c'est le même modèle, même configuration, que le producteur.

Le ticket demande de mesurer chaque variante de forme UNE À LA FOIS sur le
banc du vérificateur (issue #960, `evaluation/verifier_bench.py`), avec un
**témoin neutre** — mêmes items, même graine (`LLM_SEED=962`), variante
éteinte — et de publier le tableau par catégorie de relation fausse avec le
coût en appels.

## Measurement

Banc : `python -m evaluation.verify3d_forms --llm auto` (nouveau module,
`evaluation/__main__.py` inchangé), sur le gold inhouse sous-échantillonné de
façon déterministe (seed 962, ≤4 relations vraies et ≤3 items par catégorie de
mutation par document, 5 rapports de 9 à 18 k caractères, ~100 items), modèle
`vllm/qwen4-35b-a3b`, `LLM_SEED=962` fixé pour toute la mesure.  Chaque
variante tourne seule contre le témoin sur le même échantillon.  Tableaux
complets : `docs/eval/verify3d-forms-2026-12-18.md` (+ `-r2.md`, `.json`,
verdicts item par item).

Échantillon : 89 items (18 relations vraies, 71 fausses), 156 appels au total,
run `verify3d-forms-2026-12-18` :

| Variante | appels | FP arrêtées | vraies retenues |
|---|--:|--:|--:|
| temoin (lot 40) | 5 | 52/71 | 14/18 |
| lot 10 | 10 | 49/71 | 13/18 |
| lot 5 | 19 | 48/71 | 13/18 |
| lot 1 | 89 | 51/71 | 14/18 |
| cite_first | 5 | 48/71 | 13/18 |
| blind | 5 | **64/71** | 7/18 (11 en revue) |
| multiclass | 5 | 71/71 | 0/18 (16 en revue) — re-mesuré corrigé en r2 |
| paragraph_first | 8 | 53/71 | **15/18** |
| temoin_3e | 5 | 71/71 non corroborées | 1/18 |
| consensus_review | 5 | 71/71 en revue | 3/18 corroborées |
| multiclass, schéma corrigé (r2) | 5 | 71/71 | 0/18 (16 en revue) |
| blind + paragraph_first (r2) | 8 | **65/71** | 5/18 (13 en revue) |

Détail par catégorie de relation fausse (mauvais_sujet, mauvais_objet,
mauvais_type, sens_inversé, niee_par_le_texte, co_mention_sans_lien) dans les
rapports publiés.  Lecture : le lot ne gagne rien à être réduit — lot 1 coûte
89 appels (18× plus que 40) pour 51/71 FP arrêtées contre 52/71 au lot 40 ;
`blind` arrête le plus de FP (64/71, dont sens_inversé 14/14 et
mauvais_sujet 14/14) mais envoie les non-retrouvés en revue (rappel 7/18
retenues, 11/18 en revue) ; `blind`+`paragraph_first` monte à 65/71 pour 8
appels ; `paragraph_first` seul améliore à la fois les FP (53/71) et le rappel
(15/18) ; `cite_first` ne bat pas le témoin (48/71, 13/18) ; `multiclass` à
schéma corrigé arrête 71/71 FP mais ne retient 0/18 vraies (le modèle ne rend
pratiquement jamais « supported » avec une quote valide — tout part en revue
ou est nié) ; `consensus_review` envoie tout désaccord en revue (file de revue
large, 71/71 + 15/18 vraies).

## Decision

Toutes les variantes sont des **opt-in** (`STIX_VERIFY_CITE_FIRST`,
`STIX_VERIFY_BLIND`, `STIX_VERIFY_MULTICLASS`, `STIX_VERIFY_PARAGRAPH_FIRST`,
`CONSENSUS_DISAGREE_REVIEW`, toutes défaut false) : aucune n'est adoptée par le
ticket seul (consigne de triage), chacune l'est (ou non) sur sa mesure.

**Combinaison retenue — mode « sévérité » opt-in, pas un changement de défaut :**
`STIX_VERIFY_BLIND=true` + `STIX_VERIFY_PARAGRAPH_FIRST=true` (65/71 relations
fausses arrêtées pour 8 appels sur l'échantillon, contre 52/71 pour 5 au
témoin ; le prix est un rappel de 5/18 retenues, les 13 autres vraies partant
en revue où l'analyste les récupère — ADR-0082), et côté 3e
`CONSENSUS_DISAGREE_REVIEW=true` (désaccord → revue).  `cite_first` et
`multiclass` ne sont PAS retenus : mesurés, ils ne battent pas le témoin
(cite_first 48/71 FP / 13/18 vraies) ou détruisent le rappel (multiclass 0/18
retenues).

**Défaut de `STIX_VERIFY_BATCH_SIZE` justifié par la mesure : il reste 40.**
Sur le même échantillon et la même graine, les lots 40/10/5/1 arrêtent
52/49/48/51 relations fausses sur 71 pour 5/10/19/89 appels : réduire le lot
coûte jusqu'à 18× plus d'appels (lot 1) sans gagner de FP arrêtées — le lot
de 40 n'était pas un plafond de sortie qui dégrade le jugement.  Le défaut
n'est donc pas changé.

Mécanique retenue quelle que soit la combinaison : la forme choisie par les
variables d'environnement **relie les constantes de prompt au niveau du
module** (`_VERIFY_SYSTEM`, `_VERIFY_USER_TEMPLATE`), donc
`stage3_llm.all_prompts_fingerprint()` la couvre — un checkpoint Stage 3 ne
reprend jamais à travers un changement de forme.  `STIX_VERIFY_PARAGRAPH_FIRST`
ne changeant aucune constante de prompt à elle seule, sa règle est ajoutée à
`_VERIFY_SYSTEM` au même endroit (même effet sur l'empreinte).  La question à l'aveugle
est comparée par le code (paire acteur × outil normalisée, casse/espacement
insensibles) ; une affirmation non retrouvée part en revue avec la raison
partagée « verification answer silent on this claim ».  Le désaccord du
consensus 3e en revue réutilise la même raison du vocabulaire partagé
(`decisions.REL_HELD_REASONS`) — une raison dédiée « consensus disagreed with
the claim » y appartient, mais `decisions.py` est hors des claims de #962.

## Alternatives rejetées

- Changer le modèle du vérificateur (vérificateur indépendant) : hors périmètre
  du ticket, ticket séparé.
- Adopter une variante sans mesure : refusé, la consigne de triage impose
  « aucun changement de default adopté par le ticket seul ».
- `cite_first` en défaut : mesuré, il ne bat pas le témoin (48/71 FP arrêtées,
  13/18 vraies contre 52/71 et 14/18) — l'ordre des champs n'améliore pas ce
  modèle-ci sur cet échantillon.
- `multiclass` en défaut : 71/71 FP arrêtées mais 0/18 vraies retenues — le
  verdict à 4 classes pousse le modèle à nier ou à ne pas citer ; destructeur
  pour le rappel.  Disponible en opt-in seulement.
- Lot par défaut autre que 40 : la mesure (40/10/5/1 → 52/49/48/51 FP pour
  5/10/19/89 appels) ne justifie aucun changement ; 40 reste le défaut.

## Consequences

- `pipeline/stage3d_verify.py`, `pipeline/stage3e_consensus.py`,
  `pipeline/llm_parse.py` gagnent les variantes opt-in + le parseur
  `parse_blind_answers` ; `evaluation/verify3d_forms.py` est le banc (nouveau
  fichier, `evaluation/__main__.py` inchangé) ; tests dans
  `tests/test_issue_962.py`.
- Empreinte des invites : couverte par le rebinding des constantes (ci-dessus)
  — `all_prompts_fingerprint()` change dès qu'un flag de forme est on, et
  inchangée (byte-identique) quand tous sont off.
- `BUNDLE_AFFECTING` : **pas d'entrée requise pour cette PR** — aucun défaut
  n'est changé (lot 40 conservé, justifié par la mesure ci-dessus ; toutes les
  variantes restent opt-in), donc le bundle de sortie est inchangé quand les
  flags sont off.  Si un déploiement active une variante, c'est une config de
  run (enregistrée dans `run_config`), pas un changement de code.  Si plus
  tard une variante passe en défaut, l'entrée scope `extraction` à ajouter
  (dans le dernier commit avant la PR, keyed sur son SHA) serait : « Issue
  #962 — la forme de la vérification 3d change par défaut : les relations
  retenues/en revue diffèrent pour le même rapport ».
- `.env.example` / `docs/configuration.md` / `api/run_config.py` (hors claims
  de #962) : les quatre nouvelles variables
  (`STIX_VERIFY_CITE_FIRST`, `STIX_VERIFY_BLIND`, `STIX_VERIFY_MULTICLASS`,
  `STIX_VERIFY_PARAGRAPH_FIRST`, `CONSENSUS_DISAGREE_REVIEW`) y seront
  documentées/enregistrées par leurs owners ; elles le sont ici et dans le
  docstring de `stage3d_verify`.

## Not measured

- Les 3 gros rapports du gold (apt44, cert-polska, greyvibe-2026, 65–191 k
  caractères) sont hors de l'échantillon : coût d'appel trop élevé pour la
  tendance recherchée ; la tendance du lot se lit sur les petits rapports.
- Un second modèle comme vérificateur : ticket « vérificateur indépendant ».
