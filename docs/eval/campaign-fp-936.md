# Diagnostic campagnes à F1 nul et précision basse malware/acteurs — issue #936 (run `inhouse-bundle-5aa3e32`)

Les 12 campagnes du gold interne ont un F1 de 0,000 ; malware P 0,231 / R 0,923 et
acteurs P 0,274 / R 0,870 (`inhouse-bundle-2026-11.md`). Cette page dit, campagne
par campagne, à quelle étape chacune disparaît, et répartit les 372 FP
malware/acteurs du bundle exporté par source de production. Outil :
`python -m evaluation.campaign_fp_936 --run inhouse-bundle-5aa3e32`
(`evaluation/campaign_fp_936.py`, fonctions pures testées dans
`tests/test_issue_936.py`).

**Setup.** Run `inhouse-bundle-5aa3e32` (8 rapports, bundle exporté, LLM
`vLLM/Inferact/Qwen3.8-27B-NVFP4`, seed 13), gold du jeu interne. L'appariement
reprend celui du score (`metrics.score_entity_forms`) : les compteurs recomputés
sont **exactement** ceux de `score-bundle.json` (malware tp 96 / fp 319 / fn 8,
acteurs tp 20 / fp 53 / fn 3). Les 12 campagnes gold sont les 6 noms des deux
rapports `greyvibe-withsecure-*` (PhantomMail, PhantomClick/PhantomCaptcha,
PrincessClub, DroneLink, KongTuke, Nebo), en double. Les verdicts sont identiques
sur `inhouse-bundle-candidate` et `qualified-vllm-inhouse-2`.

## Tableau 1 — les 12 campagnes du gold, étape par étape

| Rapport | Campagne | Disparaît à | Cause | Détail |
|---|---|---|---|---|
| greyvibe-withsecure-2026 | PhantomMail | 2d | `autre_type` | jamais proposée comme campagne ; typée **malware** par CyNER (conf 0,7184) |
| greyvibe-withsecure-2026 | PhantomClick (alias PhantomCaptcha) | 2d | `autre_type` | typée **malware** par CyNER (0,9458 ; alias PhantomCaptcha 0,8897) |
| greyvibe-withsecure-2026 | PrincessClub | 3 → avant 4 | `retirée_adr0092` | proposée **campagne** par le LLM (`campaign_name`, étape 3), mais le même nom est typé malware + threat_actor par CyNER (2d) ; ADR-0092 (`outranked_type`) retire la campagne avant l'étape 4 |
| greyvibe-withsecure-2026 | DroneLink | 2d | `autre_type` | typée **malware** par CyNER (0,70) |
| greyvibe-withsecure-2026 | KongTuke | 2 | `autre_type` | typée **malware** par spaCy (0,60) |
| greyvibe-withsecure-2026 | Nebo | 2d | `autre_type` | typée **malware** par CyNER (0,748) |
| greyvibe-withsecure-web | PhantomMail | 2d | `autre_type` | typée **malware** par CyNER (0,731) |
| greyvibe-withsecure-web | PhantomClick | 2d | `autre_type` | typée **malware** par CyNER (0,9502) |
| greyvibe-withsecure-web | PrincessClub | 2d | `autre_type` | typée **malware** (0,8227) + **threat_actor** (0,9088) par CyNER ; le `campaign_name` du LLM vaut « GREYVIBE » (titre du rapport) |
| greyvibe-withsecure-web | DroneLink | 2d | `autre_type` | typée **malware** par CyNER (0,9644) ; « DroneLink campaign » typé threat_actor par CyNER |
| greyvibe-withsecure-web | Nebo | 2d | `autre_type` | typée **malware** par CyNER (0,7561) |
| greyvibe-withsecure-web | KongTuke (alias KongTuke ClickFix) | 2d | `autre_type` | alias « KongTuke ClickFix » typé **malware** par CyNER (0,9157) |

**Causes agrégées : `autre_type` 11/12 (10 CyNER étape 2d, 1 spaCy étape 2),
`retirée_adr0092` 1/12.** Aucune campagne n'est perdue au mapping STIX ni par
normalisation. Les 4 objets `campaign` du bundle sont les titres de rapports
choisis par le LLM comme `campaign_name` (« APT44: Unearthing Sandworm",
« Energy Sector Incident », « CERT-UA#4435 », « ShinyHunters Targets… ») : 4 FP,
0 TP — ce qui explique le F1 0,000 : le nom est extrait, mais jamais sous le
type `campaign`.

## Tableau 2 — FP malware / threat-actor du bundle, par source de production

372 FP au total (319 malware + 53 acteurs), sur le bundle exporté :

| Source (étape) | malware | threat_actor | total | part |
|---|--:|--:|--:|--:|
| CyNER (2d) | 211 | 37 | 248 | 66,7 % |
| spaCy (2) | 70 | 0 | 70 | 18,8 % |
| gazetteer (2b) | 20 | 3 | 23 | 6,2 % |
| LLM (3) | 15 | 8 | 23 | 6,2 % |
| liste d'alias (2g) | 0 | 5 | 5 | 1,3 % |
| regex IoC (2) | 3 | 0 | 3 | 0,8 % |
| GLiNER (2e) | 0 | 0 | 0 | 0 % |
| complétion 4b (alias, nom présent seulement dans le bundle) | 0 | 0 | 0 | 0 % |

Par rapport (malware / acteurs) : apt44-mandiant-2024 — cyner 97, spacy 36,
gazetteer 10, llm 10, alias_list 1 ; cert-polska-energy-2025 — cyner 12, spacy 15,
gazetteer 3, ioc 3 ; cert-ua — cyner 2, spacy 4, llm 5, gazetteer 1 ;
greyvibe-withsecure-2026 — cyner 81, spacy 11, gazetteer 4, llm 5, alias_list 2 ;
greyvibe-withsecure-web — cyner 27, spacy 1, gazetteer 1, llm 2 ;
industroyer2-eset-2022 — cyner 15, spacy 2, gazetteer 2, alias_list 2 ;
intelsq1-day0-html — cyner 3, gazetteer 1, llm 1 ; shinyhunters-gcb-2026 —
cyner 11, spacy 1, gazetteer 1.

Nature des FP dominants : CyNER produit des syntagmes (« APT44 operations »,
« APT44 operators », « Infamous Chisel » typé acteur) à haute confiance ;
spaCy produit des tokens isolés (« Bellingcat », « Telegram », fragments
hexadécimaux, identifiants de code) à conf 0,60–0,72.

## Corrections mesurées (hors ligne, sur le run enregistré ; base bundle)

Plancher fixé à l'avance : le rappel malware ne doit pas descendre sous 0,90.

| Correction simulée | Couche | avant | après |
|---|---|---|---|
| Seuil confiance CyNER ≥ 0,763 | malware | P 0,231 / R 0,923 (fp 319) | **P 0,258 / R 0,904** (fp 270) |
| (même seuil) | threat_actor | P 0,274 / R 0,870 (fp 53) | P 0,284 / R 0,826 (fp 48) |
| spaCy non confirmé par une autre source, retiré | malware | P 0,231 / R 0,923 (fp 319) | **P 0,273 / R 0,904** (fp 250, 2 TP spaCy-seuls perdus) |
| (idem) | threat_actor | P 0,274 / R 0,870 | inchangé (aucun FP spaCy acteur) |
| Règle de contexte « campaign/operation » dans les 120 cars de la mention, re-typant campagne | campaign | F1 0,000 (tp 0, fp 4, fn 12) | tp 11, fn 1 (KongTuke dans greyvibe-withsecure-2026), **mais fp 129** → P 0,079 ; R malware chute à 0,731 et R acteurs à 0,391 |

**Verdicts.** (1) La confiance CyNER ne sépare pas TP et FP : la courbe du
balayage monte à P 0,32 seulement quand R tombe à 0,52 — un seuil seul est un
levier faible (+0,027 de précision au plancher). (2) Le retrait des spaCy non
confirmés est le gain mesuré le plus net (+0,042 de précision malware, plancher
respecté). (3) Une règle de contexte déterministe pour les campagnes n'est pas
viable seule : la fenêtre large attrape 11/12 campagnes mais re-type 129 FP ;
l'adjacence stricte (« X campaign », « campaign X », mesure sur le texte dont
les espaces sont collapsés comme les formes) n'attrape que 4/12 campagnes et
toucherait 1 vrai malware (Industroyer — le rapport ESET dit aussi « Industroyer
campaign »).

## Correction proposée, par cause dominante

- **Campagnes (cause dominante `autre_type`, 11/12, + ADR-0092 1/12).** Le nom
  est là, le type manque. La correction viable passe par le LLM, qui lit le
  contexte : autoriser Stage 3 à **re-typer en campagne** (et non re-lister) les
  noms qu'il voit dans une section « Campaigns » — aujourd'hui `_merge_results`
  lui interdit de re-lister tout nom trouvé par le gazetteer ou CyNER
  (`pipeline/stage3_llm.py`) — et exempter le `campaign_name` du LLM de la règle
  ADR-0092 quand le contexte le marque campagne. Sur ce run, la règle simulée
  recouvre 11/12 campagnes ; la part déterministe seule n'étant pas viable
  (chiffres ci-dessus), la mesure end-to-end exige un nouveau run LLM.
- **Précision malware/acteurs (cause dominante CyNER, 248/372 = 67 %).** Le
  seuil de confiance est un levier faible (mesuré). La piste mesurée la plus
  payante est le retrait des spaCy non confirmés ; pour CyNER, les FP étant à
  haute confiance, la piste est un filtre de contexte (syntagmes « X
  operations/operators », noms communs) ou une vérification 3d par citation,
  à choisir sur AnnoCTR dev.

**Non exécutable ici, commandes prévues** (le serveur ne sert plus le modèle
qualifié ADR-0100 — `Inferact/Qwen3.8-27B-NVFP4` renvoie 404, alias servi :
`qwen4-35b-a3b` ; un run complet fait ~2 h) :

```
LLM_PROVIDER=vllm VLLM_BASE_URL=http://192.168.0.29:8000 VLLM_MODEL=<alias servi> \
LLM_TEMPERATURE=0 LLM_SEED=13 python -m evaluation inhouse-run --name inhouse-936-<date>
python -m evaluation inhouse-score --name inhouse-936-<date> --from bundle
python -m evaluation inhouse-compare data/eval/inhouse-runs/inhouse-bundle-5aa3e32/score-bundle.json \
  data/eval/inhouse-runs/inhouse-936-<date>/score-bundle.json
SKIP_HEAVY_MODELS=1 python -m evaluation.campaign_fp_936 --run inhouse-936-<date>
```

Choix du seuil CyNER sur AnnoCTR dev : `python -m evaluation run --split dev ...`
puis le même balayage (`sweep_cyner_threshold` travaille sur des documents
quelconques). Fait le 2026-12-27 : voir la section suivante.

## Contrôle sur AnnoCTR dev (2026-12-27)

Les deux corrections ont été choisies et mesurées sur les mêmes huit rapports internes. Elles sont appliquées
ici telles quelles, sans réajuster le seuil, aux 16 rapports d'AnnoCTR dev. Le jeu de test n'est pas lu : la
commande le refuse.

```
python -m evaluation.campaign_fp_936 --annoctr-run nerswap-e2e-base
```

Correspondance des types annotés :

| AnnoCTR | CTIParsor | Mesuré ici |
|---|---|---|
| MALWARE | malware | oui |
| GROUP | threat_actor | oui |
| (aucun) | campaign | **non mesurable** : AnnoCTR n'annote ni campagne, ni opération, ni incident |

Run `nerswap-e2e-base` (2026-11-11, modèle qualifié, configuration de l'époque). Écarts appariés par rapport,
intervalle bootstrap à 95 %, 2 000 tirages :

| Correction | Type | P | R | F1 | FP | Écart de P | Écart de R | Écart de F1 |
|---|---|---:|---:|---:|---:|---|---|---|
| aucune | malware | 0,205 | 0,872 | 0,332 | 132 | | | |
| aucune | threat_actor | 0,326 | 0,938 | 0,484 | 31 | | | |
| CyNER ≥ 0,763 | malware | 0,213 | 0,846 | 0,340 | 122 | +0,008 [−0,007 ; +0,020] | −0,026 [−0,094 ; 0] | +0,009 [−0,016 ; +0,024] |
| CyNER ≥ 0,763 | threat_actor | 0,326 | 0,875 | 0,475 | 29 | −0,001 [−0,039 ; +0,055] | −0,063 [−0,200 ; 0] | −0,009 [−0,066 ; +0,056] |
| spaCy non confirmé retiré | malware | 0,241 | 0,872 | 0,378 | 107 | **+0,036 [+0,019 ; +0,053]** | 0 | **+0,046 [+0,023 ; +0,068]** |
| spaCy non confirmé retiré | threat_actor | 0,326 | 0,938 | 0,484 | 31 | 0 | 0 | 0 |

Le run plus ancien `sel-dev` donne le même résultat pour les malwares (seuil : +0,008 [−0,007 ; +0,020] ; spaCy :
+0,034 [+0,017 ; +0,048]). Pour les acteurs, le seuil y gagne +0,015 [+0,006 ; +0,026] de précision sans perte.

**Lecture.**

- **Le seuil CyNER ne se transfère pas.** Sur le run le plus récent, aucun gain n'est démontré et du rappel est perdu.
  Il n'est pas adopté.
- **Le retrait des malwares que seul spaCy propose se transfère** : 25 faux positifs de moins, aucun vrai perdu.
  Sur les rapports internes, il en perdait deux. Il n'est pas activé ici : il faut d'abord mesurer son effet sur
  les relations et sur le bundle, avec le modèle.

**Limites.**

- Ces runs s'arrêtent avant l'étape 4 : le score porte sur les entités, pas sur les objets du bundle.
- 16 rapports, 39 malwares et 16 acteurs : un acteur perdu change le rappel de 0,06.
- L'effet sur les relations n'est pas mesuré : AnnoCTR n'en annote pas.

## Reste ouvert

- Re-mesure end-to-end après correction (commandes ci-dessus), avec le plancher
  de rappel malware 0,90 à contrôler sur le score du nouveau run.
- Effet du retrait des malwares que seul spaCy propose, sur les relations et le bundle.
- `docs/support-policy.md` (mentionné par l'issue) est hors des claims de cette
  feature : à mettre à jour par le coordinateur.
- Hors périmètre : #935 (relations, 2 041 FP), #672, #671.
