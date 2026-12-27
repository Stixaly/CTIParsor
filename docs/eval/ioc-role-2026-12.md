# Diagnostic des faux positifs IoC du jeu interne, et mesure du rôle par contexte (issue #958, 2026-12-06)

Avant de décider du rôle d'un observable d'après sa phrase, répartir les faux
positifs IoC du jeu interne par cause — la suite dépend de la cause dominante.

## Source

- Run `qualified-vllm-inhouse-1` (candidate 1.0, 8 rapports du jeu interne,
  figures lues), lu depuis `data/eval/inhouse-runs/qualified-vllm-inhouse-1/` :
  entités prédites par document, et `bundle_indicated` (les valeurs des SCO qu'un
  Indicator recouvre).
- Gold : `data/eval/inhouse/<doc>/gold.json` (8 rapports, couche `iocs`).
- Faux positif = (type, valeur refangée) prédit, absent du gold, et non listé en
  `observables` du gold — la même règle que `evaluation/inhouse.py::score`.
  **258 FP** sur 249 IoC gold (TP=169, FN=80, P=0.396, R=0.679 sur les entités
  du run ; la mesure publiée sur le bundle exporté est P=0.390, R=0.667,
  [1.0-qualification.md](../releases/1.0-qualification.md)).
- Pour chaque FP, la mention est cherchée dans le texte extrait du source
  (`pipeline.stage1_ingestion.ingest`), à casse et défang près
  (`pipeline.ioc_role.ReportContext`) ; la phrase et le titre de section
  (`sentence_bounds`, titres de headings) servent aux règles de rôle et à la
  lecture.

## Tableau par cause

| Cause | FP | Part | Exemples lus |
|---|--:|--:|---|
| Valeur non localisée dans le texte — lue en figure, tableau ou page OCR | 95 | 37 % | identifiants .NET/PowerShell (`buffer.length`, `system.io`, `filestream.seek`), chemins `C:\Users\[redacted]\…` (cert-polska 30, greyvibe 59) |
| Localisée dans le texte, à lire — dont : | 117 | 45 % | voir détail ci-dessous |
| Erreur de défang / écart de normalisation avec le gold | 10 | 4 % | cellules tronquées : `bat.bdt`, `mem.dmp`, `pa.pay`, `sam.reg` |
| Déjà écartés par les listes bénignes (`benign_reason`) | 20 | 8 % | `reference_site` ×7, `legitimate_file:windows` ×6, `non_routable` ×3, `popular_domain` ×2, `legitimate_file:unix` ×2 |
| Retenus par les règles de rôle #958 (non malveillant) | 4 | 2 % | `api.ipify.org` (service interrogé), `lapas.lv` et `com.example.androvirus` (victime), `cloud.google.com` (référence) |
| Règle de rôle « malicious » explicite (sans effet : c'est le défaut) | 12 | 5 % | — |

Détail des 117 localisées (lu à l'œil, par familles observées) :

- **chaînes de règles YARA / de code prises pour des domaines** (apt44, greyvibe) :
  `main.gethash`, `net.webclient`, `system.net.dns`, `request.headers.get`,
  `response.binarywrite`, `wscript.shell`, `whitehouse.lookup`, `x00github.com`…
  le bloc `rule M_APT_… { strings: … }` n'a pas de délimitation de phrase ;
- **liens de référence en notes de bas de page / bibliographie** (13) :
  `https://cloud.google.com/blog/…`, `medium.com/walmartglobaltech/…`,
  `github.com/WithSecureLabs/iocs/…`, `twitter.com/ESETresearch/…` ;
- **services légitimes cités en prose** : `dpaste.org`, `pastes.io`,
  `pastecode.io` (« such as dpaste[.]org, pastes[.]io… »), `4sync.com` ;
- **versions de firmware lues comme des IP** (cert-polska) : `12.6.6.0`,
  `13.1.1.0`… (« running firmware versions 12.6.6.0 ») ;
- **hashes de tableaux que le gold n'a pas repris** (cert-polska, TABLE 1) :
  écart gold, pas erreur de lecture ;
- **chemins de la machine victime / système** : `_fanout.sh`
  (« [victim_abbreviation]_fanout.sh »), `/usr/bin:/bin`, `/dev/random`,
  `HKLM\SOFTWARE\Microsoft\Windows` (cellule coupée) ;
- **adresses de contact** : `threatintel@eset.com` ;
- **noms d'outils mal typés en domaines** : `itchyspark.smb`, `meterpreter.python` ;
- divers : `CVE-2018-6882` dans un tableau, `gov.ua` dans un pied de page,
  `elev.int.baf.02.berylia.org.baf.02.berylia.org` (réponse DNS concaténée).

**Constat.** La cause dominante n'est pas le rôle : ce sont les valeurs lues en
figure/tableau/OCR (95) et les chaînes de code des règles YARA lues comme des
domaines (~60 des 117 localisées) — de l'extraction (#967, #973), pas du
contexte. Le rôle par contexte ne vise que la tranche « mentionée en texte pour
ce qu'elle est » : victime, référence, sinkhole, service détourné — 4 FP retenus
par les règles sur ce run, et les 20 déjà écartés par les listes.

## Mesure avant / après les règles de rôle

> Le dénominateur de ce tableau est 201, et non 249 : les 41 empreintes, les 4 CVE et les 3 clés de
> registre du gold n'y sont pas. Ne pas le comparer à une autre fiche sans lire
> [le rapprochement des dénominateurs](ioc-promotion-958.md#why-two-totals-201-and-249).

Couche Indicator du bundle (`bundle_indicated` vs gold IoC, 8 rapports),
re-mesurée le 2026-12-06 après la revue (toutes les occurrences d'une valeur sont
évaluées — défangées comprises, via le texte normalisé —, le rôle le plus
malveillant gagne, mot-clé malveillant prioritaire, négations ignorées,
fenêtre coupée à la ligne, headings resserrés) :

| | TP | FP | FN | Précision | Rappel |
|---|--:|--:|--:|--:|--:|
| avant (run publié) | 121 | 217 | 80 | 0.358 | 0.602 |
| après règles de rôle (#958 partie 1, version revue) | 121 | 215 | 80 | 0.360 | 0.602 |

**0 IoC gold retenu** (vérifié cas par cas : `starter.ps1` / `restore.ps1`,
scripts déposés par le malware, ne sont plus classés victime — la ligne de
liste « 4. Victim's phone number… » n'est plus un heading, et un fichier sans
chemin n'est pas une mention de victime ; `lapas.live`, domaine factice du
gold, non plus — le mot-clé doit précéder la valeur). Les 2 valeurs retenues
sont des FP (`cloud.google.com` en référence, `api.ipify.org` comme service
interrogé ; `com.example.androvirus` n'est plus retenu depuis l'agrégation
défangée — une mention « C2 » ailleurs dans le rapport gagne, comme prévu).
La couche IoC d'extraction est inchangée (P=0.396,
R=0.679 sur les entités du run) : le SCO ships, seul l'Indicator est retenu
(ADR-0095).

Sur 8 rapports l'effet est petit par construction : la précision IoC est
concentrée sur les figures lues, hors périmètre du rôle. La mesure à suivre
reste celle du ticket : P/R IoC et Indicator séparément sur le bundle, et
« Indicators malveillants perdus » — ici **0**.
