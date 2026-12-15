# Mesure d’ingestion #983 — lot 1

Comparaison du lecteur de `41889894` et du lecteur modifié, sur les mêmes
sources du jeu interne, en lecture seule. La mesure utilise le même environnement
avec MarkItDown, le même OCR (`eng`) et le même Stage 2 pour les deux lectures :
refanging, chunking adaptatif, extraction principale et déduplication par type et
valeur. Les modèles lourds et les autres étapes sont hors mesure.

Les caractères ajoutés et retirés proviennent d’un diff de texte ; l’identité
compare tous les octets UTF-8 du texte extrait. Les correspondances IoC sont
calculées contre le gold de la couche `iocs`. Les nouvelles prédictions hors
gold sont comptées comme faux positifs selon le protocole du jeu, à l’exclusion
des observables annotés hors IoC. Les lignes sont numérotées dans l’ordre des
identifiants du corpus.

| N° | Octets identiques (0/1) | Car. avant | Car. après | Car. + / − | Stage 2 avant → après | Stage 2 + / − | IoC + / − | IoC gold + / − | Faux positifs + |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0 | 105 912 | 113 243 | 59 981 / 52 650 | 46 → 46 | 0 / 0 | 0 / 0 | 0 / 0 | 0 |
| 2 | 0 | 57 587 | 65 528 | 11 906 / 3 965 | 119 → 121 | 3 / 1 | 3 / 1 | 0 / 0 | 3 |
| 3 | 1 | 9 667 | 9 667 | 0 / 0 | 51 → 51 | 0 / 0 | 0 / 0 | 0 / 0 | 0 |
| 4 | 1 | 191 443 | 191 443 | 0 / 0 | 84 → 84 | 0 / 0 | 0 / 0 | 0 / 0 | 0 |
| 5 | 1 | 17 713 | 17 713 | 0 / 0 | 1 → 1 | 0 / 0 | 0 / 0 | 0 / 0 | 0 |
| 6 | 1 | 17 276 | 17 276 | 0 / 0 | 21 → 21 | 0 / 0 | 0 / 0 | 0 / 0 | 0 |
| 7 | 1 | 9 384 | 9 384 | 0 / 0 | 32 → 32 | 0 / 0 | 0 / 0 | 0 / 0 | 0 |
| 8 | 1 | 16 273 | 16 273 | 0 / 0 | 25 → 25 | 0 / 0 | 0 / 0 | 0 / 0 | 0 |
| **Total** | **6/8** | **425 255** | **440 527** | **71 887 / 56 615** | **379 → 381** | **3 / 1** | **3 / 1** | **0 / 0** | **3** |

Le gain net de 15 272 caractères inclut la mise en forme. Les deux textes
modifiés sont ceux des PDF mixtes nº 1 (1 page scannée sur 40) et nº 2 (3 sur
46). Les trois nouveaux faux positifs selon le gold et l’unique prédiction
retirée concernent le nº 2. Aucune prédiction retirée ne correspondait à un IoC
annoté. Le jeu contenait sept PDF, un HTML et aucun DOCX.

## Vérification des bornes sur fichiers générés

| Format | Paragraphes utiles | Octets du fichier | Octets de la partie lue | Temps du cas (s) |
|---|---:|---:|---:|---:|
| DOCX | 1 | 36 271 | 9 386 | 0,206 |
| DOCX | 10 000 | 37 515 | 429 344 | 0,361 |
| HTML | 1 | 1 062 | 1 062 | 0,002 |
| HTML | 20 000 | 221 051 | 221 051 | 87,903 |

Les deux DOCX conservent leurs paragraphes à 19 niveaux de parcours, puis
écartent la branche de 200 contrôles imbriqués à la limite de 32 niveaux. Le
paragraphe suivant reste lisible. Dans les deux HTML, la déclaration qui finit
au 1 024e octet est reconnue ; celle qui commence au-delà déclenche le repli
Windows-1252 et sa note. Le temps de chaque cas inclut la génération du fichier ;
chaque cas HTML effectue deux lectures, une de chaque côté de la borne.
