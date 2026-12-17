# Diagnostic des faux positifs IoC — issue #958 (run `qualified-vllm-inhouse-1`)

258 faux positifs IoC. La cause dominante décide de la suite.

| Cause | FP | Exemples |
|---|--:|---|
| `figure_table_ocr` | 125 | apt44-mandiant-2024 · agent.pdb<br>apt44-mandiant-2024 · dcratbuild.managers.dcrat<br>apt44-mandiant-2024 · whitehouse.init<br>apt44-mandiant-2024 · whitehouse.lookup<br>apt44-mandiant-2024 · wscript.shell |
| `texte:yara_code` | 42 | apt44-mandiant-2024 · bat.bdt<br>apt44-mandiant-2024 · bsd.bst<br>apt44-mandiant-2024 · go.buildid<br>apt44-mandiant-2024 · main.gethash<br>apt44-mandiant-2024 · main.newaddress |
| `texte:autre` | 23 | apt44-mandiant-2024 · CVE-2022-30190<br>cert-polska-energy-2025 · 033cb31c081ff4292f82e528f5cb78a5<br>cert-polska-energy-2025 · 03816462daba8cc18a6c4531009602c2<br>cert-polska-energy-2025 · 60c70cdcb1e998bffed2e6e7298e1ab6<br>cert-polska-energy-2025 · 65099f306d27c8bcdd7ba3062c012d24 |
| `texte:lien_reference` | 20 | apt44-mandiant-2024 · https://artikrh.github.io/posts/weevely-backdoor-analysis<br>apt44-mandiant-2024 · https://github.com/epinna/weevely3/tree/master/core<br>apt44-mandiant-2024 · https://twitter.com/ESETresearch/status/1496581903205511181<br>cert-polska-energy-2025 · https://blog.talosintelligence<br>cert-polska-energy-2025 · https://github.com/b23r0/ |
| `ecart_gold` | 8 | cert-polska-energy-2025 · C:\Users\[redacted]\Downloads\dynacom_update.exe<br>cert-polska-energy-2025 · C:\inetpub\pub\dynacom_update.exe<br>cert-polska-energy-2025 · C:\inetpub\pub\schtask.exe<br>cert-polska-energy-2025 · update.exe<br>greyvibe-withsecure-2026 · Service.lnk |
| `liste_benigne:reference_site:security-provider-blogpost` | 8 | cert-polska-energy-2025 · https://mwdb.cert.pl/<br>greyvibe-withsecure-2026 · https://cert.gov.ua/article/39934<br>greyvibe-withsecure-2026 · https://cert.gov.ua/article/6288271<br>greyvibe-withsecure-2026 · https://cyber.wtf/2023/12/06/the-csharp-streamer-rat/<br>greyvibe-withsecure-2026 · https://www.cybereason.com/blog/threat-analysis-lummastealer-2.0 |
| `liste_benigne:legitimate_file:windows` | 7 | cert-polska-energy-2025 · cmd.exe<br>cert-polska-energy-2025 · powershell.exe<br>cert-polska-energy-2025 · schtasks.exe<br>greyvibe-withsecure-2026 · calc.exe<br>greyvibe-withsecure-2026 · cmd.exe |
| `role:malicious` | 6 | apt44-mandiant-2024 · CVE-2019-10149<br>apt44-mandiant-2024 · itchyspark.smb<br>apt44-mandiant-2024 · itchyspark.wmi<br>apt44-mandiant-2024 · regeorg.neo<br>apt44-mandiant-2024 · SHARPCOFFE.VBS |
| `texte:version_firmware` | 5 | cert-polska-energy-2025 · 12.6.6.0<br>cert-polska-energy-2025 · 12.7.3.0<br>cert-polska-energy-2025 · 13.1.1.0<br>cert-polska-energy-2025 · 13.5.2.0<br>cert-polska-energy-2025 · 13.5.3.0 |
| `texte:chemin_victime` | 5 | greyvibe-withsecure-2026 · HKLM\SOFTWARE\Microsoft\Windows<br>industroyer2-eset-2022 · /dev/dsk/<br>industroyer2-eset-2022 · /dev/random<br>shinyhunters-gcb-2026 · /dev/null<br>shinyhunters-gcb-2026 · /usr/bin:/bin |
| `liste_benigne:popular_domain:tranco10k` | 2 | cert-polska-energy-2025 · pastebin.com<br>industroyer2-eset-2022 · justice.gov |
| `liste_benigne:non_routable_address` | 2 | cert-polska-energy-2025 · 127.0.0.1<br>shinyhunters-gcb-2026 · 127.0.0.1 |
| `role:reference` | 1 | apt44-mandiant-2024 · cloud.google.com |
| `role:legitimate_abused` | 1 | greyvibe-withsecure-2026 · api.ipify.org |
| `role:victim` | 1 | greyvibe-withsecure-2026 · com.example.androvirus |
| `texte:contact` | 1 | industroyer2-eset-2022 · threatintel@eset.com |
| `liste_benigne:legitimate_file:unix` | 1 | shinyhunters-gcb-2026 · /etc/hosts |

## Mesures (couches séparées)

| Couche | P | R | TP | FP | FN |
|---|--:|--:|--:|--:|--:|
| IoC, couche extraction (entités du run) | 0.396 | 0.679 | 169 | 258 | 80 |
| IoC, couche SCO du bundle exporté | 0.390 | 0.667 | 166 | 260 | 83 |
| Indicator, avant rôle | 0.402 | 0.630 | 157 | 234 | 92 |
| Indicator, après règles de rôle #958 | 0.405 | 0.630 | 157 | 231 | 92 |

**3 valeurs indiquées retenues par une règle de rôle** (rôles non malveillants), **0 IoC gold perdus** (la plus grave des erreurs) :

- `cloud.google.com` (apt44-mandiant-2024) — rôle `reference`, raison `further_reading`
- `api.ipify.org` (greyvibe-withsecure-2026) — rôle `legitimate_abused`, raison `service_queried`
- `com.example.androvirus` (greyvibe-withsecure-2026) — rôle `victim`, raison `victim_named`

## Question LLM avec citation (partie 2 de #958)

Sur ce run, 3 FP sont retenus par les règles de rôle et 0 tombent en `undetermined` (aucune règle ne renvoie ce rôle : les règles ne tranchent que quand elles lisent une tournure sûre). La cause dominante étant la lecture de figures/tableaux et les chaînes de code (hors périmètre du rôle), et aucun IoC gold n'étant retenu, la question LLM avec citation n'est pas justifiée sur ce jeu ; elle le redeviendra quand une règle laissera des cas `undetermined`. Mesure exécutée avec `SKIP_HEAVY_MODELS=1` (aucun modèle lourd : règles et listes seules).

