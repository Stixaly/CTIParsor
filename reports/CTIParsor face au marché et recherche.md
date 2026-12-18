# CTIParsor devance le marché sur la confiance

Par rapport aux produits commerciaux et open source qui transforment des rapports CTI en STIX 2.1, CTIParsor **n'est pas en retard dans l'ensemble**. Il est **pionnier** sur la couche de confiance (citation verbatim vérifiée pour chaque affirmation, consensus entre modèles, gradation des preuves de type OTAN/Amirauté) et sur la transparence : c'est à notre connaissance le seul outil, open source ou commercial, qui publie des précisions, rappels et F1 de bout en bout, y compris les mauvais. Il est **au niveau, voire au-dessus de l'état de l'art publié, sur les techniques ATT&CK** : F1 micro 0,690 au niveau parent sur le jeu de test AnnoCTR, contre 56,6 pour le meilleur résultat de l'article d'origine. Il est **dans la moyenne d'un domaine où personne n'est bon sur les relations** : son F1 strict de 0,27 se situe entre les 0,16 et 0,70 qu'un audit de 2026 obtient pour un même jeu de prédictions selon la règle d'appariement. Il est **en retard sur la précision des entités** (malware P 0,23, acteurs P 0,29, contre 0,72 à 0,88 de F1 dans les articles), **sur les campagnes** (F1 0) et **sur les IoC** (F1 0,56 pour une tâche que les éditeurs considèrent résolue). Côté produit, il est **en retard sur les intégrations** : pas de serveur MCP, pas de MISP, pas d'Attack Flow, pas d'ingestion continue. Ce sont aujourd'hui des fonctions attendues. Sa marge de progression la plus rentable n'exige pas de nouveaux modèles. Les travaux 2025-2026 désignent quatre leviers précis, chacun aligné sur une classe d'erreur mesurée par le projet : filtrer les relations selon trois questions (support textuel, pertinence pour l'incident, justesse du prédicat), remplacer la confiance verbalisée par une fréquence de rééchantillonnage, sélectionner les techniques parmi des candidats confusables, et se mesurer sur un benchmark public de relations (AZERG). Une réserve pèse sur tout le diagnostic : le jeu d'or interne ne compte que 8 rapports annotés avec l'aide d'une IA par un seul arbitre, et le run de référence a tourné sur un modèle non qualifié ([inhouse-bundle-2026-12-13](../docs/eval/inhouse-bundle-2026-12-13.md)).

## Un verdict à trois vitesses selon la dimension

Le tableau ci-dessous résume la position de CTIParsor dimension par dimension. Le détail et les sources suivent dans les sections suivantes.

| Dimension | Verdict | Chiffre CTIParsor | Point de comparaison |
|---|---|---|---|
| Techniques ATT&CK (parent) | **Au niveau / au-dessus du SOTA publié** | AnnoCTR test F1 0,690 ; interne F1 0,680 (P 0,77 R 0,61) | AnnoCTR 56,6 ; CTI-ATE GPT-4 0,639 ; CTI-HAL rapports longs 61,0 |
| Techniques (identifiant exact) | **En retrait** | AnnoCTR test exact 0,415 | TTP-R1 : +7,4 pts sur les sous-techniques face à Claude Sonnet 4.5 + RAG (prépublication) |
| Relations | **Dans la moyenne d'un domaine faible** | F1 strict 0,273 (P 0,21 R 0,40) | Audit 2026 : 0,158 (exact) à 0,699 (plongement) pour les mêmes prédictions |
| Entités malware / acteur | **En retard en précision** | P 0,23 / 0,29, R 0,88 / 0,96 | aCTIon F1 72 / 80 ; AZERG détection 84,4 |
| Campagnes | **En retard** | F1 0 (12 FN, 4 FP) | Aucun remède publié ; rappel de campagne 0,72 chez Mezzi et al. |
| IoC | **En retard** | F1 0,564 (P 0,50 R 0,64) | Gleaner : précision 92,8 % ; les éditeurs jugent la tâche résolue |
| Preuves / anti-hallucination | **Pionnier** | citation verbatim, consensus, gradation | Aucun concurrent ne documente de vérification par affirmation |
| Calibration de la confiance | **Comme tout le monde, donc mal** | ECE relations 0,69-0,71 | ECE verbalisée 0,59-0,88 dans la littérature |
| Déploiement souverain / hors ligne | **En avance** (avec une réserve) | Docker Compose, LLM ouverts, air-gap expérimental | IA documentaire Filigran : service hébergé ; txt2stix : API hébergées |
| Intégrations | **En retard** | export OpenCTI, Navigator, pas de MISP ni de MCP | MCP chez RF, EclecticIQ, Intel 471, Filigran |

L'avance sur la confiance est réelle mais ne se mesure pas encore. Aucun concurrent ne publie de chiffre, et CTIParsor n'a pas encore prouvé que sa vérification par citation améliore la précision des relations : 485 de ses 489 faux positifs de relation portent une confiance d'au moins 70. Le différenciateur existe dans l'architecture ; il reste à le traduire en précision mesurée.

## Le marché vend de l'ingestion, pas de la qualité mesurée

### Les éditeurs commerciaux extraient un sous-ensemble de STIX sans publier de métrique

En 2026, l'ingestion assistée par IA de rapports non structurés est devenue une fonction standard des plateformes de renseignement (TIP). En revanche, **aucun éditeur examiné ne publie de précision, de rappel ou de F1** pour l'extraction rapport → STIX ou rapport → ATT&CK, et **aucun benchmark indépendant d'un extracteur commercial n'existe** publiquement. Toutes les capacités ci-dessous sont donc des déclarations d'éditeurs.

Le marché se divise en deux groupes. Le premier réunit les TIP qui analysent les documents du client. Chez Filigran, le connecteur `import-document-ai` d'OpenCTI 6.6 n'extrayait à son lancement en 2025 que Malware, Intrusion Set et Country, était réservé à l'Enterprise Edition et envoyait le texte à un service hébergé par Filigran ([Filigran, mai 2025](https://filigran.io/blog/import-document-ai-supercharge-your-entity-extraction-capabilities/)). Le README actuel du connecteur annonce une liste plus large (Attack Pattern, Vulnerability, Tool, Sector… et les relations `uses`, `targets`, `exploits`, `originates-from`, `located-at`), toujours via le service Ariane et une licence EE ([README du connecteur](https://github.com/OpenCTI-Platform/connectors/tree/master/internal-import-file/import-document-ai)). En septembre 2025, Filigran annonçait encore l'extraction documentaire « dans les prochains mois », avec toutes les fonctions IA réservées à l'EE ([Filigran, sept. 2025](https://filigran.io/blog/weaving-ai-intelligence-into-threat-management-with-xtm-agentic-ai/)). XTM One, lancé le 9 juin 2026, ajoute « bring your own LLM » et une option sur site, sans aucune affirmation sur la provenance ([Filigran XTM One](https://filigran.io/platform/xtm-one/) ; [Help Net Security](https://www.helpnetsecurity.com/2026/06/09/filigran-xtm-one/) ; [BusinessWire](https://www.businesswire.com/news/home/20260609723131/en/)). L'agent « CTI STIX Harvester », décrit comme produisant des « graphes STIX 2.1 entièrement enrichis », **n'est pas vérifié** : on ne le trouve que dans des mentions secondaires ([listing tiers](https://www.beri.net/tools/filigran-xtm-one)). OpenCTI reste un graphe STIX 2.1 avec des espaces de brouillon pour la relecture ([draft workspaces](https://filigran.io/blog/preview-data-ingestion-with-draft-workspaces) ; [docs IA 6.7](https://docs.opencti.io/6.7.X/reference/artificial-intelligence/)).

Les autres acteurs du premier groupe :

- **Feedly** offre l'export STIX 2.1 le plus riche du marché : IoC, TTP, acteurs, malware et CVE liés à l'article, y compris pour les PDF téléversés et le renseignement fermé du client ([IoC](https://feedly.com/threat-intelligence/use-cases/collect-ioc) ; [Feedly → EclecticIQ](https://feedly.com/new-features/posts/ingest-threat-data-with-context-feedly-ti-to-eclecticiq) ; [PDF](https://feedly.com/new-features/posts/pdfs-in-feedly-turn-static-pdfs-into-actionable-threat-intelligence) ; [closed-source](https://feedly.com/new-features/posts/analyze-your-closed-source-intelligence-in-feedly)). L'exactitude n'est revendiquée que qualitativement, le service est uniquement SaaS, et un revendeur affiche environ 3 200 $/mois (non vérifié) ([Feedly Ask AI](https://feedly.com/threat-intelligence/landing/john-hammond-ai-video-mar25) ; [SoftwareOne](https://platform.softwareone.com/product/threat-intelligence/PCP-6821-8431)).
- **Cyware Quick Add Intel** normalise indicateurs, vulnérabilités et TTP en objets STIX relus par l'analyste. Le LLM, le mode de déploiement et l'exactitude ne sont pas indiqués ([Cyware, janv. 2026](https://www.cyware.com/blog/eliminating-manual-threat-ingestion-with-cywares-ai-powered-quick-add-intel) ; [use case CTIX](https://cyware.com:443/use-case/unstructured-threat-intel-advisory-automation)).
- **EclecticIQ** revendique une extraction d'entités par IA alignée STIX 2.1 et ATT&CK, propose un serveur MCP depuis IC 3.8 et l'extension Threat Scout avec éditeur de relecture ([packages](https://www.eclecticiq.com/packages) ; [IC 3.6](https://blog.eclecticiq.com/eclecticiq-intelligence-center-3.6-built-for-finished-intel-custom-data-modeling-and-faster-investigations) ; [MCP](https://blog.eclecticiq.com/eclecticiq-mcp-server) ; [Threat Scout](https://eclecticiq.com/products/threat-scout)). Son projet de R&D **CTI-AI** travaille justement sur le mapping LLM des relations `uses`, `targets` et `indicates`. Il ne publie **aucun résultat chiffré** et désigne « l'annotation incohérente et l'absence de vérité terrain » comme principal obstacle ([EclecticIQ CTI-AI](https://www.eclecticiq.com/projects/cti-ai-advancing-cyber-threat-intelligence-with-artificial-intelligence)).
- **ThreatConnect** classe le texte vers **632 techniques et sous-techniques** « au niveau de confiance de 95 % », sans précision ni rappel ([doc ATT&CK AI](https://knowledge.threatconnect.com/docs/mitre-attack-ai-classification-in-threatconnect)). Sur 90 jours, il a étiqueté 90 % de 7 000 rapports OSINT, ce qui mesure une couverture et non une exactitude ([CAL 3.13](https://knowledge.threatconnect.com/docs/cal-3-13-release-notes), via résumé de recherche). Depuis CAL 3.14, il extrait aussi les règles de détection citées dans les rapports, dans 10 langages, ainsi que MITRE ATLAS ([CAL 3.14](https://knowledge.threatconnect.com/docs/cal-3-14-release-notes)).
- **Google Threat Intelligence**, avec « Submit your OSINT », extrait tous les IoC et quelques champs de catégorisation, mais pas de TTP ([changelog nov. 2025](https://gtidocs.virustotal.com/changelog/november-3rd-2025-agentic-docs-cape-payload-extraction-code-insight-code-analysis-endpoint-process-your-own-osint-and-more)). S'y sont ajoutés l'OCR de PDF via Gemini 3, le scan privé et l'export d'IoC en STIX ([janv. 2026](https://gtidocs.virustotal.com/changelog/january-12th-2026-gemini-3-integrated-in-agentic-ocr-support-for-pdf-files-in-agentic-new-middle-east-storage-region-for-private-scanning-and-more) ; [févr. 2026](https://gtidocs.virustotal.com/changelog/february-16th-2026-clipboard-keystroke-in-private-scanning-bulk-user-management-agentic-enhancements-and-more) ; [mai 2026](https://gtidocs.virustotal.com/changelog/may-25th-2026-advanced-hta-office-document-analysis-persistent-file-system-in-agentic-macos-cdhash-extraction-3rd-party-integrations-threat-profiles-bulk-ioc-downloads-collections-expansion-and-more) ; [SecOps](https://docs.cloud.google.com/chronicle/docs/detection/answer-threat-intelligence-questions-gemini)).
- **Anomali Copilot** analyse pages web et PDF vers ThreatStream, sans mapping STIX documenté ([docs](https://docs.anomali.com/Content/Features/Anomali_Copilot/Anomali_Copilot_TS/Copilot_in_ThreatStream.htm) ; [vue d'ensemble](https://docs.anomali.com/Content/Features/Anomali_Copilot/Anomali_Copilot_Overview.htm) ; [blog](https://www.anomali.com/blog/anomali-copilot-the-next-level-of-ai-powered-security-operations)).
- **ThreatQ ACE** combine NER et mots-clés ([guide ACE](https://helpcenter.threatq.com/assets/PDFs/Integrations/ThreatQ_ACE_Operation_Guide_v1.1.2.pdf) ; [Securonix community](https://connect.securonix.com/platform-architecture-configuration-20/threatq-native-parsing-capabilities-427)). Racheté par Securonix, il ajoute un agent où « le client garde le contrôle de la couche modèle » ([datasheet](https://www.securonix.com/wp-content/uploads/2026/05/26_Threat-Research-Agent_DataSheet_01.pdf) ; [comparatif Cyware, partial](https://www.cyware.com/blog/cyware-vs-threatq-which-threat-intelligence-platform-fits-your-soc-in-2026)).

Le second groupe applique l'IA à son propre corpus et à son propre graphe. Ces acteurs ne sont pas des concurrents directs de CTIParsor :

- **Recorded Future** : Master ID sur 2,9 K acteurs, 466 K vulnérabilités et 4 Md d'IP, serveur MCP, mais aucune sortie STIX ni extraction de documents client documentée ([datasheet 2026](https://assets.recordedfuture.com/Datasheets/2026_0313%20-%20Recorded%20Future%20AI.pdf) ; [page IA](https://www.recordedfuture.com/platform/ai)).
- **Microsoft** : agent de briefing qui génère des rapports, sans en extraire ([Tech Community](https://techcommunity.microsoft.com/blog/defenderthreatintelligence/introducing-the-threat-intelligence-briefing-agent/4390821) ; [Learn](https://learn.microsoft.com/copilot/security/threat-intel-briefing-agent)).
- **CrowdStrike Charlotte AI** : génération YARA, certification ISO/IEC 42001 ([page](https://www.crowdstrike.com/en-us/platform/charlotte-ai/) ; [datasheet](https://www.crowdstrike.com/content/dam/crowdstrike/marketing/en-us/documents/pdfs/data-sheets/Charlotte-AI-Mission-Ready-Agents.pdf)).
- **Flashpoint** ([PR](https://flashpoint.io/news/flashpoint-unveils-ai-summarization-for-search-and-investigations-at-black-hat-usa-2025/) ; [updates](https://flashpoint.io/resources/product-updates) ; [IA](https://flashpoint.io/why-flashpoint/artificial-intelligence/)).
- **Intel 471 Verity471 / MCP471** ([plateforme](https://intel471.com/platform/cyber-threat-intelligence) ; [Verity471](https://www.intel471.com/blog/introducing-verity471-cyber-threat-intelligence-ready-to-operationalize) ; [MCP471](https://www.intel471.com/blog/introducing-mcp471-and-agent471-bringing-intelligence-into-the-ai-workflows-analysts-use)).
- **Unit 42 / XSIAM**, qui extrait des indicateurs depuis des alertes et non depuis des rapports ([XTI indicators](https://cortex-docs.paloaltonetworks.com/cortex-xsiam/detect-investigate-and-respond-to-threats/threat-management/extended-threat-intelligence/xti-indicators) ; [XTI](https://cortex-docs.paloaltonetworks.com/cortex-xsiam/detect-investigate-and-respond-to-threats/threat-management/extended-threat-intelligence)).
- **Sekoia**, nativement STIX 2.1, sans extraction LLM documentée côté client ([docs](https://docs.prod.sekoia.io/cti/features/consume/external_reports/) ; [Filigran × Sekoia](https://filigran.io/blog/combining-sekoia-io-threat-intelligence-and-opencti) ; [AWS](https://aws.amazon.com/marketplace/pp/prodview-zyg5z7rbqacie)).
- **Silobreaker** est le seul qui montre à l'analyste **les extraits sources utilisés par l'IA**. C'est la fonction commerciale la plus proche de la citation verbatim de CTIParsor ([datasheet IA](https://www.silobreaker.com/wp-content/uploads/2025/02/Silobreaker_AI_Empowering_Analysts_DS_Digital_2025.pdf) ; [blog](https://www.silobreaker.com/blog/unlock-faster-intelligence-led-decisions-with-silobreakers-new-ai-tool/) ; [datasheet CTI](https://www.silobreaker.com/wp-content/uploads/2023/03/Silobreaker_CyberThreatIntel_DS_A4_Digital.pdf)).

Viennent enfin quelques acteurs de niche : Binalyze Fleet ([KB](https://kb.binalyze.com/fleet/features/threat-intelligence)), TI Mindmap HUB (maturité non vérifiée, [BSides Luxembourg 2026](https://pretalx.com/bsidesluxembourg-2026/talk/Z8EPNM)) et ATIS de l'INL ([INL](https://inlsoftware.inl.gov/product/atis)). Gartner suit plus de 100 produits de TI et a publié en 2026 un Magic Quadrant « Cyberthreat Intelligence Technologies », mais le contenu est payant et non vérifié ([Market Guide 2024](https://assets.recordedfuture.com/Reports/Market-Guide-for-Security-Threat-Intelligence-Products-and-Services.pdf) ; [abstract](https://www.gartner.com/en/documents/7984137) ; [Cyware sur Gartner](https://www.cyware.com/blog/future-proofing-cyber-threat-intelligence-how-cyware-delivers-on-gartners)).

La tendance commerciale 2025-2026 ne porte pas sur la qualité d'extraction mais sur **les assistants agentiques et les serveurs MCP** branchés sur des graphes propriétaires. L'avantage des éditeurs tient aux données et à l'échelle : Feedly fait tourner plus de 1 000 modèles sur des millions de sources ([Feedly](https://feedly.com/new-features/posts/quickly-discover-and-collect-indicators-of-compromise-from-millions-of-sources)), Flashpoint a compté 2,9 M de messages criminels liés à l'IA en un mois ([Flashpoint](https://flashpoint.io/news/flashpoint-releases-2026-global-threat-intelligence-report/)). S'y ajoutent les extensions navigateur ([Anomali](https://docs.anomali.com/Content/Features/Anomali_Copilot/Anomali_Copilot_TS/Copilot_Highlighted_Entities.htm) ; [Filigran](https://filigran.io/blog/filigran-xtm-browser-extension/)) et la génération de rapports finis. CTIParsor ne peut ni ne doit rivaliser sur la collecte propriétaire.

### En open source, txt2stix est le seul concurrent mûr

Le seul concurrent open source maintenu qui couvre la chaîne complète « rapport → bundle STIX 2.1 avec LLM » est la pile **txt2stix / stixify** de DOGESEC (Apache-2.0). txt2stix compte 88 étoiles, en est à la version 1.8.32 du 12 décembre 2026 et a publié **85 versions** ([GitHub](https://github.com/muchdogesec/txt2stix) ; [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/muchdogesec%2Ftxt2stix) ; [PyPI](https://pypi.org/pypi/txt2stix/json)). Son catalogue d'extraction est très large : environ 70 types, dont CWE, ATLAS, DISARM, D3FEND, F3, IBAN et portefeuilles crypto ([config.yaml](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/includes/extractions/ai/config.yaml)). Il génère des Attack Flow et des couches Navigator, trie les contenus pour ne garder que la CTI, et applique TLP, PAP et Amirauté, mais **au niveau du rapport et sur saisie de l'utilisateur** ([README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md)).

Ses garde-fous restent minces :

- en multi-modèle, il fait **l'union** dédupliquée des extractions, pas un vote ;
- le seul mécanisme de preuve est une invite optionnelle, propre à un modèle (`TXT2STIX_LUNA_SOURCE_EVIDENCE`), dont la vérification n'est pas documentée ;
- le README ne liste que des API hébergées ;
- il ne publie **aucun chiffre d'exactitude**.

stixify est open core : la version SaaS a « beaucoup de fonctions supplémentaires » ([stixify](https://github.com/muchdogesec/stixify) ; [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/muchdogesec%2Fstixify) ; [file2txt](https://pypi.org/pypi/file2txt/json) ; [ecosyste.ms file2txt](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/muchdogesec%2Ffile2txt) ; [stix2arango](https://pypi.org/pypi/stix2arango/json) ; [obstracts](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/muchdogesec%2Fobstracts) ; [CTIBUtler](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/muchdogesec%2Fctibutler)). Le même éditeur publie **txt2detection** ([PyPI](https://pypi.org/project/txt2detection/)).

Le reste se répartit en trois catégories :

- **Prototypes académiques** :
  - **CTINexus** : MIT, 92 étoiles, Ollama possible, mais sortie JSON et graphe, **pas STIX** ([README](https://raw.githubusercontent.com/peng-gao-lab/CTINexus/main/README.md) ; [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/peng-gao-lab%2Fctinexus) ; [PyPI](https://pypi.org/pypi/ctinexus/json)).
  - **LADDER** : notebooks cassés selon son propre README ([README](https://raw.githubusercontent.com/aiforsec/LADDER/main/README.md) ; [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/aiforsec%2FLADDER)).
  - **AttacKG**, archivé ([ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/li-zhenyuan%2FKnowledge-enhanced-Attack-Graph)), et **rcATT** ([ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/vlegoy%2FrcATT)).
  - **AZERG** : modèles sur Hugging Face ([arXiv](https://arxiv.org/html/2507.16576v1)).
  - **TTPXHunter**, dont le code n'est pas vérifié ([arXiv](https://arxiv.org/html/2403.03267v3)), et **aCTIon**, dont le code est introuvable ([arXiv](https://arxiv.org/pdf/2307.10214)).
- **Outils figés** : **TRAM**, limité à 50 techniques, sans commit depuis mai 2025, encore en ATT&CK v13 ([ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/center-for-threat-informed-defense%2Ftram) ; [README](https://raw.githubusercontent.com/center-for-threat-informed-defense/tram/main/README.md) ; [CTID](https://ctid.mitre.org/projects/threat-report-attck-mapper-tram/) ; [v1 archivé](https://ctid.mitre.org/projects/threat-report-attck-mapper-tram-v1/) ; [ancien dépôt](https://awesome.ecosyste.ms/projects/github.com%2Fmitre-attack%2Ftram)).
- **Bibliothèques d'IoC** :
  - **ioc-finder**, actif ([ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/fhightower%2Fioc-finder) ; [PyPI](https://pypi.org/pypi/ioc-finder/json)) ;
  - **iocextract**, dormant ([PyPI](https://pypi.org/pypi/iocextract/json)) ;
  - **ioc_parser** ([armbues](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/armbues%2Fioc_parser) ; [fork PAN](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/PaloAltoNetworks%2Fioc-parser)) ;
  - **cacador** ([ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/sroberts%2Fcacador)).

**MISP** reste à base de règles ([MISP](https://github.com/MISP/MISP) ; [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/MISP%2FMISP) ; [misp-modules](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/MISP%2Fmisp-modules) ; [misp-stix](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/MISP%2Fmisp-stix)). L'IA documentaire d'**OpenCTI**, dont la plateforme compte 10 640 étoiles, n'est pas un concurrent open source puisqu'elle exige une licence EE et le service Ariane ([ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/OpenCTI-Platform%2Fopencti) ; [docs](https://docs.opencti.io/latest/reference/artificial-intelligence/) ; [communiqué](https://filigran.io/press-releases/filigran-introduces-agentic-ai-for-threat-detection-and-response)).

Les nouveaux venus de 2026 sont des projets amateurs à 0 étoile, mais leurs idées sont instructives :

- **Gleaner** : sorties déterministes, seul à publier des chiffres sur AnnoCTR ([GitHub](https://github.com/hugo-kte/cti-to-stix)) ;
- **CTI-Automator** : serveur FastMCP, Ollama par défaut ([README](https://raw.githubusercontent.com/kta41/CTI-Automator/main/README.md) ; [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/kta41%2FCTI-Automator)) ;
- **Karasu** : relecture puis envoi vers MISP ([README](https://raw.githubusercontent.com/Sorakurai/karasu/main/README.md)) ;
- d'autres projets plus modestes ([cti_toolkit](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/tmakola22-pixel%2F-cti_toolkit) ; [itrust6g](https://github.com/epu-ntua/itrust6g-data-orchestration-agent) ; [CTI-Incident-Analysis](https://github.com/angelospapoutsis/CTI-Incident-Analysis)).

CTIParsor s'appuie déjà sur des briques dont l'activité varie : GLiNER est actif, alors que CyNER et SecureBERT sont dormants ([GLiNER](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/urchade%2FGLiNER) ; [CyNER](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/aiforsec%2FCyNER) ; [SecureBERT](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/ehsanaghaei%2FSecureBERT) ; [Attack Flow](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/center-for-threat-informed-defense%2Fattack-flow)). CTIParsor lui-même est indexé publiquement ([GitHub](https://github.com/Stixaly/CTIParsor)).

### Tableau de positionnement

| Outil | Type | Objets / relations STIX | Preuve par affirmation | Métriques publiées | Local / air-gap | Intégrations |
|---|---|---|---|---|---|---|
| **CTIParsor** | OSS AGPL | Ensemble SDO/SRO étendu, règles citées → `indicator` | **Citation verbatim + consensus + gradation** | **Oui (P/R/F1 par couche)** | Oui (air-gap expérimental) | OpenCTI, Navigator ; pas MISP ni MCP |
| txt2stix / stixify | OSS Apache-2.0 + SaaS | ~70 types, relations IA, Attack Flow | Invite optionnelle propre à un modèle | Non | API hébergées (README) | ArangoDB, Navigator |
| CTINexus | OSS MIT (recherche) | Triplets JSON, pas STIX | Non | Article (EuroS&P) | Ollama | UI Gradio |
| OpenCTI Ariane | EE fermé | Liste élargie + 5 types de relation | « Entités présentes dans le texte » | Non | Non (service Filigran) | OpenCTI natif |
| Feedly TI | SaaS | IoC, TTP, acteur, malware, CVE | Lien vers l'article | Non | Non | STIX, MISP, Navigator |
| Cyware Quick Add | Commercial | IoC, vulnérabilités, TTP | Non documentée | Non | Historiquement sur site | TIP Cyware |
| ThreatConnect CAL | Commercial | Étiquettes ATT&CK (632), règles, ATLAS | Non | « 95 % confiance », pas de P/R | Non documenté | TIP ThreatConnect |
| Google TI | SaaS | IoC + catégorisation, pas de TTP | « Confidently identified » | Non | Non | Graphe GTI |
| Silobreaker | SaaS | Entités dans des briefs | **Extraits sources visibles** | Non | Non | STIX/TAXII pour IoC |
| Gleaner | OSS MIT (amateur) | 9 types, relations par cooccurrence | Non | Oui (AnnoCTR, TRAM) | Oui (sans LLM) | — |

Le constat est net. Sur la confiance (preuve par affirmation, consensus, gradation par objet) et sur la transparence, CTIParsor est **pionnier** : aucun produit, ouvert ou fermé, ne documente cette combinaison. Il est **à parité** sur l'export STIX 2.1 validé, OpenCTI, Navigator, TLP et la relecture humaine. Une note de recherche le disait en retard sur l'extraction de règles de détection face à ThreatConnect. **Ce n'est que partiellement exact** : le README de CTIParsor indique déjà qu'une règle YARA, Suricata, Snort ou Sigma citée dans un rapport devient un `indicator` si elle compile ([README](../README.md)). L'écart réel se limite au nombre de langages (10 chez ThreatConnect) et à ATLAS. Il est **en retard** sur l'étendue du catalogue, Attack Flow, MISP (que le README déclare non pris en charge en 1.0), MCP, l'ingestion continue et le packaging. Filigran reste le concurrent le plus direct, à cause de l'écosystème OpenCTI : son avance de couverture peut se refermer vite, alors que la couche de preuve est un différenciateur plus durable.

## Les scores de CTIParsor face aux benchmarks publiés

### Le protocole d'appariement change tout

Une mise en garde s'impose avant toute comparaison. Une prépublication de septembre 2026, « Ranked by the Matcher » (Bin Hakim et Song), le démontre :

- la règle d'appariement déclarée n'a pu être réimplémentée que pour **5 systèmes sur 12** ;
- recalculer 10 sorties selon 8 protocoles **inverse 11 classements sur 45** ;
- **un même jeu de prédictions va de 0,158 de F1 en appariement exact à 0,699 en appariement par plongement** ;
- CTINexus oscille entre 0,242 et 0,734 selon 7 protocoles ;
- CTIKG annonce une précision de 0,919 mais obtient un **F1 strict de 0,057** ;
- en mutualisant les documents, on gagne environ 0,03 de F1 ;
- aucun appariement mécanique ne dépasse ~70 % d'accord avec des humains, et l'appariement strict manque 40,2 % des correspondances que les humains acceptent ([arXiv 2609.01671](https://arxiv.org/abs/2609.01671) ; [HTML](https://arxiv.org/html/2609.01671) ; [code CTIForge](https://github.com/sbhakim/CTIForge)).

Les F1 de 85 à 95 % affichés par CTINexus et AZERG **ne sont donc pas comparables** au 0,27 de CTIParsor. Ce dernier apparie exactement des triplets typés et orientés (source, type, cible) après résolution des noms, au niveau du rapport et sur des PDF bruts : c'est le cadre le plus dur.

### Techniques : un résultat publiable

Sur le jeu de test AnnoCTR (34 rapports, 332 techniques parents au niveau document), CTIParsor obtient **P 0,679, R 0,702, F1 micro 0,690** ([baseline-2026-10](../docs/eval/baseline-2026-10.md)). Le meilleur résultat de bout en bout de l'article AnnoCTR (LREC-COLING 2024, évalué par les pairs) est de **56,6** (65,7 avec détection de référence) ([arXiv 2404.07765](https://arxiv.org/html/2404.07765v1) ; [ACL Anthology](https://aclanthology.org/2024.lrec-main.103)). La comparaison est loyale : même split de test, même métrique au niveau parent. Elle mérite d'être publiée, en précisant que la référence est un pipeline non-LLM de 2024.

D'autres points de repère situent CTIParsor dans le haut de la fourchette :

- **CTI-ATE (CTIBench, NeurIPS 2024)** : GPT-4 à 0,6388, avec une étiquette micro/macro incohérente dans l'article ([NeurIPS](https://proceedings.neurips.cc/paper_files/paper/2024/file/5acd3c628aa1819fbf07c39ef73e7285-Paper-Datasets_and_Benchmarks_Track.pdf) ; [GitHub](https://github.com/maveryn/cti-bench)). Un agrégateur non évalué par les pairs place GPT-4.1 à 69,6 et GPT-5-Mini à 68,1 ([SOTA2](https://www.sota2.com/research/sota/attack-technique-extraction-on-ctibench-ate)). CTI-ATE ne compte que 60 items, sous licence NC ([HF](https://huggingface.co/datasets/AI4Sec/cti-bench)).
- **CTI-HAL (prépublication)** : 61,0 sur les rapports longs contre 76,6 sur les courts ([arXiv 2504.05866](https://arxiv.org/html/2504.05866v1)).
- **Gleaner** : 0,557 sur TRAM ([GitHub](https://github.com/hugo-kte/cti-to-stix)).
- **Multi-étiquette par phrase sur rapports complexes** : une prépublication de juin 2026 ne dépasse pas **0,22** de F1 micro, et un résumé de recherche non vérifié y place GPT-4 vers 0,35 sur CTI-ATE en conditions dures ([arXiv 2606.18166](https://arxiv.org/abs/2606.18166) ; [PDF](https://arxiv.org/pdf/2606.18166)).

La faiblesse se situe au niveau de l'identifiant exact : **0,415 sur AnnoCTR test**, et sur dev 0,229 contre 0,609 au niveau parent. Le diagnostic du projet nuance ce chiffre. AnnoCTR annote presque toujours le parent (129 parents, 0 sous-technique sur dev). Dans 64 cas, CTIParsor émet une sous-technique sœur là où le jeu d'or ne contient que le parent. L'écart mesure donc d'abord une convention d'annotation ([ttp-exact-id-935-981](../docs/eval/ttp-exact-id-935-981.md)).

### Relations : bas dans l'absolu, normal pour le domaine

Les chiffres auto-déclarés sont élevés :

- **CTINexus (EuroS&P 2025)** : triplets F1 87,65 (P 93,69, R 82,34), prédiction de relation 90,99 ([arXiv 2410.21060](https://arxiv.org/pdf/2410.21060) ; [PDF EuroS&P](https://people.cs.vt.edu/penggao/papers/ctinexus-eurosp25.pdf)) ;
- **AZERG (RAID 2025)** : T3 95,47, T4 84,60 ([arXiv 2507.16576](https://arxiv.org/abs/2507.16576)) ;
- **aCTIon** : P 88, R 73 ([ar5iv](https://ar5iv.labs.arxiv.org/html/2307.10214)) ;
- **STIXnet** : relations 0,724 sur son propre jeu ([arXiv](https://arxiv.org/pdf/2303.09999v2)).

Ces scores sont mesurés étape par étape, souvent avec des entrées de référence, ou avec un appariement souple. AZERG l'illustre : son référentiel GPT-4o tombe à 62,77 en détection d'entités sur des rapports réels ([arXiv](https://arxiv.org/html/2507.16576v1)). Recalculé indépendamment, CTIForge sur GPT-4o atteint **0,475** de F1 triplet sur les 149 documents de CTINexus, contre 0,545 pour CTINexus à modèle égal ([arXiv 2609.01671](https://arxiv.org/html/2609.01671)). Le benchmark CTINexus ne comporte d'ailleurs que **11 documents de test** officiels.

Le 0,27 strict de CTIParsor se situe entre les scores exacts (0,16-0,24) et les scores souples (0,47-0,73) de l'audit. **Aucun système ne publie de F1 de relations STIX typées, strict, au niveau du rapport, sur PDF bruts**. Il n'existe donc pas d'état de l'art directement comparable.

Le tableau par type de relation montre où se perdent les points. `related-to` produit 162 FP pour 3 TP, `indicates` 173 FP. À eux deux, ils font **335 des 489 faux positifs**. À l'inverse, `attributed-to` (0/13) et `downloads` (0/11) ne sont jamais trouvés ([inhouse-bundle-2026-12-13](../docs/eval/inhouse-bundle-2026-12-13.md)).

### Entités et IoC : le vrai écart avec la littérature

Malware (P 0,228, R 0,885) et acteurs (P 0,290, R 0,957) ont un rappel excellent et une précision faible. Le même profil apparaît sur AnnoCTR test (malware P 0,197, acteurs P 0,119) : c'est donc un trait du système, pas un artefact du jeu d'or ([baseline-2026-10](../docs/eval/baseline-2026-10.md)). Les références publiées sont nettement au-dessus : aCTIon malware F1 72 et acteurs 80 ([ar5iv](https://ar5iv.labs.arxiv.org/html/2307.10214)), AZERG détection 84,43 et typage 88,49 ([arXiv](https://arxiv.org/abs/2507.16576)), Gleaner 0,625 sur AnnoCTR ([GitHub](https://github.com/hugo-kte/cti-to-stix)), RoBERTa 57,8 sur AnnoCTR ([arXiv](https://arxiv.org/html/2404.07765v1)).

Pour les IoC, F1 0,564 contre une précision de 92,8 % chez Gleaner. Le diagnostic du projet (issue #958, sur un autre run) attribue l'essentiel des faux positifs à deux causes : **la lecture OCR de figures et tableaux (125 sur 258)** et **les chaînes de code YARA (42)**. La regex fonctionne ; c'est le **contexte de la chaîne** qui pose problème ([ioc-fp-causes-958](../docs/eval/ioc-fp-causes-958.md)). Côté calibration, seule la couche IoC est à peu près calibrée (ECE 0,02). Les relations sont à 0,69-0,71 et malware/acteurs à 0,53-0,56 ([confidence-calibration-2026-12-17](../docs/eval/confidence-calibration-2026-12-17.md)).

## Huit techniques académiques alignées sur les erreurs mesurées

La littérature 2025-2026 converge sur un point. **L'erreur dominante des extracteurs LLM en CTI n'est pas l'invention de toutes pièces, mais la bonne chaîne prise dans le mauvais contexte.** Qian et al. estiment que 75,2 % des faux positifs sont des mentions d'arrière-plan et 22,8 % des entités pertinentes hors périmètre. Dans leur test, une seule phrase insérée liant une CVE sans rapport à la campagne est extraite **43 fois sur 45 et 45 fois sur 45**, avec une confiance moyenne de 96,4 et 79,1. Une consigne « concentre-toi sur l'incident » réduit le phénomène à 7/44 et 11/45 sans l'éliminer ([arXiv 2610.20417](https://arxiv.org/abs/2610.20417) ; [PDF](https://arxiv.org/pdf/2610.20417), prépublication de décembre 2026). Le filtre de noms absents du texte source dont CTIParsor dispose déjà traite donc le problème secondaire. L'effort doit porter sur **le filtrage par pertinence**.

Le tableau ordonne les techniques par rapport gain/coût pour CTIParsor. Tous les articles marqués « prépub. » sont des prépublications arXiv non évaluées par les pairs.

| Priorité | Classe d'erreur CTIParsor | Technique | Source | Effort |
|---|---|---|---|---|
| 1 | Relations : `indicates` sans preuve (168) et `related-to` par cooccurrence (82) | Filtre à trois niveaux L1/L2/L3 ; sortir les inférences de la couche « stated » | Qian et al. (prépub.) ; CTINexus | Faible |
| 2 | Calibration (ECE relations 0,70) | Fréquence de rééchantillonnage (N=3-5, T≈0,7) puis table isotonique | Qian et al. (prépub.) ; Mezzi et al. | Moyen (3-5× appels sur l'étape relations) |
| 3 | Mauvais prédicat (40), mauvaise direction (34), spéculation (21), temporalité (11), négation (4) | Décomposer en « paire liée ? » puis « quel type ? » ; argumentation pour/contre par candidat | AZERG (RAID 2025) ; ARBITRA (prépub.) | Moyen |
| 4 | Résolution d'entités (73) | Alignement groupé par type, seuil cosinus 0,6, protection des IoC par regex | CTINexus (EuroS&P 2025) | Faible |
| 5 | Précision malware/acteur | Filtre de pertinence L2 sur les entités ; NER réentraîné sur un corpus harmonisé STIX ; vérifier les règles ajustées à un seul LLM | Qian et al. ; CyberNER (prépub.) ; CTIForge (prépub.) | Moyen |
| 6 | Sous-technique exacte (0,415) | Sélection parmi des candidats confusables ; restriction hiérarchique tactique → technique | MEvince, H-TechniqueRAG (prépub.) ; TechniqueRAG (ACL 2025) | Moyen |
| 7 | Techniques, à moyen terme (modèle local) | GRPO / RLVR avec récompenses P/R ensemblistes sur un Qwen 8B | TTP-R1 (atelier KDD 2026) ; Minerva (prépub.) | Élevé (GPU, corpus) |
| 8 | Campagnes F1 0 ; IoC F1 0,56 | Pas de remède publié ; arbitrage de typage et filtrage par section (code, figures, références) | Diagnostic interne ; analogie Qian et al. | Faible à moyen |

### Filtrer les relations sur trois questions, et séparer l'inféré du déclaré

Qian et al. distinguent trois questions : L1, le texte soutient-il l'affirmation ? L2, l'élément appartient-il à l'incident ? L3, la relation est-elle correcte ? Transposé à CTIParsor, cela donne une règle simple. Une relation « stated » n'est émise que si :

- (L1) une phrase citée contient **les deux extrémités** ;
- (L2) ces extrémités appartiennent à l'incident principal, et non à une section de comparaison ou de contexte ;
- (L3) un vérificateur propre au prédicat accepte le type et la direction.

Les 168 `indicates` produits par association d'indicateurs sans texte de preuve doivent quitter la couche « stated ». CTINexus ajoute volontairement des relations « longue distance » non écrites dans le texte ([arXiv 2410.21060](https://arxiv.org/abs/2410.21060)) : avec un jeu d'or qui ne contient que des relations déclarées, ce type d'étape fabrique précisément des `unsupported_inference` (191). De telles relations doivent porter une marque `x_inference_rule` et être scorées à part. Ces deux classes représentent 273 des 489 FP ([relation-fp-taxonomy-2026-12-13](../docs/eval/relation-fp-taxonomy-2026-12-13.md)).

Pour mesurer la robustesse, on peut reprendre directement le test de Qian et al. comme test de régression : injecter dans les rapports du jeu d'or une phrase « X a exploité CVE-Y » sans rapport, puis compter combien de fois la relation est émise. Sur les IoC, la même étude rapporte qu'un seul catalogue de signatures causait 80 à 87 % des FP de vulnérabilités, et que l'exclure faisait passer la précision de ≈0,05 à ≈0,25. C'est le même mécanisme que les FP « figures/tableaux » et « code YARA » de CTIParsor : un filtre par type de section a toutes les chances de rapporter davantage qu'une nouvelle regex.

### Remplacer la confiance verbalisée par une fréquence

Chez Qian et al., l'ECE verbalisée va de 0,586 à 0,877 (0,877 et 0,837 pour les CVE). La **fréquence de rééchantillonnage seule** la ramène à **0,185 et 0,166**. Classer 3 140 candidats par fréquence fait gagner au moins 10 points de précision sur le top 30 % ([PDF](https://arxiv.org/pdf/2610.20417)). Mezzi et al. confirment que les logprobs de GPT-4o sont mal calibrées : ECE de campagne 0,25, qui monte à 0,48 après fine-tuning. Few-shot et fine-tuning dégradent même parfois l'extraction : la précision/rappel APT de GPT-4o passe de 0,87 à 0,68 ([arXiv 2503.23175](https://arxiv.org/html/2503.23175v2) ; [PDF](https://arxiv.org/pdf/2503.23175), version sans venue indiquée).

Ces travaux s'appuient sur la prédiction sélective, la confiance verbalisée et l'accord entre échantillons. Ils citent aussi une étude de 2026 sur la mesure des hallucinations en CTI, dont seule la page du jeu de données a été vue ([Mendeley](https://data.mendeley.com/datasets/z8sfdnch2c)). Application concrète : sur le vLLM Qwen local, lancer 3 à 5 tirages à T≈0,7 sur l'étape relations uniquement, prendre comme confiance la fraction de tirages qui reproduisent le triplet, puis appliquer la table isotonique existante (`calibration-isotonic-934.json`). Le consensus entre modèles, déjà présent, deviendrait un score de fréquence au lieu d'un veto binaire. **Aucun article ne mesure d'ECE au niveau des relations, ni de prédiction conforme pour la CTI.** Une calibration conforme sur ce score, calée sur AnnoCTR et le jeu d'or interne, serait une contribution originale.

### Décomposer et argumenter plutôt que tout générer d'un coup

AZERG découpe l'extraction STIX en quatre sous-tâches confiées à des Mistral-7B affinés : détection, typage, paire liée, type de relation ([arXiv 2507.16576](https://arxiv.org/abs/2507.16576)). Le couple T3/T4 répond directement aux classes `wrong_predicate` et `wrong_direction` : un appel contraint par paire candidate est plus contrôlable qu'une génération de triplets en une passe.

**ARBITRA** (prépublication d'octobre 2026) fait vérifier chaque candidat ATT&CK par un cadre d'argumentation bipolaire quantitatif ancré dans les preuves du document. Il revendique un meilleur point de fonctionnement en précision que GPT-5.5 et une dégradation moitié moindre sous contamination entre rapports, mais l'abstract ne donne ni chiffres absolus ni code ([arXiv 2610.39433](https://arxiv.org/abs/2610.39433)). Une version adaptée, sans fine-tuning, consiste à demander au vérificateur un argument **pour** et un argument **contre** (indices de négation, de spéculation, de temporalité, d'autre acteur), puis à pondérer les deux. C'est une extension naturelle de la vérification par citation verbatim de CTIParsor.

Un avertissement vient de l'audit CTIForge. Sur des modèles locaux, ajouter une couche de validation a **fait baisser** la précision, parce que les règles écrites à la main étaient ajustées aux conventions de typage d'un autre extracteur (≈2,8× plus de litiges de type) ([arXiv 2609.01671](https://arxiv.org/abs/2609.01671)). CTIParsor devrait relancer `verifier-bench` avec Qwen et avec le modèle Anthropic, et comparer, pour vérifier que ses filtres ne sont pas calés sur un seul LLM.

### Entités, campagnes et sous-techniques

Pour la résolution d'entités (73 FP), CTINexus regroupe d'abord par type, fusionne ensuite par similarité de plongement (seuil 0,6) et protège par regex les IoC presque identiques, par exemple CVE-2023-23397 et CVE-2023-23392. Il atteint 99,80 de F1 de fusion ([arXiv PDF](https://arxiv.org/pdf/2410.21060)). La méthode se combine avec le travail existant sur les alias ([object-aliases-975](../docs/eval/object-aliases-975.md)).

Pour la précision malware/acteur, aucun article de 2025-2026 ne publie de matrice de confusion malware/outil/acteur/campagne. Deux leviers existent néanmoins :

- le filtre L2 de Qian et al. appliqué aux entités ;
- **CyberNER** (prépublication), qui harmonise CyNER, DNRTI, APTNER et ATTACKER sur les types STIX 2.1 avec un gain relatif d'environ 30 % de F1 ([arXiv 2510.26499](https://arxiv.org/html/2510.26499)). Ces corpus contiennent des doublons et généralisent mal d'un jeu à l'autre ([arXiv 2507.13870](https://arxiv.org/html/2507.13870v2) ; [CEUR](https://ceur-ws.org/Vol-3928/paper_170.pdf)).

Pour les campagnes, **aucun remède publié n'existe**, et la cause est interne. Le diagnostic #936 montre que 11 des 12 campagnes du jeu d'or sont typées *malware* par CyNER ou spaCy. La douzième est proposée comme campagne par le LLM, puis retirée par la règle ADR-0092 (`outranked_type`). Les 4 objets `campaign` émis sont des titres de rapport ([campaign-fp-936](../docs/eval/campaign-fp-936.md)). La correction relève donc de l'arbitrage de typage : des indices lexicaux (« campaign », « operation ») et la proposition du LLM doivent pouvoir l'emporter sur le type NER. Le jeu de Das et al. annote le SDO `campaign` et pourra servir d'évaluation externe.

Pour les sous-techniques, la direction dominante est de **récupérer puis sélectionner** :

- **TechniqueRAG** (Findings ACL 2025, évalué par les pairs) ([ACL](https://aclanthology.org/2025.findings-acl.1076) ; [arXiv](https://arxiv.org/html/2505.11988v2)) ;
- **H-TechniqueRAG** : +3,8 % de F1, espace de candidats réduit de 77,5 %, 60 % d'appels LLM en moins ([arXiv 2604.14166](https://arxiv.org/abs/2604.14166)) ;
- **MEvince** : +17,4 % de F1 à l'identifiant exact, couverture des candidats de référence de 31,6 % à 47,9 %, en **conservant les alternatives confusables** et en demandant au LLM de comparer les comportements distinctifs ([arXiv 2611.07486](https://arxiv.org/abs/2611.07486)).

Le diagnostic #981 a mesuré 793 paires de sous-techniques sœurs parmi les candidats offerts. C'est exactement le cas que MEvince traite. La règle la plus rentable reste toutefois d'émettre le parent quand la preuve ne discrimine pas entre sœurs.

À moyen terme, **TTP-R1** (atelier KDD 2026) entraîne un 8B par SFT puis GRPO avec récompenses précision/rappel/format. Il gagne 7,4 points de F1 sur les sous-techniques face à Claude Sonnet 4.5 + RAG et tourne 28× plus vite sur un GPU ([arXiv 2608.06778](https://arxiv.org/abs/2608.06778)). **Minerva**, soumission TMLR probable mais non confirmée, gagne 15,8 points sur 12 benchmarks avec des vérificateurs déterministes (identifiants ATT&CK, CVE, CWE) ([arXiv 2602.00513](https://arxiv.org/abs/2602.00513)). Cette voie convient au déploiement Qwen local, mais elle demande des données et du GPU.

Deux mises en garde complètent ce tableau. « Kitten or Panda? » observe des techniques hallucinées quand les tableaux explicites sont retirés ; l'article n'a été vu que dans les résultats de recherche ([arXiv 2506.10645](https://arxiv.org/pdf/2506.10645)). Un mémoire non évalué conclut que le RAG seul ne bat pas la meilleure approche existante ([Schuurman, Twente](https://essay.utwente.nl/fileshare/file/106511/Schuurman_MA_EEMCS.pdf)).

**Non vérifiés dans cette recherche :**

- STIXAgent ([SCIRP](https://www.scirp.org/journal/paperinformation?paperid=146699) ; [PDF](https://www.scirp.org/pdf/jis_7801162.pdf)) ;
- eLLM-CTI, qui définit une métrique de « STIX accuracy » ([ScienceDirect](https://www.sciencedirect.com/science/article/abs/pii/S0167739X26001482)) ;
- CAV-STIXGen ([arXiv 2607.16175](https://arxiv.org/html/2607.16175v1)) ;
- HalluCVE ([LEJ](https://ph01.tci-thaijo.org/index.php/lej/article/download/265948/175942/1068771)) ;
- l'analyse des vulnérabilités de la CTI assistée par LLM ([arXiv 2509.23573](https://arxiv.org/pdf/2509.23573v3)) ;
- une étude de 2026 selon laquelle tous les modèles peinent sur les TTP ([arXiv 2603.09452](https://arxiv.org/pdf/2603.09452)) ;
- l'article de SentinelOne Labs, non lu à cause d'une erreur HTTP 429 et qui mérite une lecture ([SentinelOne](https://sentinelone.com/labs/from-narrative-to-knowledge-graph-llm-driven-information-extraction-in-cyber-threat-intelligence)) ;
- LANCE, IntelEX, AttacKG+, LLMCloudHunter, CTIKG et ThreatPilot, à ne pas citer avant vérification.

## Plan d'action : se mesurer en public, filtrer, puis intégrer

### Benchmarks publics à adopter

Aujourd'hui, seuls deux jeux permettent de comparer CTIParsor **sur les mêmes données qu'un chiffre publié** : AnnoCTR (CC-BY-SA 4.0 selon l'article, CC-BY-NC 4.0 selon le dépôt d'Augsburg) ([arXiv](https://arxiv.org/abs/2404.07765) ; [OPUS](https://opus.bibliothek.uni-augsburg.de/opus4/frontdoor/index/index/docId/126484)) et **AZERG-Dataset**. Ce dernier est sous Apache-2.0, en JSON, avec un test disjoint par rapport et par éditeur, et un évaluateur qui prend en charge AZERG et AnnoCTR ([HF README](https://huggingface.co/datasets/QCRI/AZERG-Dataset/blob/main/README.md) ; [collection HF](https://huggingface.co/collections/QCRI/azerg)). Les notes divergent sur la disponibilité du code AZERG : la page arXiv indique qu'il « sera disponible », le README HF renvoie à github.com/qcri/azerg. C'est à vérifier.

Le jeu de **Das et al.** est le plus aligné sur la philosophie « stated » de CTIParsor : 150 rapports, 4 777 entités, 5 817 relations, κ 0,62-0,67. Il n'est **pas encore publié** (« upon acceptance », sans licence). Son « >92 % » mesure l'accord d'un juge LLM avec l'annotation, **pas une qualité d'extraction** ([arXiv 2607.23312](https://arxiv.org/abs/2607.23312) ; [HTML](https://arxiv.org/html/2607.23312v1)).

D'autres jeux sont moins utiles pour le cœur de la tâche :

- **Plus étroits** : CTI-HAL (TTP seules, licence à vérifier) ([arXiv](https://arxiv.org/html/2504.05866v1)) ; TRAM (50 techniques, ne couvre que 26,7 % des mentions AnnoCTR) ; CASIE ([AAAI](https://ojs.aaai.org/index.php/AAAI/article/view/6401)) ; MalwareTextDB (accord inter-annotateurs 0,36) ([S18-1113](https://aclanthology.org/S18-1113/)) ; SMAH-CTI (EMNLP 2026 Findings, PDF illisible) ([ACL](https://aclanthology.org/2026.findings-emnlp.1180.pdf)).
- **Évaluent le LLM plutôt que l'extracteur** : AthenaBench ([arXiv 2511.01144](https://arxiv.org/abs/2511.01144)), CTIArena ([arXiv 2510.11974](https://arxiv.org/html/2510.11974)), CTI-REALM ([arXiv 2603.13517](https://arxiv.org/pdf/2603.13517)), SEvenLLM ([arXiv 2405.03446](https://arxiv.org/abs/2405.03446)), CyberMetric ([Infosecurity Europe](https://infosecurityeurope.com/en-gb/blog/future-thinking/top-8-llm-benchmarks-for-cybersecurity-practices.html)), SecBench ([arXiv 2601.21051](https://arxiv.org/pdf/2601.21051)).

| Priorité | Action benchmark | Pourquoi |
|---|---|---|
| 1 | Faire passer le test AZERG dans l'évaluateur officiel AZERG | Premier chiffre de relations comparable à un article évalué par les pairs (RAID 2025) |
| 2 | Recalculer les 617 prédictions selon une gamme de protocoles (strict ; paire sans type ; `related-to` compatible ; entités tenant compte des alias), avec les règles de l'annexe E de 2609.01671 | Séparer la sévérité de l'appariement de l'erreur réelle ; sert l'ADR « règle d'appariement » de #932 |
| 3 | Passer un juge LLM, calibré sur un sous-ensemble arbitré par un humain, sur les 489 FP | L'appariement strict manque ~40 % des correspondances humaines ; certains FP sont peut-être des manques du jeu d'or (cf. `targets` absent, #933) |
| 4 | Double annotation d'au moins 3 rapports, avec κ publié (#933) | Les jeux 2025-2026 publient tous un κ/α entre 0,62 et 0,70 ([CTI-HAL](https://arxiv.org/html/2504.05866v1) ; [2606.18166](https://arxiv.org/abs/2606.18166)) |
| 5 | Lancer AnnoCTR test une seule fois avec txt2stix et Gleaner à côté de CTIParsor | Premier face-à-face open source sur données communes |
| 6 | Contacter les auteurs de 2607.23312 (groupe Rahman) ; constituer un jeu post-date de coupure | Contrôle de contamination, à l'image d'AthenaBench |
| 7 | Ajouter le test de régression « distracteur » | Mesure de robustesse bon marché, reprise de Qian et al. |

### Améliorations d'extraction, dans l'ordre

Il faut d'abord **qualifier à nouveau le modèle de référence** : le run du 13 décembre a tourné sur `qwen4-35b-a3b`, qui n'est plus le modèle qualifié. Viennent ensuite, dans l'ordre :

1. le filtre L1/L2/L3 et la sortie des `indicates` et `related-to` non prouvés de la couche « stated », qui ciblent jusqu'à 335 FP ;
2. la confiance par fréquence de rééchantillonnage, calibrée par isotonie ;
3. le filtrage des IoC par section (blocs de code, figures OCR, références) ;
4. l'arbitrage de typage des campagnes contre le NER ;
5. la décomposition paire → type et les arguments pour/contre ;
6. l'alignement d'entités à la CTINexus ;
7. la sélection de techniques parmi des sœurs confusables.

Le fine-tuning GRPO d'un Qwen 8B vient en dernier, une fois qu'un corpus de relations annotées existe.

### Fonctionnalités produit

| Priorité | Fonction | Justification |
|---|---|---|
| 1 | Serveur MCP (lecture et écriture) | Devenu une fonction attendue en 2026 (RF, EclecticIQ, Intel 471, Filigran, CTI-Automator) |
| 2 | Export et import MISP | Absent en 1.0 ; écosystème AGPL voisin ; Karasu le fait déjà |
| 3 | Attack Flow généré | txt2stix le propose ; CTIParsor a déjà les couches Navigator |
| 4 | ATLAS, CWE, D3FEND ; plus de langages de règles citées | Écart de catalogue avec txt2stix et ThreatConnect |
| 5 | Ingestion continue (dossier surveillé, RSS, TAXII entrant) et tri de pertinence | Écart avec obstracts et ThreatConnect CAL |
| 6 | Classification secteur / région / NAICS ; enrichissement ouvert (MISP feeds, graphe OpenCTI) | Substitut partiel aux graphes propriétaires |
| 7 | Stabiliser l'installation hors ligne (aujourd'hui « expérimentale ») ; publication PyPI ; sorties déterministes | Consolider le créneau souverain ; txt2stix a 85 versions |
| 8 | Harnais de benchmark ouvert acceptant les bundles d'autres outils | Aucun éditeur ne publie de chiffres : en devenir l'arbitre est un différenciateur |

## Conclusion

Le recul de cette analyse modifie la question. CTIParsor n'a pas de retard technologique à rattraper face aux éditeurs, qui n'ont pas résolu les relations et ne publient rien. Il a un **retard de preuve** à combler face à la recherche. Son meilleur résultat (techniques au-dessus d'AnnoCTR) et son pire (relations à 0,27) sont mesurés dans des conditions plus dures que celles des articles. Pourtant, le premier n'est pas publié, et le second n'est comparable à rien. Adopter l'évaluateur AZERG et publier une gamme de protocoles plutôt qu'un F1 unique donnerait au projet une position que personne n'occupe encore : celle d'un extracteur dont la qualité est **démontrée** et pas seulement affirmée.

Le second enseignement porte sur l'architecture. La couche de confiance de CTIParsor (citation, consensus, gradation) est conçue contre l'hallucination. La littérature 2026 montre que l'ennemi principal est **l'hors-sujet bien cité** : la mention d'arrière-plan, la relation déduite de la simple proximité, l'IoC lu dans un bloc de code. En réorientant cette couche vers la pertinence et le support conjoint des deux extrémités, et en remplaçant la confiance déclarée par une confiance observée (la fréquence), le projet transformerait son avantage de conception en avantage mesuré. C'est cela qui rendrait l'avance défendable lorsque Filigran ou txt2stix auront rattrapé la couverture.
