# Open-source tools turning unstructured CTI reports into structured data (STIX 2.1 / ATT&CK / IoCs) — state as of Dec 2026

Method note: repo activity figures (stars, last push) come from the ecosyste.ms mirror of GitHub metadata (queried 2026-12-18; direct GitHub API access was blocked in this session), PyPI JSON for release versions/dates, and raw READMEs. "Last push" = last commit pushed to any branch. Star counts are a snapshot and may lag GitHub by days.

Caveat for the writer: CTIParsor itself is publicly indexed at github.com/Stixaly/CTIParsor (it came up in a web search for "ollama CTI report STIX bundle generator github" — [search hit](https://github.com/Stixaly/CTIParsor)). It is described there as converting report files to STIX bundles with an offline path that works without the LLM stages.

## 1. Which open-source projects do this job today, and how do they work?

### Takeaway
The only actively maintained, production-grade open-source end-to-end "report → STIX 2.1 bundle with LLM" competitor is DOGESEC's txt2stix/stixify stack (Apache-2.0, release every few days, 1.8.32 on 2026-12-12). Everything else is either an academic prototype (CTINexus, LADDER, AttacKG, AZERG, TTPXHunter), a frozen ML mapper (TRAM, rcATT), a narrow IoC library (ioc-finder, iocextract, ioc_parser), a closed/Enterprise feature (OpenCTI import-document-ai / Ariane), or a 0-star hobby project (Gleaner, CTI-Automator, Karasu, cti_toolkit).

### Cited Findings

**A. DOGESEC / "muchdogesec" stack (txt2stix, stixify, file2txt, obstracts, stix2arango, CTIBUtler, Vulmatch)**
- txt2stix: "Python tool that extracts indicators, tactics, techniques, procedures, and relationships from text into STIX 2.1 bundles"; Apache-2.0; 88 stars; last push 2026-12-12 — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/muchdogesec%2Ftxt2stix), [GitHub](https://github.com/muchdogesec/txt2stix)
- txt2stix on PyPI: version 1.8.32 uploaded 2026-12-12, 85 releases in total → very high release cadence — [PyPI](https://pypi.org/pypi/txt2stix/json)
- Three extraction families: `pattern_*` (regex), `lookup_*` (word lists), `ai_*` (LLM prompts). README says "it is not possible to easily add any other types of extractions (without modifying the logic at a code level)" — [GitHub README](https://github.com/muchdogesec/txt2stix)
- AI extraction catalogue (from `includes/extractions/ai/config.yaml`): IPv4/IPv6 (+CIDR/port), domains, URLs, hostnames, Windows/Unix paths, file names, hashes (MD5/SHA-1/SHA-256/SHA-512), command lines, email, MAC, registry keys, user agents, ASN, BTC wallets/transactions, CVE, CPE, bank cards (Visa/MC/Amex/UnionPay/Diners/JCB/Discover), IBAN, phone numbers, countries, MITRE ATT&CK Enterprise/Mobile/ICS, CAPEC, CWE, ATLAS, DISARM, MITRE F3, D3FEND, sectors, company names, and generic SDOs: attack-pattern, campaign, course-of-action, identity, infrastructure, intrusion-set, malware, threat-actor, tool — [config.yaml](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/includes/extractions/ai/config.yaml)
- ATT&CK/CAPEC/CWE/ATLAS/Location lookups require the separate CTIBUtler service; CVE/CPE require Vulmatch — [GitHub README](https://github.com/muchdogesec/txt2stix). CTIBUtler: 23 stars, last push 2026-08-17, Apache-2.0 — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/muchdogesec%2Fctibutler)
- Relationship modes: `standard` = "Basic relationships created from extractions back to master Report object"; `ai` = "Rich relationships created from AI provider from extractions", one model only — [README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md)
- Multi-model extraction: "If more than one provider passed, txt2stix will take extractions from all models, de-dupelicate them, and them package them in the output" (i.e. a union, not a consensus/vote) — [README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md)
- LLM providers listed: OpenRouter, OpenAI, Anthropic, Gemini, DeepSeek (all hosted APIs; no Ollama/local provider listed in the README) — [README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md)
- New evidence-grounding hook: "For `openai:gpt-6-luna` extraction, set `TXT2STIX_LUNA_SOURCE_EVIDENCE=true` to use the compact prompt with source-backed hash references" — a model-specific, opt-in source-evidence mechanism (details of how it is verified not documented in README) — [README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md)
- `--ai_create_attack_flow`: LLM generates a CTID Attack Flow ordering the extracted ATT&CK techniques; `--ai_create_attack_navigator_layer`: Navigator layers per domain (Enterprise/ICS/Mobile) — [README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md)
- `--ai_content_check_provider`: LLM classifies whether the text is threat intel and what type, writes a summary into a STIX Note; `--ai_extract_if_no_incidence false` stops processing of non-CTI content to save tokens — [README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md)
- Markings: TLP (clear/green/amber/amber+strict/red), Admiralty source reliability (A–F) and information credibility (1–6), official OASIS PAP marking, report-level `--confidence` 0–100 — all user-supplied, applied to the report and report-specific objects — [README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md)
- Language detection via py3langid sets Report `lang` — [README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md)
- No accuracy/benchmark figures published in the txt2stix README — [GitHub](https://github.com/muchdogesec/txt2stix)
- stixify: file → file2txt (markdown) → txt2stix → stix2arango (ArangoDB); inputs PDFs, Word, PowerPoint, emails, Slack messages; Apache-2.0; 48 stars; last push 2026-12-05 — [GitHub](https://github.com/muchdogesec/stixify), [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/muchdogesec%2Fstixify)
- stixify self-hosted is API-first (Django + Swagger UI); ArangoDB and Postgres must be run separately; the hosted stixify.com version has "many additional features over those in this codebase" (open-core) — [GitHub](https://github.com/muchdogesec/stixify)
- file2txt 1.1.2 (2026-12-11, 18 releases), 13 stars — [PyPI](https://pypi.org/pypi/file2txt/json), [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/muchdogesec%2Ffile2txt); stix2arango 2.0.4 (2026-12-11, 31 releases) — [PyPI](https://pypi.org/pypi/stix2arango/json)
- obstracts ("Turn any blog into structured threat intelligence"): 64 stars, last push 2026-10-19 — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/muchdogesec%2Fobstracts)

**B. OpenCTI (Filigran) import connectors**
- OpenCTI platform: 10,640 stars, last push 2026-12-17 (license shown as "other": Apache-2.0 core + Enterprise Edition parts) — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/OpenCTI-Platform%2Fopencti)
- `import-document-ai` connector: lets "Enterprise Edition organizations ... extract threat intelligence from documents using AI-powered extraction via Filigran's Ariane ML service"; requires an EE licence certificate, OpenCTI ≥ 6.6.0 and network access to the Ariane web service; inputs PDF/TXT/HTML/MD — [connector README](https://github.com/OpenCTI-Platform/connectors/tree/master/internal-import-file/import-document-ai)
- Extracted types: Attack Pattern, Country, Region, Individual, Organization, Sector, Intrusion Set, Malware, Vulnerability, Channel, Tool + observables (AS, domain, email, file names (partial), MD5/SHA-1/SHA-256, IPv4/IPv6, MAC, URL, registry key (partial)); predicted relationships: uses, targets, exploits, originates-from, located-at — [connector README](https://github.com/OpenCTI-Platform/connectors/tree/master/internal-import-file/import-document-ai)
- Filigran: "As Ariane AI is available only as part of OpenCTI Enterprise Edition (EE), it is applicable to this new feature too"; the plain import-document connector is regex/known-entity matching — [Filigran blog](https://filigran.io/blog/import-document-ai-supercharge-your-entity-extraction-capabilities)
- Ask Ariane / AI Insights / Ask AI need an EE licence; XTM One is Filigran's agentic orchestration layer across OpenCTI and OpenAEV — [OpenCTI docs](https://docs.opencti.io/latest/reference/artificial-intelligence/), [Filigran press release](https://filigran.io/press-releases/filigran-introduces-agentic-ai-for-threat-detection-and-response)
- OpenCTI's import workflow lets analysts validate extracted entities in a "workbench" before import (CE feature) — [Filigran blog](https://filigran.io/blog/import-document-ai-supercharge-your-entity-extraction-capabilities) (inferred from the blog's workflow description; not re-verified against 2026 docs)

**C. MITRE CTID TRAM**
- Original mitre-attack/tram archived (last push Oct 2021), moved to center-for-threat-informed-defense/tram — [ecosyste.ms](https://awesome.ecosyste.ms/projects/github.com%2Fmitre-attack%2Ftram), [CTID archived projects](https://ctid.mitre.org/projects/threat-report-attck-mapper-tram-v1/)
- CTID TRAM: 590 stars, Apache-2.0, last push 2025-05-06 (≈19 months without commits as of Dec 2026); badge still says ATT&CK v13 — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/center-for-threat-informed-defense%2Ftram), [README](https://raw.githubusercontent.com/center-for-threat-informed-defense/tram/main/README.md)
- "Works out of the box to identify up to 50 common ATT&CK techniques"; SciBERT single-/multi-label notebooks; Docker/Kubernetes web app with annotation for retraining — [README](https://raw.githubusercontent.com/center-for-threat-informed-defense/tram/main/README.md)

**D. Academic prototypes with code**
- CTINexus (Virginia Tech, IEEE EuroS&P 2025): LLM in-context learning to extract entities + relations and build a knowledge graph; hierarchical entity alignment (typing, merging "with IOC protection"), link prediction; Gradio local web UI with interactive graph; providers OpenAI, Gemini, AWS Bedrock, Ollama (local) — [README](https://raw.githubusercontent.com/peng-gao-lab/CTINexus/main/README.md)
- CTINexus output is JSON + graph HTML/images, not STIX (no STIX mention in README) — [README](https://raw.githubusercontent.com/peng-gao-lab/CTINexus/main/README.md)
- CTINexus: MIT, 92 stars, last push 2026-02-25; PyPI 0.2.1 (2026-02-21, 3 releases); tutorial at PRISM workshop (NDSS) Feb 2026 — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/peng-gao-lab%2Fctinexus), [PyPI](https://pypi.org/pypi/ctinexus/json)
- CTINexus evaluated on 150 CTI reports from 10 platforms; reports F1 87.65% on cybersecurity triplet extraction (snippet truncated; exact metric definition not re-verified) — [arXiv 2410.21060](https://arxiv.org/abs/2410.21060)
- LADDER (RAID 2023, "Looking Beyond IoCs"): fine-tuned transformer sentence classifier + entity extraction for attack patterns, NER, supervised relation extraction, BRAT output; no licence file; 36 stars; last push 2026-01-27; README "Known issues: Demo notebooks not working properly due to transformer/tokenizer version issue" — [README](https://raw.githubusercontent.com/aiforsec/LADDER/main/README.md), [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/aiforsec%2FLADDER)
- AttacKG (li-zhenyuan/Knowledge-enhanced-Attack-Graph): MIT, 177 stars, archived, last push 2023-03-23 — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/li-zhenyuan%2FKnowledge-enhanced-Attack-Graph)
- rcATT (vlegoy/rcATT): ATT&CK tactic/technique prediction from reports; MIT; 128 stars; last push 2023-11-15 — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/vlegoy%2FrcATT)
- AZERG (QCRI, arXiv 2507.16576): LoRA fine-tune of Mistral-7B-Instruct-v0.3 on 4 sub-tasks (entity detection, typing, related-pair detection, relation typing) + regex for indicators + human review after each step; dataset 141 reports / 4,011 entities / 2,075 relationships; models/data on Hugging Face (QCRI/azerg collection); code repo "will be available" — no repo URL found — [arXiv](https://arxiv.org/html/2507.16576v1)
- TTPXHunter (Rani et al., arXiv 2403.03267): SecureBERT TTP classifier over 193 ATT&CK techniques; paper says "We plan to include the source code link in the camera-ready version" — public repo not verified — [arXiv](https://arxiv.org/html/2403.03267v3)
- aCTIon (arXiv 2307.10214): LLM-based report→STIX pipeline with a 204-report STIX benchmark — [arXiv](https://arxiv.org/pdf/2307.10214); code release not found.

**E. IoC extraction libraries**
- ioc-finder (fhightower): LGPL-3.0, 183 stars, last push 2026-10-25; PyPI 9.4.1 (2026-06-17, 71 releases) — actively maintained — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/fhightower%2Fioc-finder), [PyPI](https://pypi.org/pypi/ioc-finder/json)
- iocextract (InQuest): PyPI 1.16.1 released 2023-09-22 (30 releases), no release since → dormant — [PyPI](https://pypi.org/pypi/iocextract/json)
- ioc_parser (armbues): PDF IoC extraction, MIT, 439 stars, last push 2023-02-24; PaloAltoNetworks fork 76 stars, last push 2024-06-18 — [ecosyste.ms armbues](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/armbues%2Fioc_parser), [ecosyste.ms PAN](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/PaloAltoNetworks%2Fioc-parser)
- cacador: 141 stars, last push 2018 — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/sroberts%2Fcacador)

**F. MISP**
- MISP core: AGPL-3.0, 6,784 stars, last push 2026-12-15; free-text import converts unstructured text to attributes/objects (rule-based) — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/MISP%2FMISP), [GitHub](https://github.com/MISP/MISP)
- misp-modules (AGPL-3.0, 385 stars, last push 2026-12-14) and misp-stix (BSD-2, 64 stars, last push 2026-12-10) provide import/export & MISP↔STIX conversion — [misp-modules](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/MISP%2Fmisp-modules), [misp-stix](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/MISP%2Fmisp-stix)
- No official MISP LLM-based report-import module found.

**G. 2025–2026 newcomers (small / hobby)**
- Gleaner (hugo-kte/cti-to-stix): MIT; txt/md input; refang + IoC validation with statuses; CRF + ATT&CK gazetteer NER; one logistic regression per technique trained on TRAM's 50 techniques; "No pretrained language model, by design"; STIX objects indicator, malware, tool, intrusion-set, attack-pattern (with kill chain), vulnerability, report, identity, TLP; relationships are heuristic co-occurrence; deterministic content-derived IDs; 0 stars, 22 commits, no releases — [GitHub](https://github.com/hugo-kte/cti-to-stix)
- CTI-Automator (kta41): MIT; OTX/ThreatFox/PDF/GitHub ingestion; Ollama default; validates IoCs and ATT&CK mappings; STIX 2.1 export to file/OpenCTI; FastMCP server; "Detection as Code", RAG memory; 0 stars, created and last pushed 2026-10-13 (single-day upload) — [README](https://raw.githubusercontent.com/kta41/CTI-Automator/main/README.md), [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/kta41%2FCTI-Automator)
- Karasu (Sorakurai/karasu, "Beta"): URL/PDF → LLM extraction (summary, actors, sectors, countries, IoCs with `to_ids` + context, ATT&CK TTPs, detection rules Sigma/KQL, hunting hypotheses) → analyst review editor → push to MISP event; README claims the review step prevents hallucinations reaching the TIP — [README](https://raw.githubusercontent.com/Sorakurai/karasu/main/README.md) (stars/activity not retrievable)
- tmakola22-pixel/-cti_toolkit: IoC validation, STIX 2.1 bundles, ATT&CK mapping; 0 stars, pushed 2026-07-22 only — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/tmakola22-pixel%2F-cti_toolkit)
- epu-ntua/itrust6g-data-orchestration-agent: 10-step STIX 2.1 pipeline, Ollama at temperature 0.0, deterministic UUIDv5 IDs (EU project artefact) — [GitHub](https://github.com/epu-ntua/itrust6g-data-orchestration-agent) (search snippet only)
- angelospapoutsis/CTI-Incident-Analysis: publishes only results (STIX bundles, ATT&CK mappings) of a local-LLM pipeline; pipeline code not published — [GitHub](https://github.com/angelospapoutsis/CTI-Incident-Analysis) (search snippet)

**H. Building blocks CTIParsor already uses**
- GLiNER: Apache-2.0, 4,362 stars, last push 2026-12-12 (active) — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/urchade%2FGLiNER); CyNER (aiforsec): MIT, 118 stars, last push 2023-05-27 (dormant) — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/aiforsec%2FCyNER); SecureBERT: 114 stars, last push 2024-07 — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/ehsanaghaei%2FSecureBERT)
- CTID Attack Flow: Apache-2.0, 803 stars, last push 2026-11-16 (active) — [ecosyste.ms](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/center-for-threat-informed-defense%2Fattack-flow)

### Inferences
- Maturity tiers (Dec 2026): (1) actively maintained products: txt2stix/stixify (OSS core of a SaaS), OpenCTI (but AI extraction is EE/closed), MISP (rule-based only), ioc-finder; (2) research code with a usable package: CTINexus (no STIX output); (3) frozen research/ML: TRAM (no commit since May 2025), LADDER, AttacKG, rcATT, CyNER; (4) unproven hobby projects: Gleaner, CTI-Automator, Karasu, cti_toolkit.
- txt2stix is CTIParsor's closest OSS peer in scope. Its strengths are breadth (≈70 extraction types, many frameworks), packaging (PyPI, 85 releases), and Attack Flow generation. Its controls against hallucination are thin: union of models, not consensus; no documented per-relationship evidence check except a model-specific opt-in "source evidence" prompt; hosted-API LLMs only per the README, which is a weak fit for air-gapped use.
- The OpenCTI AI path is not a free open-source competitor. Its document AI extraction needs an EE licence plus a call to Filigran's Ariane web service, so it is not air-gappable as documented.

### Gaps
- txt2stix GitHub release notes and the exact mechanics of `TXT2STIX_LUNA_SOURCE_EVIDENCE` (whether quotes or hashes are checked after generation) were not inspected.
- I could not confirm whether txt2stix supports local LLMs through an OpenAI-compatible base URL. The README lists hosted providers only.
- file2txt's image/figure handling: its repo description is truncated ("Also…"). I did not verify whether it describes images with an LLM.
- I found no code for aCTIon or TTPXHunter, and no repo URL for AZERG beyond the Hugging Face models.
- Activity figures for Karasu, iocextract and the itrust6g agent could not be retrieved (ecosyste.ms returned nothing).
- I found no repo, paper or project page for "eLLM-CTI" (named in arXiv 2610.07310). 0-CTI (arXiv 2501.06239) exists as a paper; its code status is unverified.
- The 2026 state of Filigran's CE "workbench" review flow was not re-verified.

## 2. Published accuracy figures and head-to-head benchmarks

### Takeaway
No independent head-to-head benchmark of the open-source tools exists. Every figure is self-reported, on a different dataset, at a different granularity (sentence, mention or report). None is directly comparable to CTIParsor's report-level numbers. The production tools (txt2stix, stixify, OpenCTI Ariane) publish no accuracy figures at all.

### Cited Findings
- Gleaner: entity micro-F1 0.625 (CRF + gazetteer) vs 0.416 for gazetteer alone, on the AnnoCTR test split (1,234 mentions). Technique classification on TRAM (nested grouped CV): micro-F1 0.557, macro-F1 0.481. Only 26.7% of AnnoCTR technique mentions fall in TRAM's 50 techniques. IoC precision 92.8% on network indicators and digests, with "optimistic" estimated recall of 94.2% (labels from a single AI annotator). 34/34 bundles pass `stix2-validator` strict mode. Relations are heuristic, with no relation F1 reported — [GitHub](https://github.com/hugo-kte/cti-to-stix)
- AZERG, per-subtask F1 on 11 unseen-vendor reports: entity detection 84.43%, typing 88.49%, related-pair detection 95.47%, relation typing 84.60%. GPT-4o baseline: 62.77 / 64.81 / 93.15 / 79.46. AttacKG entity detection: 39.41%. These are per-step scores (later steps likely get gold inputs), not end-to-end — [arXiv 2507.16576](https://arxiv.org/html/2507.16576v1)
- TTPXHunter: 92.42% F1 on an augmented sentence-level dataset (39,296 sentences, 193 TTPs). Predecessor TTPHunter: 0.880 — [arXiv 2403.03267](https://arxiv.org/html/2403.03267v3)
- CTINexus: 87.65% F1 (triplet extraction) on 150 reports — [arXiv 2410.21060](https://arxiv.org/abs/2410.21060)
- aCTIon ships a benchmark of 204 public reports with STIX ground truth — [arXiv 2307.10214](https://arxiv.org/pdf/2307.10214)
- A 2025 study argues that LLM CTI claims are not based on real reports and that LLMs are unreliable for CTI — [arXiv 2503.23175](https://arxiv.org/pdf/2503.23175)
- An open-weight LLM study (2026) on structured threat info for vulnerabilities found low F1 on semantically rich relationships, with STIX-guided prompting helping — [arXiv 2607.16175](https://arxiv.org/pdf/2607.16175) (search-snippet level)
- Dataset paper (2026): 150 CTI reports annotated as STIX 2.1 graphs with ATT&CK mappings. Local open-source LLMs (Qwen3.6) can support annotation but need expert validation — [arXiv 2607.23312](https://arxiv.org/pdf/2607.23312) (search-snippet level). This is a candidate public benchmark for CTIParsor.
- An open-source LLM multi-label ATT&CK classification evaluation on CTI reports (2026) exists — [arXiv 2606.18166](https://arxiv.org/pdf/2606.18166) (not read; covered by the academic-research note).

### Inferences
- CTIParsor's technique F1 of 0.68 (P 0.77, R 0.61), measured at report level on its own corpus, sits above Gleaner's TRAM micro-F1 of 0.557. It sits below AZERG, TTPXHunter and CTINexus headline numbers, but those are sentence- or step-level scores on curated datasets, so the comparison is not apples to apples. Report-level ATT&CK extraction on real reports is the harder setting. AZERG's GPT-4o entity-detection baseline (62.77%) shows how far raw LLM extraction drops on full real-world reports.
- CTIParsor's relation F1 of 0.27 looks weak next to AZERG's 84.6% relation typing and CTINexus's 87.65%. Those, however, are measured with gold or assisted inputs or at triplet level. No OSS production tool publishes any relationship accuracy at all.
- CTIParsor may be the only OSS tool in this set that publishes end-to-end, report-level P/R/F1 for techniques, relationships, IoCs and campaigns together, including weak numbers. Running CTIParsor on public benchmarks would make it comparable. Candidates are AnnoCTR, the TRAM dataset, the aCTIon 204-report STIX set, the AZERG/AnnoCTRPlus data on Hugging Face, and the 2607.23312 dataset.

### Gaps
- No independent evaluation of txt2stix, stixify or OpenCTI Ariane accuracy was found anywhere.
- I could not verify the exact CTINexus metric definitions (entity vs triplet, micro vs macro).

## 3. CTIParsor's unique features vs gaps relative to open-source peers

### Takeaway
On trust and verification, CTIParsor appears ahead of every open-source tool found. Its distinctive features are verbatim-quote self-verification, a post-LLM hallucination filter, cross-model consensus, per-object NATO-style evidence grading, multi-analyst review, detection-coverage mapping, and figure reading with local or air-gapped LLMs. On breadth of extraction catalogue, Attack Flow generation, packaging and release cadence, and MISP/feed integration, txt2stix/stixify (and a few small projects) are ahead.

### Cited Findings (feature-by-feature evidence on the competitors' side)
- Quote/evidence verification: txt2stix only has the model-specific opt-in "source-backed hash references" prompt. Gleaner's relations are co-occurrence heuristics. CTINexus, LADDER and TRAM have no evidence-verification step — [txt2stix README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md), [Gleaner](https://github.com/hugo-kte/cti-to-stix), [CTINexus README](https://raw.githubusercontent.com/peng-gao-lab/CTINexus/main/README.md)
- Multi-model: txt2stix takes the union and de-duplicates across models, with no voting or consensus — [txt2stix README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md)
- Grading and markings: txt2stix supports TLP, PAP, Admiralty A–F/1–6 and a confidence score, but as user-supplied report-level markings, not per-object derived evidence grades — [txt2stix README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md)
- Review UI: TRAM has an annotation web app. CTINexus has a Gradio graph visualisation. Karasu has a single-analyst editor before the MISP push. The self-hosted stixify is API/Swagger only, with the richer UI in the SaaS. OpenCTI has an import workbench (CE) — [TRAM README](https://raw.githubusercontent.com/center-for-threat-informed-defense/tram/main/README.md), [CTINexus README](https://raw.githubusercontent.com/peng-gao-lab/CTINexus/main/README.md), [Karasu README](https://raw.githubusercontent.com/Sorakurai/karasu/main/README.md), [stixify](https://github.com/muchdogesec/stixify)
- Local LLM / air-gap: CTINexus (Ollama), CTI-Automator (Ollama default) and Gleaner (no LLM) work locally. txt2stix lists hosted APIs only. OpenCTI Ariane needs Filigran's web service and an EE licence — [CTINexus](https://raw.githubusercontent.com/peng-gao-lab/CTINexus/main/README.md), [CTI-Automator](https://raw.githubusercontent.com/kta41/CTI-Automator/main/README.md), [Gleaner](https://github.com/hugo-kte/cti-to-stix), [OpenCTI connector](https://github.com/OpenCTI-Platform/connectors/tree/master/internal-import-file/import-document-ai)
- Detection-related features elsewhere: Karasu generates detection rules (Sigma/KQL) and hunting hypotheses. CTI-Automator advertises "Detection as Code". Neither appears to measure coverage against an existing local rule corpus, which is what CTIParsor does — [Karasu](https://raw.githubusercontent.com/Sorakurai/karasu/main/README.md), [CTI-Automator](https://raw.githubusercontent.com/kta41/CTI-Automator/main/README.md)
- Features others have that CTIParsor's documented 1.0 scope lacks:
  - txt2stix's LLM-generated **Attack Flow** objects (no Attack Flow mention in CTIParsor's README/ROADMAP/docs; checked by grep). CTIParsor already exports **Navigator layers** (docs/stix-output.md), so that one is at parity — [txt2stix README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md)
  - Wider framework coverage in txt2stix: CWE, ATLAS, DISARM, D3FEND, MITRE F3, plus CPE, bank cards, IBAN, crypto wallets, phone numbers. CTIParsor docs mention ATT&CK and CAPEC only — [config.yaml](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/includes/extractions/ai/config.yaml)
  - An AI content-relevance triage and summary Note (txt2stix), and blog/RSS feed ingestion at scale (obstracts) — [txt2stix README](https://raw.githubusercontent.com/muchdogesec/txt2stix/main/README.md), [obstracts](https://repos.ecosyste.ms/api/v1/hosts/GitHub/repositories/muchdogesec%2Fobstracts)
  - MISP push (Karasu; MISP ecosystem). CTIParsor README: "MISP is not supported in 1.0"; ROADMAP lists MISP import as a post-1.0 target
  - An MCP server interface and OTX/ThreatFox feed ingestion (CTI-Automator) — [CTI-Automator](https://raw.githubusercontent.com/kta41/CTI-Automator/main/README.md)
  - Knowledge-graph link prediction to add missing relations (CTINexus LP stage) — [CTINexus](https://raw.githubusercontent.com/peng-gao-lab/CTINexus/main/README.md)
  - Deterministic, byte-identical output via content-derived IDs and `--created` (Gleaner); also deterministic UUIDv5 in the itrust6g agent — [Gleaner](https://github.com/hugo-kte/cti-to-stix)
  - PyPI distribution and a high release cadence: txt2stix has 85 releases — [PyPI](https://pypi.org/pypi/txt2stix/json)

### Inferences
- Among the open-source tools found, CTIParsor looks like a pioneer in **trustworthy** extraction. Its combination of quote-verified relationships, a hallucination filter, cross-model consensus, observed/reported/assessed/inferred grading, multi-analyst review and air-gapped operation does not exist together in any other OSS project. The closest is txt2stix, with markings and an opt-in evidence prompt.
- CTIParsor is on par or ahead on input formats: PDF figures, Office documents and URL. stixify plus file2txt covers PDF, Word, PPT, email and Slack, but figure reading is unverified.
- CTIParsor is behind on breadth and integration: framework catalogue, Attack Flow, MISP, feed ingestion and packaging.
- CTIParsor's weak spots match the field's open problem, relationships and campaigns. No OSS peer has solved them in a measured way. AZERG (fine-tuned 7B with per-step human review) and CTINexus (ICL plus entity merging plus link prediction) are the most relevant technical ideas to borrow.
- Licence positioning: CTIParsor is AGPL. txt2stix, stixify, TRAM, GLiNER and OpenCTI core are Apache-2.0. CTINexus, Gleaner, AttacKG and rcATT are MIT. MISP is AGPL. AGPL is the same family as MISP and not unusual in this space, but it is more restrictive than the DOGESEC stack for embedding in commercial products.

### Gaps
- I did not test any competitor on the same documents, so all comparisons are feature-level from documentation. Absence of a feature in a README does not prove the code lacks it.
- I could not determine whether the stixify.com SaaS (closed) adds review UI, verification or local-LLM features beyond the OSS code.
- Filigran's EE Ariane accuracy and hallucination controls are undocumented publicly.
