# Benchmarks, annotated datasets and evaluation methodology for CTI information extraction (2024–2026) — positioning CTIParsor

Research date: 2026-12-18. Notes in English; final report in French. Every arXiv-only item is a **preprint** unless a venue is named. CTIParsor figures come from the local repo (`docs/eval/inhouse-bundle-2026-12-13.md`, `docs/eval/baseline-2026-10.md`, `docs/eval/README.md`) and GitHub issues #932/#933 (read-only).

CTIParsor reference points used below:
- In-house gold v2 (8 reports, AI-assisted annotation, single arbiter), run `inhouse-ref-20261213-qwen4` on exported bundles: techniques P 0.772 R 0.607 F1 0.680 (parent level); relations stated P 0.208 R 0.400 F1 0.273 (tp 128 / fp 489 / fn 192); IoCs F1 0.564; tools F1 0.577; malware P 0.228 R 0.885; threat actors P 0.290 R 0.957; campaigns F1 0. Per relation type: `uses` F1 0.444, `indicates` 0.298, `related-to` 0.031, `attributed-to` 0/13, `downloads` 0/11. Note: run on an unqualified model (`qwen4-35b-a3b`, ADR-0100 model no longer served).
- **Already measured on a public benchmark:** AnnoCTR test (34 reports, 332 doc-level gold parent techniques), select configuration frozen at `dcd685e`: P 0.679 R 0.702 **micro-F1 parent 0.690**, per-document F1 0.565, exact-id F1 0.415; strict NER malware P 0.197 R 0.889, threat actor P 0.119 R 0.967, tool P 0.250 R 0.750 (`docs/eval/baseline-2026-10.md`). AnnoCTR test is "read once per decision" (ADR-0060).

## 1. Which datasets/benchmarks exist and what do SOTA systems score on them?

### Takeaway
There is no single accepted benchmark for "report → STIX bundle". The field is fragmented into (a) LLM knowledge/QA suites (CTIBench, SEvenLLM, CyberMetric, SecBench, AthenaBench, CTIArena), (b) TTP-mapping sets at sentence or document level (TRAM, CTI-HAL, AnnoCTR, 2606.18166, CTI-ATE), (c) NER corpora (DNRTI, APTNER, CyNER, CyberNER), and (d) a few STIX/triple-level report datasets (aCTIon, AZERG, CTINexus, STIXAgent, the 2026 150-report STIX set). The closest public analogues of CTIParsor's task are **AnnoCTR** (techniques + entities, document level), **AZERG-Dataset** (STIX entities + relations, Apache-2.0) and the **CTINexus** triple set; the newest full-report STIX dataset (arXiv 2607.23312) is not yet downloadable.

### Cited Findings

**LLM benchmark suites (knowledge/reasoning, not extraction of a bundle)**
- CTIBench (NeurIPS 2024 Datasets & Benchmarks, spotlight): tasks CTI-MCQ, CTI-RCM (CVE→CWE root-cause mapping), CTI-VSP (CVSS severity prediction), CTI-ATE (ATT&CK technique extraction), CTI-TAA (threat actor attribution). Original table: GPT-4 CTI-MCQ 71.0% acc, CTI-RCM 72.0% acc, CTI-ATE 0.6388 F1 (paper text says micro-F1, table label says macro — inconsistent); Gemini-1.5 best on CTI-VSP — [NeurIPS paper](https://proceedings.neurips.cc/paper_files/paper/2024/file/5acd3c628aa1819fbf07c39ef73e7285-Paper-Datasets_and_Benchmarks_Track.pdf); [GitHub](https://github.com/maveryn/cti-bench)
- CTIBench on HuggingFace: licence **CC-BY-NC-SA-4.0**; sizes cti-mcq 2.5k, cti-rcm 1k, cti-rcm-2021 1k, cti-vsp 1k, **cti-ate only 60 rows**, cti-taa 50 rows — [HF AI4Sec/cti-bench](https://huggingface.co/datasets/AI4Sec/cti-bench)
- CTI-ATE built from MITRE KB descriptions, statement level, not human-labelled, 115 techniques (per CTI-HAL comparison table) — [CTI-HAL arXiv 2504.05866](https://arxiv.org/html/2504.05866v1)
- Third-party leaderboard on CTI-ATE (SOTA2, 2026.01, 5 trials): GPT-4.1 69.6 micro-F1, GPT-5-Mini 68.1, o3-Mini 59.9, GPT-5 57.8, Llama-3.3-70B 51.9, GPT-OSS-120B 28.2 — [SOTA2 leaderboard](https://www.sota2.com/research/sota/attack-technique-extraction-on-ctibench-ate) (aggregator, not peer-reviewed). A 2026 paper reports GPT-4 in the mid-0.30s on CTI-ATE under harsher conditions — reported via search summary of [arXiv 2606.18166](https://arxiv.org/pdf/2606.18166) (not verified in full text).
- SEvenLLM (2024, preprint): bilingual CTI instruction corpus (SEvenLLM-Instruct, 27 tasks incl. entity/relation extraction and summarisation from incident reports) + SEvenLLM-Bench (MCQ + generation; ~1,200 test samples, secondary sources say 1,300) — [arXiv 2405.03446](https://arxiv.org/abs/2405.03446)
- CyberMetric: multiple-choice security knowledge Q&A, sizes 80 / 500 / 2,000 / 10,000 — via [Infosecurity Europe overview](https://infosecurityeurope.com/en-gb/blog/future-thinking/top-8-llm-benchmarks-for-cybersecurity-practices.html) (secondary)
- SecBench: one evaluation lists 595 MCQ on broad security knowledge — via [Foundation-Sec reasoning tech report arXiv 2601.21051](https://arxiv.org/pdf/2601.21051) (secondary mention)
- AthenaBench (arXiv 2511.01144, preprint, late 2025): "dynamic" CTI benchmark extending CTIBench, draws on live MITRE ATT&CK, NVD API and recent APT reports, removes duplicates to reduce contamination, adds risk-mitigation task; licence CC BY-NC-SA 4.0; proprietary models better but weak on reasoning-heavy tasks — [arXiv 2511.01144](https://arxiv.org/abs/2511.01144)
- CTIArena / CTIConnect (arXiv 2510.11974, preprint): benchmark of retrieval-augmented LLMs over heterogeneous multi-source CTI — [arXiv 2510.11974](https://arxiv.org/html/2510.11974)
- CTI-REALM (arXiv 2603.13517, preprint): agent benchmark for detection-rule generation from CTI — [arXiv 2603.13517](https://arxiv.org/pdf/2603.13517)

**TTP / ATT&CK mapping datasets**
- AnnoCTR (LREC-COLING 2024, peer-reviewed): 400 reports with general entities, 120 with cyber layer (GROUP, MALWARE, TOOL, CON, TACTIC, TECHNIQUE), 13,244 annotations on the 120; split 70/16/34 (temporal). Best published results: document-level **technique micro-F1 56.6** end-to-end (GENRE + text classification + KG descriptions), 65.7 with gold technique detection; tactics 47.7; NER micro-F1 on explicit cyber entities 57.8 (RoBERTa); entity linking to ATT&CK accuracy TECHNIQUE 66.9, GROUP 86.4, MALWARE 95.0 — [arXiv 2404.07765](https://arxiv.org/html/2404.07765v1); [ACL Anthology](https://aclanthology.org/2024.lrec-main.103)
- CTI-HAL (arXiv 2504.05866, 2025, preprint): 81 real reports, 116 techniques, ATT&CK v15.1, statement level, JSON, two independent annotators; Krippendorff α avg 0.70 (example doc 0.65); Claude 3 Haiku pipeline P/R/F1: large reports 58.6/63.8/**61.0**, small reports 81.0/72.6/76.6, commercial feeds 84.4/74.0/78.8; repo github.com/dessertlab/CTI-HAL — [arXiv 2504.05866](https://arxiv.org/html/2504.05866v1)
- CTI-HAL's comparison table (each system on its own data, so not comparable): TTPXHunter 97.1% F1, TTPHunter 75.0, IntelEX 72.4, LLMCloudHunter 68.0, AECR 65.5, LADDER 64.0, CTI-Bench 62.1, AttacKG+ 56.6, MITREtrieval 43.7, **rcATT 4.0%**. TRAM listed as statement level, human-labelled, **50 techniques**; aCTIon 204 reports, human-labelled — [arXiv 2504.05866](https://arxiv.org/html/2504.05866v1)
- "Evaluating Open-Source LLMs for Multi-Label ATT&CK Technique Classification on CTI Reports" (arXiv 2606.18166, June 2026, preprint): 83 complex reports, 2,076 sentences (1,281 positive / 795 negative), 114 techniques, κ = 0.68; 7 open LLMs 8B–236B; **best micro-F1 only 0.22** at sentence level; size correlates with F1, prompting/temperature no significant gain; argues prior single-technique sentence benchmarks inflate results — [arXiv 2606.18166](https://arxiv.org/abs/2606.18166)
- TRAM (MITRE CTID): Gleaner reports the TRAM technique data is Apache-2.0; on TRAM's 50 techniques Gleaner gets micro-F1 0.557 / macro 0.481 under grouped CV (0.591/0.546 with a leaky random sentence split); only 26.7% of AnnoCTR technique mentions fall within TRAM's 50 techniques — [Gleaner README](https://github.com/hugo-kte/cti-to-stix)
- SMAH-CTI (EMNLP 2026 Findings): sentence-level benchmark, 12,304 instances covering relevance, entities and ATT&CK labels (from search summary; PDF could not be parsed) — [ACL Anthology 2026.findings-emnlp.1180](https://aclanthology.org/2026.findings-emnlp.1180.pdf)

**NER corpora**
- APTNER 260,134 tokens / 21 types; CyNER 106,991 tokens / 5 types (60 reports); DNRTI 175,220 tokens / 13 types; ATTACKER 78,987 tokens / 18 types — via [arXiv 2507.13870 (Label Unification…)](https://arxiv.org/html/2507.13870v2) and [CEUR Vol-3928 paper 170](https://ceur-ws.org/Vol-3928/paper_170.pdf)
- Cross-dataset generalisation is poor; APTNER and DNRTI share many duplicate reports (scraped from similar sites) — [arXiv 2507.13870](https://arxiv.org/html/2507.13870v2)
- CyberNER (arXiv 2510.26499, preprint): harmonises CyNER, DNRTI, APTNER, ATTACKER onto STIX 2.1 entity types; ~30% relative F1 gain vs naive concatenation — [arXiv 2510.26499](https://arxiv.org/html/2510.26499)
- CASIE (AAAI 2020): event extraction, 5 event subtypes (Databreach, Phishing, Ransom, Discover, Patch), 20 argument types, 1,000 annotated files — [AAAI](https://ojs.aaai.org/index.php/AAAI/article/view/6401)
- MalwareTextDB / SemEval-2018 Task 8 (SecureNLP): 4 subtasks, 18 submissions from 9 teams; inter-annotator agreement only **0.36** — [ACL S18-1113](https://aclanthology.org/S18-1113/)

**Report-level STIX / triple / knowledge-graph datasets (closest to CTIParsor)**
- aCTIon (NEC, arXiv 2307.10214, 2023): 204 public reports (avg 2,133 words, max 6,446) with STIX labels curated by three analyst groups; GPT-3.5 pipeline; malware P 71 R 77 F1 **72**; threat actor P 78 R 84 F1 **80**; attack pattern precision ~50%, F1 ~10 pts above best baseline (SecBERT); relations (targets/uses) avg recall 73% precision 88%; TP requires correct type and same text, per report then aggregated; dataset "will be released", licence not stated — [ar5iv 2307.10214](https://ar5iv.labs.arxiv.org/html/2307.10214)
- AZERG (Lekssays, Sencar, Yu; **RAID 2025**): 141 full reports, 4,011 STIX entities, 2,075 STIX relationships; tasks T1 entity detection F1 84.43, T2 entity typing 88.49, T3 related-pair detection 95.47, T4 relation typing 84.60 (fine-tuned Mistral-7B); claims +2–25% over open/closed LLMs and SOTA — [arXiv 2507.16576](https://arxiv.org/abs/2507.16576). Dataset **QCRI/AZERG-Dataset on HuggingFace, Apache-2.0, JSON, train/test from non-overlapping reports and vendors**; eval code github.com/qcri/azerg supports both `azerg` and `annoctr` — [HF README](https://huggingface.co/datasets/QCRI/AZERG-Dataset/blob/main/README.md)
- CTINexus (EuroS&P 2025): GPT-4 ICL; triplet extraction F1 87.65 (P 93.69 R 82.34), entity extraction F1 90.13 vs LADDER 71.13, relation prediction F1 90.99; ~25 pt F1 gain over EXTRACTOR — [arXiv 2410.21060](https://arxiv.org/pdf/2410.21060); [EuroS&P PDF](https://people.cs.vt.edu/penggao/papers/ctinexus-eurosp25.pdf). Benchmark: 149 gold reports, 1,824 triples, official test split **only 11 documents** (138 = few-shot pool) — [arXiv 2609.01671](https://arxiv.org/html/2609.01671). Code MIT; dataset licence not stated on repo page — [GitHub](https://github.com/peng-gao-lab/CTINexus)
- CTIKG benchmark: 255 sentences, 693 triples; self-reported precision 0.9189 vs **strict-match triple F1 0.0568** when re-scored — [arXiv 2609.01671](https://arxiv.org/html/2609.01671)
- STIXAgent (older, J. Information Security): multi-agent framework with 204 real reports converted to STIX bundles — [SCIRP PDF](https://www.scirp.org/pdf/jis_7801162.pdf)
- **"A Structured CTI Dataset Using STIX 2.1 Entities and MITRE ATT&CK Mappings"** (Das, Banik, Islam, Rahman; arXiv 2607.23312, July 2026, preprint): 150 English reports 2015–2026 (mostly ATT&CK references + DFIR Report, BleepingComputer), 4,777 STIX entities, 5,817 relationships, 1,273 attack-patterns → 269 techniques; 13 SDO + 16 SCO types; entities/relations only when "explicitly supported" by the report (= CTIParsor "stated"); IAA on 25 reports: weighted κ type 0.64, ATT&CK 0.67, relationship 0.62. The ">92% micro-F1" is **LLM-judge agreement with adjudicated labels** (edges 0.80–0.93), **not extraction quality**; no extraction baseline. Dataset "will be made publicly available upon acceptance"; **no licence, no download link** — [arXiv 2607.23312](https://arxiv.org/html/2607.23312v1)
- CAV-STIXGen (arXiv 2607.16175, preprint): CVE description → STIX bundle for autonomous-vehicle vulnerabilities; STIX-guided prompting and multi-agent decomposition help open-weight models — [arXiv 2607.16175](https://arxiv.org/html/2607.16175v1)
- eLLM-CTI (FGCS, ScienceDirect 2026): reasoning model + RAG producing STIX bundles; introduces a "STIX accuracy" metric (validity + completeness) — [ScienceDirect](https://www.sciencedirect.com/science/article/abs/pii/S0167739X26001482)
- Gleaner (open-source, MIT): on AnnoCTR test, entity micro-F1 0.625 (CRF + gazetteer; 1,234 gold mentions) vs 0.416 gazetteer alone; IoC precision 92.8% on 34 AnnoCTR test reports; 34/34 bundles pass `stix2-validator` strict; **no relation evaluation** (relations are co-occurrence heuristics) — [GitHub hugo-kte/cti-to-stix](https://github.com/hugo-kte/cti-to-stix)

**Hallucination / confidence**
- "Evaluating Confidence Scores for LLM Entity Extraction from Cyber Threat Reports" (arXiv 2610.20417, preprint, v2 15 Dec 2026): 93 campaigns / 73 texts; inserted unrelated vulnerability listed in 43/45 (DeepSeek-V4-Flash) and 45/45 (GLM-5.3-Flash) cases with mean confidence 96.4 / 79.1; still 7/44 and 11/45 with "focus on incident" instruction; vulnerability precision 0.047–0.058 (0.235–0.276 excluding one signature catalog) — [arXiv 2610.20417](https://arxiv.org/abs/2610.20417)
- HalluCVE (Thai journal, 2026): hallucination benchmark for LLM-generated vulnerability intelligence (CVE, CWE, ATT&CK); authors state no dedicated CTI-hallucination benchmark existed — [LEJ](https://ph01.tci-thaijo.org/index.php/lej/article/download/265948/175942/1068771)
- "Uncovering Vulnerabilities of LLM-Assisted CTI" (arXiv 2509.23573): failure analysis of LLM CTI pipelines — [arXiv 2509.23573](https://arxiv.org/pdf/2509.23573v3)

### Inferences
- The only places where CTIParsor can be compared **on the same data with a published number** today are AnnoCTR (techniques, entities) and AZERG (entities/relations, with its own code). AZERG is the best fit for a public relation benchmark: Apache-2.0, STIX relationship types, vendor-disjoint test split, and an official scorer.
- The 150-report STIX dataset (2607.23312) matches CTIParsor's "stated" gold philosophy and is the best fit for issue #932, but it is unusable until released; its headline 92% must not be cited as an extraction score.
- QA suites (CTIBench MCQ/RCM/VSP, CyberMetric, SecBench, SEvenLLM-Bench) evaluate the LLM, not the extractor; of these only CTI-ATE (60 items, NC licence) touches CTIParsor's task, and it is too small and synthetic (MITRE descriptions) to be decisive.

### Gaps
- No verified absolute F1 found for DNRTI/APTNER/CyNER SOTA, CASIE, MalwareTextDB/SemEval-2018 subtasks; no information found on **CS-Eval**.
- TTPDrill dataset and TRAM's current (v2/v3) data size/licence not checked at primary source (Apache-2.0 only via Gleaner README).
- AZERG T1–T4 scores are on its own scenario; whether they are mention-level or report-level, and GPT-4 baseline numbers, not read in full text.
- CTIBench CTI-ATE "mid-0.30s" replication figure comes from a search summary, not verified in text.
- SMAH-CTI (EMNLP 2026 Findings) details not readable (PDF unparsable).

## 2. Reported numbers for relation and TTP extraction at report level — are CTIParsor's numbers low, typical or good?

### Takeaway
**Techniques: good.** CTIParsor's AnnoCTR test score (micro-F1 0.690 parent) beats the AnnoCTR paper's best end-to-end result (56.6) and is in the range of the best LLMs on CTI-ATE (0.64–0.70), and its in-house 0.68 sits with CTI-HAL's large-report 0.61 and Gleaner/TRAM 0.56. **Relations: low in absolute terms but not out of line with the field once protocols are aligned** — published 85–95% relation F1 (CTINexus, AZERG) use lenient or sub-task protocols; an independent 2026 audit re-scores full-pipeline triple F1 at ~0.47–0.59 with soft matching and 0.06–0.24 with exact matching. CTIParsor's 0.27 is strict, typed, oriented, report-level on raw PDFs, which is the hardest setting. **Entities: precision is the weak spot** (malware P 0.23 vs aCTIon malware F1 0.72, AZERG entity F1 0.84).

### Cited Findings
- AnnoCTR best published document-level technique micro-F1 **56.6** (65.7 with gold detection) — [arXiv 2404.07765](https://arxiv.org/html/2404.07765v1); CTIParsor on AnnoCTR test **0.690** parent micro-F1 (P 0.679 R 0.702), exact-id 0.415 — local `docs/eval/baseline-2026-10.md`.
- CTI-ATE: GPT-4 0.639 (original), GPT-4.1 69.6, GPT-5-Mini 68.1 (SOTA2) — [NeurIPS](https://proceedings.neurips.cc/paper_files/paper/2024/file/5acd3c628aa1819fbf07c39ef73e7285-Paper-Datasets_and_Benchmarks_Track.pdf); [SOTA2](https://www.sota2.com/research/sota/attack-technique-extraction-on-ctibench-ate)
- CTI-HAL: F1 61.0 on large reports vs 76.6 small — long reports are harder — [arXiv 2504.05866](https://arxiv.org/html/2504.05866v1)
- Sentence-level multi-label on complex reports: best open LLM micro-F1 0.22 — [arXiv 2606.18166](https://arxiv.org/abs/2606.18166)
- aCTIon attack-pattern precision ~50% on 204 reports — [ar5iv 2307.10214](https://ar5iv.labs.arxiv.org/html/2307.10214)
- Relations, self-reported: CTINexus triplet F1 87.65, relation prediction 90.99 — [arXiv 2410.21060](https://arxiv.org/pdf/2410.21060); AZERG relation typing (T4) 84.60, related-pair detection (T3) 95.47 — [arXiv 2507.16576](https://arxiv.org/abs/2507.16576); aCTIon relations P 88 R 73 — [ar5iv](https://ar5iv.labs.arxiv.org/html/2307.10214)
- Relations, independently re-scored (arXiv 2609.01671 "Ranked by the Matcher", Hakim & Song, Sept 2026, preprint): CTIForge full pipeline GPT-4o on 149 CTINexus docs triple F1 **0.475** (P 0.533 R 0.428); matched-backbone CTIForge 0.488 vs CTINexus **0.545**; same prediction set ranges **0.158 (exact) → 0.699 (embedding τ=0.60)**; CTINexus 0.242–0.734 across 7 protocols; GraphRAG 0.000 exact / 0.414 relation-ignored; CTIKG self-reported precision 0.919 but strict triple F1 **0.057** — [arXiv 2609.01671](https://arxiv.org/html/2609.01671)
- Entity F1 references: aCTIon malware 72 / actor 80 — [ar5iv](https://ar5iv.labs.arxiv.org/html/2307.10214); AZERG entity detection 84.4 — [arXiv 2507.16576](https://arxiv.org/abs/2507.16576); Gleaner AnnoCTR entity micro-F1 0.625 — [GitHub](https://github.com/hugo-kte/cti-to-stix); AnnoCTR RoBERTa NER on explicit cyber entities 57.8 — [arXiv 2404.07765](https://arxiv.org/html/2404.07765v1)

### Inferences
- CTIParsor's technique extraction is at or above published SOTA for document-level, real-report TTP mapping; this is a claim that can be made publicly *on AnnoCTR* (same test split, same parent-level micro-F1 metric as the paper), with the caveat that CTIParsor uses an LLM selector and the AnnoCTR baseline is a 2024 non-LLM pipeline. Exact-id F1 (0.415) is the weaker number to work on.
- CTIParsor's relation F1 0.27 sits between the exact-match (0.16–0.24) and soft-match (0.47–0.73) scores the audit reports for CTIForge/CTINexus. Given CTIParsor matches typed STIX relations on canonicalised entities, it is probably closer to the audit's mid protocols; re-scoring CTIParsor's 617 predictions under a relaxed protocol (relation-ignored S-O pairs, `related-to` compatible with any type) would show how much is matching strictness vs true error. The per-type table already points to the main loss: `related-to` (162 FP) and `indicates` (173 FP) account for 335 of 489 FP.
- The low entity precision (malware 0.23, actors 0.29) with very high recall (0.88–0.96) is consistent on AnnoCTR test (malware P 0.197) and in-house, so it is a real system trait, not a gold artefact; published systems (aCTIon, AZERG) report ~0.7–0.85 F1 on entities, so this is CTIParsor's clearest gap vs the literature. Part may be gold incompleteness (#933 notes missing `targets` gold).
- Campaign F1 0 has no direct comparator in the found literature; most benchmarks do not annotate campaigns (2607.23312 does include the `campaign` SDO).

### Gaps
- No published report-level, strict, typed-STIX-relation F1 on raw PDF input found for any system — so there is no apples-to-apples relation SOTA; the audit's CTINexus 149-doc numbers are the nearest.
- No public numbers found for IoC extraction F1 on a shared benchmark other than Gleaner's precision 92.8%.
- Commercial tools (Recorded Future, Mandiant, OpenCTI AI, etc.) publish no comparable figures (consistent with #932 out-of-scope).

## 3. Evaluation methodology best practices

### Takeaway
The 2026 reproducibility audit shows the matching protocol alone can move F1 from 0.16 to 0.70 and flip 11 of 45 system rankings; best practice is to state the matcher precisely, score per document, report a protocol *spread* (strict and relaxed), separate schema-dependent from schema-independent metrics, measure inter-annotator agreement, and use LLM judges only with human calibration. CTIParsor's protocol (parent + exact ATT&CK, stated vs enrichment, per-document, paired bootstrap, test read once) already follows most of this; what is missing is a relaxed-matching row, IAA, and contamination control.

### Cited Findings
- Only 5 of 12 inspected systems (CTIBench, GRID, TACTIC-KG, ANCHOR, Fieblinger et al.) had a reimplementable matching rule; others incl. CTI-Nexus, SEvenLLM, CTIKG, AttacKG+, LLM-TIKG did not — [arXiv 2609.01671](https://arxiv.org/html/2609.01671)
- Protocol dimensions: name matching (exact, containment, token overlap, embedding, entailment), relation matching (identical, compatibility set, ignored), argument order (fixed / swap-tolerant), scope (per-document / pooled). Pooling inflates TP by 6.4% (CTIForge) / 5.9% (CTINexus), ≈ +0.03 F1. Soft matcher: lowercase, strip determiners, containment or ≥50% stemmed-token overlap; type equivalence classes {Tool, Software, Malware}, {Technique, Tactic}, {IOC, File, Infrastructure}; relaxed relation matcher accepts `related_to` vs any specific relation; greedy one-to-one consumption of gold triples; deterministic iteration (set order caused ±0.0012 F1 jitter) — [arXiv 2609.01671 App. E](https://arxiv.org/html/2609.01671)
- No mechanical matcher (lexical/embedding/entailment) agrees with human reviewers > ~0.71 (range 0.598–0.706 on GRID's 378 adjudicated items); strict protocol misses 40.2% of matches humans credit; LLM judge 0.860 (as reported by GRID); but eight LLM judges were < 50% accurate on biomedical RE (Laskar et al.) — [arXiv 2609.01671](https://arxiv.org/html/2609.01671)
- Recommendations: report a protocol spread not one F1; keep schema-dependent and schema-independent metrics apart; re-score candidate tools on your own documents under ≥ 2 protocols; prefer per-edge provenance — [arXiv 2609.01671](https://arxiv.org/html/2609.01671)
- aCTIon: TP requires correct type and same text, unique entities, per report then aggregated; aliases acknowledged as a difficulty but not handled — [ar5iv 2307.10214](https://ar5iv.labs.arxiv.org/html/2307.10214)
- IAA levels reported in the field: MalwareTextDB 0.36 — [S18-1113](https://aclanthology.org/S18-1113/); CTI-HAL Krippendorff α 0.70 — [arXiv 2504.05866](https://arxiv.org/html/2504.05866v1); 2606.18166 κ 0.68 — [arXiv](https://arxiv.org/abs/2606.18166); 2607.23312 weighted κ 0.62–0.67 on type/ATT&CK/relationship — [arXiv](https://arxiv.org/html/2607.23312v1)
- Granularity: sentence-level, single-technique sets inflate results vs complex reports — [arXiv 2606.18166](https://arxiv.org/abs/2606.18166); long reports score lower than short ones (61 vs 77 F1) — [CTI-HAL](https://arxiv.org/html/2504.05866v1)
- Leakage/contamination: random sentence splits inflate TRAM F1 (0.557→0.591 micro, 0.481→0.546 macro) — [Gleaner](https://github.com/hugo-kte/cti-to-stix); APTNER/DNRTI share duplicate reports — [arXiv 2507.13870](https://arxiv.org/html/2507.13870v2); AthenaBench pulls live data and de-duplicates to reduce contamination of static benchmarks — [arXiv 2511.01144](https://arxiv.org/abs/2511.01144); AZERG train/test are vendor- and report-disjoint — [HF](https://huggingface.co/datasets/QCRI/AZERG-Dataset/blob/main/README.md)
- AnnoCTR quirk: ids written in a vendor's own ATT&CK table are mostly not annotated (15 of 23 on dev), so a sensitivity row "gold + ids written in report" is needed — local `docs/eval/README.md` (verified against AnnoCTR paper by project)
- LLM extractors over-include distractor entities with high confidence (43–45/45) — [arXiv 2610.20417](https://arxiv.org/abs/2610.20417)
- The 2607.23312 dataset's rubric (supported / partially supported / unsupported) and "only explicitly supported" rule parallel CTIParsor's stated-vs-enrichment split — [arXiv 2607.23312](https://arxiv.org/html/2607.23312v1)

### Inferences
- CTIParsor should add to its scorer at least: (1) a relaxed relation row (S-O pair ignoring type; `related-to` compatible), (2) alias-aware entity matching row next to strict, mirroring the audit's protocol spread — this directly serves #932's "règle d'appariement" ADR. Citing 2609.01671's exact Appendix E rules would make the comparison reimplementable by others.
- The single-annotator, AI-assisted gold is the main credibility gap versus 2025–2026 datasets, which all publish κ/α in the 0.62–0.70 range; #933's double annotation of ≥3 reports would put CTIParsor at par. Expect IAA on relations to be the lowest layer (as in 2607.23312: 0.62).
- Contamination: public reports in AnnoCTR (2016–2022-ish, temporal split) and ATT&CK reference reports (used by 2607.23312) are likely in LLM pre-training; a fresh set of post-cutoff reports (as #932 proposes) is the field's recommended mitigation (AthenaBench's "dynamic" approach).
- An LLM-judge pass (calibrated on a human-adjudicated subset) could quantify how many of CTIParsor's 489 relation FP are actually true-but-unannotated — the audit shows strict matching misses ~40% of human-credited matches.

### Gaps
- No standard alias-resolution protocol exists in the literature; the audit mentions ATT&CK alias lookup only. No paper found quantifying alias-aware vs exact entity F1 deltas on CTI specifically.
- No study found that directly measures LLM training-data contamination on AnnoCTR or CTINexus.

## 4. Licensing, availability and suitability for a public comparison

### Takeaway
For a public, reproducible comparison: **AnnoCTR (CC-BY-SA 4.0, already used) and AZERG-Dataset (Apache-2.0, vendor-disjoint test, official scorer that also supports AnnoCTR)** are the two clear choices; CTI-HAL (GitHub, licence to check) for TTP-only; CTIBench is NC-licensed and tiny for ATE; CTINexus's 149-doc set is usable for the triple-level comparison the audit used (licence unclear, 11-doc test split); the 150-report STIX dataset of 2607.23312 is the ideal match but not released.

### Cited Findings
- AnnoCTR: CC-BY-SA 4.0 per paper; Augsburg repository record says CC-BY-NC 4.0 (conflict); reports donated by copyright holders; repo github.com/boschresearch/anno-ctr-lrec-coling-2024 — [arXiv 2404.07765](https://arxiv.org/abs/2404.07765); [OPUS Augsburg](https://opus.bibliothek.uni-augsburg.de/opus4/frontdoor/index/index/docId/126484)
- AZERG-Dataset: Apache-2.0, JSON, train/test non-overlapping reports and vendors; models QCRI/AZERG-* on HF; code github.com/qcri/azerg — [HF README](https://huggingface.co/datasets/QCRI/AZERG-Dataset/blob/main/README.md); [HF collection](https://huggingface.co/collections/QCRI/azerg)
- CTIBench: CC-BY-NC-SA-4.0 — [HF](https://huggingface.co/datasets/AI4Sec/cti-bench)
- AthenaBench: CC BY-NC-SA 4.0, no dataset repo linked on abstract page — [arXiv 2511.01144](https://arxiv.org/abs/2511.01144)
- CTI-HAL: github.com/dessertlab/CTI-HAL, JSON; dataset licence not stated in paper — [arXiv 2504.05866](https://arxiv.org/html/2504.05866v1)
- CTINexus: code MIT; dataset licence not stated — [GitHub](https://github.com/peng-gao-lab/CTINexus); CTIForge audit code at github.com/sbhakim/CTIForge, third-party corpora "available from their original releases" — [arXiv 2609.01671](https://arxiv.org/html/2609.01671)
- 2607.23312 STIX dataset: no link, no licence, "upon acceptance" — [arXiv 2607.23312](https://arxiv.org/html/2607.23312v1)
- 2606.18166 TTP sentence dataset: no link/licence in abstract — [arXiv 2606.18166](https://arxiv.org/abs/2606.18166)
- aCTIon 204-report dataset: "will be released", licence not stated — [ar5iv 2307.10214](https://ar5iv.labs.arxiv.org/html/2307.10214)
- Gleaner: MIT code; AnnoCTR-derived gazetteer CC BY-SA 4.0; ATT&CK catalog under MITRE ToU; TRAM-derived model Apache-2.0 — [GitHub](https://github.com/hugo-kte/cti-to-stix)

### Inferences
- Concrete plan for #932: (a) keep AnnoCTR test for techniques/entities (already spent once per decision — use for the comparative run only, with Gleaner/txt2stix also run on it); (b) add **AZERG test split** as the public relation/entity benchmark — run CTIParsor through AZERG's scorer so the number is directly comparable to the RAID 2025 paper; (c) write to the 2607.23312 authors (Rahman group, which also authored 2606.18166) for early access/licence; (d) build the fresh post-cutoff set for contamination-free head-to-head.
- AnnoCTR's licence conflict (SA vs NC) matters only for redistribution of derived artefacts; publishing scores is fine either way.
- CTIBench CTI-ATE could be run as a cheap sanity point (60 items) but its NC licence and MITRE-description inputs make it a weak public claim.

### Gaps
- Licences of CTI-HAL data, CTINexus annotations, CTIForge repo, TRAM current release not verified at primary LICENSE files.
- Whether AZERG's scorer works at mention level or report level, and whether its relation labels match STIX 2.1 SRO names exactly, not verified.
