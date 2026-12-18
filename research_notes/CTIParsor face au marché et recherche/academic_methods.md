# Academic methods for LLM/NLP extraction of CTI (STIX / KG / ATT&CK) — 2023–2026, applicability to CTIParsor

Scope note: research done 2026-12-18. Every paper below was opened on arXiv / ACL Anthology / author PDF in this session unless flagged. arXiv IDs beginning with 26xx are 2026 preprints (not peer-reviewed unless a venue is stated). CTIParsor baseline used for applicability (from `docs/eval/inhouse-bundle-2026-12-13.md`, `relation-fp-taxonomy-2026-12-13.md`, `confidence-calibration-2026-12-17.md`): stated relations P 0.21 / R 0.40 (617 found, 128 TP, 489 FP); FP causes: unsupported_inference 191 (168 of them "indicator association" `indicates` relations with no evidence text), co_mention 82 (generic `related-to`), entity_resolution_error 73, wrong_predicate 40, wrong_direction 34, speculation 21; 485 of 489 FPs carry confidence ≥70 → relation ECE ≈0.70.

## Q1 — Which 2025–2026 LLM pipelines extract CTI into STIX / knowledge graphs, and what do they report?

### Takeaway
The main peer-reviewed reference points are CTINexus (EuroS&P 2025, kNN-retrieved few-shot ICL), AZERG (RAID 2025, task-decomposed fine-tuned LLMs for STIX) and aCTIon (2023, LLM + self-verification). They report 85–95 % F1, but a 2026 reproducibility audit shows those numbers depend heavily on the triple-matching protocol (the same predictions range from 0.16 to 0.70 F1). CTIParsor's strict exact-triple scoring is therefore not directly comparable with published headline numbers.

### Cited Findings
- **CTINexus** (Cheng, Bajaber, Tsegai, Song, Gao; arXiv 2410.21060, published at IEEE EuroS&P 2025). It does single-step few-shot in-context extraction of (head, relation, tail) triplets, then aligns entities in two phases: coarse grouping by type, then embedding-similarity merging. It also predicts "long-distance" implicit relations between disconnected subgraphs. — [arXiv](https://arxiv.org/abs/2410.21060), [EuroS&P PDF](https://people.cs.vt.edu/penggao/papers/ctinexus-eurosp25.pdf)
  - It was evaluated on 150 CTI reports (May 2023 onward) from 10 sources. Reported F1: triplet extraction 87.65 %, coarse entity grouping 89.94 %, fine-grained merging 99.80 %, relation prediction 90.99 %. It beats EXTRACTOR by 25.36 F1 points on triplets and LADDER by 19 points on entities. Backbones tested: GPT-3.5, GPT-4, Llama3, Qwen2.5. Code and data: https://ctinexus.github.io/ — [arXiv PDF](https://arxiv.org/pdf/2410.21060)
  - Demonstration retrieval: kNN over report embeddings (cosine similarity), with demos placed in *ascending* similarity order so the most similar demo sits next to the query. The merge threshold is cosine 0.6 (0.4/0.5/0.6/0.7 tested). An "IOC protection" step uses regex to stop near-identical IoCs such as CVE-2023-23397 and CVE-2023-23392 from being merged. Annotation agreement (Cohen's κ): 0.80 triplets, 0.78 alignment, 0.61 relation prediction. — [arXiv PDF](https://arxiv.org/pdf/2410.21060)
- **AZERG — "From Text to Actionable Intelligence: Automating STIX Entity and Relationship Extraction"** (Lekssays, Sencar, Yu; arXiv 2507.16576; RAID 2025). It splits STIX extraction into four sub-tasks, each handled by a task-specifically fine-tuned LLM: T1 entity detection, T2 entity typing, T3 related-pair detection, T4 relationship-type identification. Dataset: 141 reports, 4,011 entities, 2,075 relationships, STIX-aligned. F1: T1 84.43 %, T2 88.49 %, T3 95.47 %, T4 84.60 %. It reports +2–25 % over open and closed LLMs and prior SOTA. The arXiv abstract page gives no code or data link. — [arXiv](https://arxiv.org/abs/2507.16576)
- **aCTIon — "Time for aCTIon: Automated Analysis of Cyber Threat Intelligence in the Wild"** (arXiv 2307.10214, 2023 preprint). It uses an LLM (GPT-3.5) for concept extraction prompted with STIX definitions, with iterative summarisation preprocessing followed by extraction and self-verification. It releases 204 reports with STIX bundles and claims +10 to +50 F1 points over prior work. A later paper notes that it still needs extensive human-in-the-loop validation. — [arXiv](https://arxiv.org/html/2307.10214.pdf), [STIXAgent paper (SCIRP)](https://www.scirp.org/journal/paperinformation?paperid=146699)
- **"Ranked by the Matcher: A Reproducibility Audit of Knowledge Graph Extraction from Threat Reports"** (Bin Hakim, Song; arXiv 2609.01671, Sept 2026 preprint):
  - The stated matching rule could be reimplemented for only 5 of 12 systems.
  - Re-scoring 10 system outputs under 8 protocols reversed 11 of 45 pairwise rankings, and one fixed prediction set ranged from 0.16 to 0.70 F1.
  - No mechanical matcher (lexical, embedding or entailment) agreed with human reviewers more than 70 % of the time; an LLM judge agreed far more often.
  - Their CTIForge validation layer adds no precision loss on hosted backbones but loses precision on every offline backbone, which the authors link to a ≈2.8× increase in entity-type dispute actions.
  - Code: https://github.com/sbhakim/CTIForge
  — [arXiv](https://arxiv.org/abs/2609.01671)
- **"A Structured CTI Dataset Using STIX 2.1 Entities and MITRE ATT&CK Mappings"** (Das, Banik, Islam, Rahman; arXiv 2607.23312, July 2026 preprint, 6 pages). 150 reports as STIX 2.1 graphs: 4,777 entities, 5,817 relationships, 1,273 attack-patterns mapped to 269 techniques. Four local LLMs were tested as judges against an adjudicated 25-report gold set; the best, Qwen3.6:27B, reached κ 0.803, micro-F1 >92 % and FP rate <5 %. No dataset licence or download link appears on the abstract page. — [arXiv](https://arxiv.org/abs/2607.23312)
- **"Large Language Models are unreliable for Cyber Threat Intelligence"** (Mezzi, Massacci, Tuma; arXiv 2503.23175 v2, July 2025; no venue on the page). Setup: 350 real-size APT reports (mean ≈3,009 words; Di Tizio et al. dataset) with GPT-4o, Gemini 1.5 Pro and Mistral Large 2. — [arXiv](https://arxiv.org/html/2503.23175v2)
  - Few-shot and fine-tuning did not reliably help and often hurt. Gemini/Mistral APT extraction fell from 0.89 to 0.82 with few-shot. GPT-4o APT P/R fell from 0.87 to 0.68 after fine-tuning.
  - Campaign recall was as low as 0.72 zero-shot.
- **STIXAgent** (multi-agent STIX management framework, SCIRP *Journal of Information Security*, 2025). I found it only through search and did not read its method or results. It sits in a low-impact venue. — [SCIRP](https://www.scirp.org/journal/paperinformation?paperid=146699)

### Inferences
- Published STIX/KG F1 scores (CTINexus 87.65 %, AZERG 84–95 %) use lenient or protocol-specific matching on the authors' own data. CTIParsor's 0.27 relation F1 uses exact (source, type, target) matching after name resolution, which is close to the strictest protocol. CTIParsor should re-score its bundles on one external set (CTINexus 150 reports, AZERG 141, aCTIon 204 or Das et al. 150) under each paper's own protocol before concluding it is "behind".
- CTINexus's "long-distance relation prediction" deliberately creates relations that are not stated in the text. In CTIParsor's gold scheme (stated relations only), that kind of step is exactly what generates `unsupported_inference` FPs (191). Inferred relations should be kept out of the stated-relations bundle, or labelled `x_inference_rule` and scored separately.
- AZERG's decomposition (detect the pair first, then type it) maps directly onto CTIParsor's `wrong_predicate` (40) and `wrong_direction` (34) classes. A dedicated small classifier for T3 and T4, or a constrained LLM call per candidate pair, is more controllable than one-shot triple generation.

### Gaps
- I did not verify LANCE, IntelEX, AttacKG+, LLMCloudHunter, CTIKG or ThreatPilot in this session. The ThreatPilot preprint (arXiv 2412.10872) appeared in search results only, and its numbers were not read. Their claims should not be cited until checked.
- I did not check fine-tuned security base models (Foundation-sec-8B, SecureBERT 2.0, CyberLLaMA) for their extraction results.
- I could not determine whether the AZERG and Das et al. datasets are publicly downloadable.

## Q2 — Which techniques improved relation-extraction precision and entity typing?

### Takeaway
The techniques with evidence behind them are:
- task decomposition with fine-tuning (AZERG);
- kNN-retrieved, similarity-ordered few-shot demos plus typed entity alignment (CTINexus);
- per-candidate, evidence-grounded verification by multiple experts using argumentation (ARBITRA, ATT&CK only so far);
- explicitly separating "textual support", "relevance to the incident" and "correctness of the relation".

The dominant real-world error is not hallucination but correct strings taken from the wrong context ("background mentions"). That is CTIParsor's co-mention / unsupported-inference problem.

### Cited Findings
- AZERG's fine-tuned, decomposed pipeline: related-pair detection F1 95.47 %, relationship-type F1 84.60 %, entity typing F1 88.49 % (141 STIX-annotated reports). — [arXiv 2507.16576](https://arxiv.org/abs/2507.16576)
- CTINexus: kNN demo selection with ascending ordering beat random selection and ordering. Type-grouped alignment with a 0.6 cosine threshold and regex IoC protection reached merging F1 99.80 %. — [arXiv PDF](https://arxiv.org/pdf/2410.21060)
- **ARBITRA** (Jin, Shin; arXiv 2610.39433, Oct 2026 preprint):
  - Role-specialised LLM experts propose ATT&CK candidates from the full report. Each candidate is then verified with a per-candidate quantitative bipolar argumentation framework (QBAF) grounded in document evidence and rationales, with the experts fine-tuned on reasoning corpora.
  - Claims a stronger precision-oriented operating point than sentence-level pipelines and frontier models, GPT-5.5 included. Mean precision degradation under adversarial perturbations (conflicting TTP statements, cross-report contamination, semantic poisoning) is about half that of frontier baselines.
  - No absolute numbers or code on the abstract page.
  — [arXiv](https://arxiv.org/abs/2610.39433)
- **"Evaluating Confidence Scores for LLM Entity Extraction from Cyber Threat Reports"** (Qian, Du, Qian, Duan; arXiv 2610.20417 v2, Dec 2026 preprint):
  - Data: 93 campaigns, 73 texts. Extractors: DeepSeek-V4-Flash and GLM-5.3-Flash, run as one call at T=0 plus 5 resamples at T=0.7 per 40k-character segment.
  - Among sampled false positives ("reference misses"), an estimated 75.2 % are background mentions and 22.8 % are relevant entities outside the reference scope (stratum-weighted; 297 sampled misses; the labels come from LLM judges).
  - A single attack-signature catalog caused 80–87 % of vulnerability FPs. Excluding it raised micro precision from ≈0.05 to ≈0.25.
  - Distractor test: one inserted sentence linking an unrelated CVE to the campaign was extracted by DeepSeek in 43/45 cases and by GLM in 45/45, with mean verbalized confidence 96.4 and 79.1. A "focus on the incident" instruction cut this to 7/44 and 11/45 but did not eliminate it.
  - The authors separate L1 (textual support), L2 (relevance to the incident) and L3 (relation correctness).
  — [arXiv](https://arxiv.org/abs/2610.20417), [PDF](https://arxiv.org/pdf/2610.20417)
- CTIForge audit: on offline (local) backbones, adding a validation layer *reduced* precision. The authors attribute this to hand-written validation rules tuned to another extractor's entity-type conventions, seen as ≈2.8× more entity-type disputes. — [arXiv 2609.01671](https://arxiv.org/abs/2609.01671)

### Inferences
- CTIParsor's 168 `indicates` relations from "indicator association" with no evidence text, and its 82 `related-to` co-mentions, match the "background mention" pattern. The most direct fix the literature supports is an L1/L2/L3 gate. Emit a stated relation only if:
  - (L1) a quoted sentence contains *both* endpoints;
  - (L2) the endpoints belong to the report's main incident rather than a comparison or background section;
  - (L3) a predicate-specific verifier accepts the type and direction.
  `indicates` from IoC co-location should be moved out of the "stated" layer.
- ARBITRA's per-candidate pro/contra argumentation is a structured form of CTIParsor's existing verbatim-quote self-verification and cross-model consensus. Asking the verifier for *both* a supporting and an attacking argument (negation, speculation, temporal, other-actor cues), then scoring the balance, is a cheap adaptation that needs no fine-tuning. It fits CTIParsor's speculation (21), temporal (11) and negation (4) FP classes.
- The CTIForge result suggests CTIParsor should check that its rule-based filters (gazetteer, type rules) were not tuned to one LLM's conventions. Re-run `verifier-bench` with the Qwen backbone against the Anthropic backbone and compare.
- CTINexus-style alignment (type-grouped, threshold ≈0.6, IoC-protected) could address CTIParsor's 73 `entity_resolution_error` FPs, combined with the existing object-alias work.

### Gaps
- No 2025–2026 paper I found reports a *malware vs tool vs threat-actor vs campaign* confusion matrix. AZERG reports only aggregate T2 F1 88.49 %.
- I found no paper that specifically fixes campaign extraction. Mezzi et al. report only campaign recall 0.72 and poor campaign calibration. Campaign F1 = 0 in CTIParsor has no direct literature remedy.

## Q3 — Hallucination detection, grounding and confidence calibration for extraction

### Takeaway
Verbalized LLM confidence is badly calibrated for CTI extraction: ECE 0.59–0.88, the same order as CTIParsor's ≈0.70. Agreement across resamples (self-consistency frequency) gives ECE ≈0.17–0.21 on the same data. Logprob-based confidence (GPT-4o) is also poorly calibrated, and fine-tuning or few-shot can make calibration worse.

### Cited Findings
- Qian et al. 2026 (arXiv 2610.20417) — [PDF](https://arxiv.org/pdf/2610.20417):
  - Mean verbalized confidence was 82.9–98.9/100, with verbalized ECE (15 bins) of 0.586–0.877 for the primary models and 0.628–0.943 for the comparison model.
  - For CVEs: verbalized ECE 0.877 (DeepSeek) and 0.837 (GLM), against 0.206 and 0.213 for hybrid frequency and **0.185 and 0.166 for resample frequency alone** (fraction of the 5 resampled calls per segment returning the item).
  - Ranking 3,140 candidates by extraction frequency raised top-30 % precision by at least 10 points over full-list precision for actors, vulnerabilities and attack vectors.
  - Correlation between hybrid frequency and reference match was 0.30–0.43.
  - The authors conclude that confidence helps prioritise review but cannot replace independent evidence for attribution.
- Mezzi et al. 2025 (arXiv 2503.23175) — [arXiv](https://arxiv.org/html/2503.23175v2):
  - GPT-4o logprob calibration, zero-shot ECE/Brier: campaign 0.25/0.26, APT 0.16/0.15, CVE 0.28/0.32, attack vector 0.13/0.46.
  - Fine-tuning worsened campaign calibration (ECE 0.48) and attack vector (0.27); generation-mode CVE reached ECE 0.91.
  - Repeated runs were fairly consistent for extraction (CI ≤0.02).
  - Conclusion: "LLMs are not calibrated for CTI".
- Qian et al. cite related work they build on: selective prediction (Geifman & El-Yaniv 2017), verbalized confidence (Xiong et al. 2024; Tian et al. 2023), and sample agreement (Wang et al. 2023; Kadavath et al. 2022). They also cite a 2026 hallucination-measurement study for CTI (Song et al. 2026), whose dataset is listed on Mendeley Data. — [PDF](https://arxiv.org/pdf/2610.20417), [Mendeley dataset](https://data.mendeley.com/datasets/z8sfdnch2c)
- Ranked-by-the-Matcher: an LLM judge agrees with human reviewers far more often than lexical, embedding or entailment matchers, which top out at ≤70 % agreement. This supports LLM-as-judge with evidence for *evaluation*; the paper does not test it as an inference filter. — [arXiv 2609.01671](https://arxiv.org/abs/2609.01671)
- Das et al. 2026: a local Qwen3.6-27B judge reached κ 0.803 against human adjudication on STIX graph correctness. — [arXiv 2607.23312](https://arxiv.org/abs/2607.23312)

### Inferences
- CTIParsor should replace or blend verbalized relation confidence with **resample frequency**: N=3–5 sampled calls at T≈0.7 on the local vLLM Qwen, with confidence equal to the fraction of samples that reproduce the triple, then the existing isotonic table (`calibration-isotonic-934.json`) fitted on top. Qian et al. measured ECE dropping from ≈0.84–0.88 to ≈0.17–0.21 with this switch. The cost is 3–5× LLM calls on the relation step only. Cross-model consensus, which CTIParsor already has, is a variant of the same signal and could be turned into a frequency score instead of a binary veto.
- Distractor robustness: CTIParsor could add a regression test that injects one unrelated "X exploited CVE-Y" sentence into gold reports and measures how often the relation is emitted. This is a cheap synthetic test taken directly from Qian et al.
- Hallucination of names that never appear in the source is already handled by CTIParsor's name-in-source filter. The literature suggests the larger residual error is context (background) rather than fabrication, so effort should go into relevance gating rather than more hallucination filters.
- Conformal prediction for CTI extraction: I found no CTI-specific paper. Applying split conformal on the frequency score, with AnnoCTR plus in-house gold as the calibration set, would be novel for CTIParsor.

### Gaps
- I found no CTI paper using conformal prediction or selective prediction with coverage guarantees for *relations*. I also found no relation-level ECE in the literature: Qian et al. and Mezzi et al. measure entities only.
- I did not read the Song et al. 2026 hallucination-measurement paper itself; only its dataset page appeared.

## Q4 — ATT&CK technique classification advances (retrieval, reranking, hierarchy, RL)

### Takeaway
The 2025–2026 state of the art is retrieve-then-select:
- a hybrid BM25 + dense retriever narrows 600+ techniques to a candidate set;
- an LLM reranks or selects, with hierarchy-aware (tactic → technique → sub-technique) candidate restriction;
- training with verifiable set-level rewards (GRPO / RLVR) gives the largest gains for small 8B models;
- evidence-grounded "behaviour primitive" retrieval improves exact-ID F1 on malware reports.

### Cited Findings
- **TechniqueRAG** (Lekssays, Shukla, Sencar, Parvez; Findings of ACL 2025, pp. 20913–20926, DOI 10.18653/v1/2025.findings-acl.1076; arXiv 2505.11988). It uses off-the-shelf retrievers plus an instruction-tuned LLM reranker, fine-tuning only the generator on a few text–technique pairs, and reports SOTA on several security benchmarks. — [ACL Anthology](https://aclanthology.org/2025.findings-acl.1076), [arXiv](https://arxiv.org/html/2505.11988v2)
- **H-TechniqueRAG** (Morbiato, Keller, Nair, Romano; arXiv 2604.14166, March 2026 preprint). Two-stage retrieval (tactics first, then only their techniques), a tactic-aware reranker with technique–tactic co-occurrence priors, and hierarchy-constrained context. Results: +3.8 % F1 over TechniqueRAG, 77.5 % smaller candidate space, 62.4 % lower latency, 60 % fewer LLM calls, on three unnamed CTI datasets. No code link. — [arXiv](https://arxiv.org/abs/2604.14166)
- **TTP-R1 — "Retrieval-Constrained Policy Optimization for Attack Technique Extraction from CTI"** (Zhang, Xu, Xie, Fan; arXiv 2608.06778; KDD 2026 Agent4IR workshop). A hybrid retriever produces candidates; a fine-tuned 8B LLM, trained with retrieval-augmented SFT and then GRPO with a decomposed precision / recall / format reward, selects among them. Results: best average F1 over 4 CTI benchmarks; +7.4 points sub-technique F1 over Claude Sonnet 4.5 with RAG; 28× faster on one GPU. No code link on the abstract page. — [arXiv](https://arxiv.org/abs/2608.06778)
- **MEvince** (She, He, Xie, Liu, Qian, Qin, Cavallaro; arXiv 2611.07486, Nov 2026 preprint). Primitive-guided extraction of behavioural observations linked to source passages, then evidence-aligned retrieval that keeps confusable alternatives and asks the LLM to compare distinguishing behaviours, with validation of evidence references. Adapts through offline agentic audits without weight updates. Data: 610 malware reports referenced by ATT&CK. Results: +17.4 % exact-ID F1 over the strongest of 11 baselines; gold-candidate coverage 31.6 % → 47.9 %. — [arXiv](https://arxiv.org/abs/2611.07486)
- **Minerva** (Alam, Piplai, Cardei, Rastogi, Worth; arXiv 2602.00513 v4, Nov 2026; project page maveryn.github.io/minerva-tmlr, suggesting a TMLR submission, venue unconfirmed). RLVR across several CTI subtasks, using canonical identifiers (ATT&CK IDs, CVE, CWE…) as deterministic verifiers. MinervaRL adds self-training on verified trajectories. Results: +15.8 points mean score over base models and +4.3 over plain GRPO, averaged over 4 backbones and 12 CTI benchmarks. — [arXiv](https://arxiv.org/abs/2602.00513)
- ARBITRA (above): document-level ATT&CK extraction with multi-expert argumentation, precision-oriented and more robust to poisoning and conflicting statements. — [arXiv 2610.39433](https://arxiv.org/abs/2610.39433)
- **"Kitten or Panda?"** (arXiv 2506.10645, 2025): the LLM frequently hallucinated techniques, producing FPs, especially when explicit technique tables were removed. I saw this in search results only and did not read the full text. — [arXiv](https://arxiv.org/pdf/2506.10645)
- University of Twente MSc thesis "RAG-ATT&CK" (Schuurman): RAG beats a plain LLM but not the best existing approach, and reranking is suggested as the next step. This is not peer-reviewed. — [thesis PDF](https://essay.utwente.nl/fileshare/file/106511/Schuurman_MA_EEMCS.pdf)

### Inferences
- CTIParsor's techniques layer (P 0.77, R 0.61) already does embedding matching plus LLM. The literature points to two low-cost upgrades:
  1. Hybrid BM25 + dense retrieval, then an LLM *select-from-candidates* step that includes confusable siblings (sub-techniques of the same parent). This is MEvince / TechniqueRAG style and targets recall without losing precision; MEvince raised candidate coverage by ~16 points.
  2. Tactic-first hierarchical restriction (H-TechniqueRAG), which cuts LLM calls by ~60 %, useful for the local vLLM budget.
- Training an 8B Qwen with GRPO on set-level P/R rewards (TTP-R1, Minerva) is the strongest result for local models: it beats Claude Sonnet 4.5 + RAG on sub-techniques. It needs a labelled TTP corpus (TRAM, AnnoCTR, MITRE procedure examples) and GPU time. It is a medium-term option, and it fits CTIParsor's local-Qwen deployment.
- MEvince's "keep the source passage per observation and validate the evidence reference" is already close to CTIParsor's verbatim-quote verification. The missing piece is the explicit comparison against confusable alternatives.

### Gaps
- None of the 2026 ATT&CK papers on the abstract pages name their benchmarks or give absolute F1 values, so I could not compare their numbers with CTIParsor's 0.68 F1. The full PDFs would be needed.
- I found no code releases for H-TechniqueRAG, TTP-R1, MEvince or ARBITRA on their abstract pages. Minerva has a project page; I did not check whether it hosts code.
- I did not verify Foundation-sec-8B, SecureBERT 2.0 or CyberLLaMA as TTP classifiers in this session.
