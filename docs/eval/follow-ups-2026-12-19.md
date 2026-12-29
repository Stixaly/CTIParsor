# Follow-ups of issue #1220 — dated 2026-12-19

Tracking document, not a fix. Issue #1220 lists promises (measurements,
features) whose follow-up was never opened. Each line below states what is
**verifiable in the code on `origin/main` (`1ad0a955`) today** and what
remains to do. Nothing here is claimed without a code or published-eval
reference. The ADR statuses of #1220's section 1 were settled separately on
2026-12-19 (the 11 ADRs are now `Accepted`, see `docs/adr/README.md`).

## 1. Promised measurements (`needs-eval`)

### #1006 (PR #1033) — IoC before/after on the in-house set; effect of the LIKE pattern in OpenCTI

- **In code on main:** the fix is merged (`923bba98`, PR #1033): a
  scheme-less domain+path keeps its path — Stage 4 patterns it with `LIKE`
  over `url:value` (`pipeline/stage4_stix_mapping.py:2977+`) and the written
  form is kept in `x_ctiparsor_written` (`:3302`). The doc commit `13721ff1`
  records that `%` and `_` stay wildcards (STIX 2.1 has no LIKE escape).
- **Remains:** no `docs/eval/` document cites #1006: the IoC
  before/after measurement on the in-house set after #1033 is **not
  published**, and the effect of the `LIKE` pattern on a real OpenCTI import
  is **not measured**.

### #666 (PR #1035) — in-house eval re-run after Stage 4b edges became opt-in

- **In code on main:** ADR-0106 is delivered and merged (PR #1035):
  `"reference": false` by default in `pipeline/stage4b_graph_completion.py:52,116`;
  the reference run of 2026-12-13 (gold v2,
  [inhouse-bundle-2026-12-13.md](inhouse-bundle-2026-12-13.md),
  [relation-fp-taxonomy-2026-12-13.md](relation-fp-taxonomy-2026-12-13.md))
  exists.
- **Remains:** no published before/after comparison isolating the effect of
  the 4b opt-in on the in-house bundle score — the 2026-12-13 reference
  describes the historical `attack-reference` FPs, it does not re-measure
  with the edges off.

### #967 (PR #1036) — funnel re-run on the real sets, in CI

- **In code on main:** the commands exist (`python -m evaluation funnel` and
  `funnel-compare`, `evaluation/__main__.py:7-8`) and funnel reports are
  published (`docs/eval/funnel.md`, `funnel-baseline-dev.md`,
  `funnel-inhouse-bundle-0.6.0.md`).
- **Remains:** no CI job runs the funnel on the real sets — no
  `.github/workflows/` file mentions `funnel` (checked on `1ad0a955`).

### #934 (PR #1159) — `stated` relations stay ≥ 0.90 while the 90–100 slice has precision 0.35

- **In code on main:** the reliability curves are published
  ([confidence-calibration-2026-12-17.md](confidence-calibration-2026-12-17.md)),
  the `python -m evaluation calibration` command exists
  (`evaluation/__main__.py:1912`), and ADR-0134 is Accepted with per-mode
  caps and AnnoCTR-learned tables.
- **Remains:** the relations layer is **not** corrected by that work: in the
  published table, `relations | stated | 90-100` = 271 found / 86 correct /
  precision **0.317**, and the relations ECE is **0.7116 before = after** the
  correction (entities and techniques improved; relations did not). The real
  problem — auto-accept at 0.90 letting miscalibrated `stated` relations
  through — is still open.

### #970 items 2 and 4 (PR #992) — batch association without a blind cap; before/after measurement

- **In code on main:** item 2 is partially delivered: `_sample_iocs_by_type`
  (round-robin across types) replaced the alphabetical sort in
  `pipeline/stage3_llm.py:2330-2345`. The cap `_IOC_CAP = 30` remains, and no
  batched association calls were added.
- **Remains:** item 2's "no blind cap" part (several batched association
  calls for chunks over the cap) and item 4's before/after measurement on the
  in-house set are **not** delivered/published.

### #975 (PR #1129, #1190) — per-property measurement (lots 2+)

- **In code on main:** lot 1 (aliases, ADR-0132) is delivered and measured
  ([object-aliases-975.md](object-aliases-975.md)). Lot 2 (ADR-0139) is
  delivered deterministically: lexicon in `pipeline/object_properties.py`,
  per-property kill switch `OBJECT_PROPERTY_<NAME>=false`, and
  `precision_report` in code.
- **Remains:** the per-property precision measurement needs the annotated
  sample, which is #933 (**open** — the gold does not annotate these
  properties). Until #933 lands, the only executable measurement is the
  inline annotated sample of `tests/test_issue_975.py`. Not measured.

### #670 (PR #1134) — "12/12 → 6/12" obtained with a scripted `llm_fn`, not a real LLM

- **In code on main:** `evaluation/negative_cases.py` exists but runs with a
  **scripted** `llm_fn` reproducing the historical failure (lines 46, 367,
  429, 540: "llm_fn scénarisé reproduisant la panne").
- **Remains:** re-run the negative-case bench with a real LLM (`--llm auto`
  path) and publish the numbers; today's 12/12 → 6/12 are a simulation, not
  a measurement.
- **Done on 2026-12-29:** three passes with a real model do not find that gain
  ([relation-checks-960.md](relation-checks-960.md)).

### #935 / #981 (PR #1178) — parent fallback lowers parent F1 by −0.017; #981's variants not tried

- **In code on main:** the diagnostic and measurements are published
  ([ttp-exact-id-935-981.md](ttp-exact-id-935-981.md)): `TTP_PARENT_FALLBACK`
  measured — exact F1 **+0.1442** (paired IC 95% [+0.078, +0.214]), parent F1
  **−0.0173** with an interval **including 0** (not significant; on identical
  selections the parent level is unchanged). The variant is retained but
  **off by default** (`stage3f_ttp_select.py:42,116`,
  `env_bool("TTP_PARENT_FALLBACK", default=...)`). The
  `TTP_DEFINITION_CHARS` variant was measured and not retained (no
  indiscernible sibling pair at 180 chars).
- **Remains:** #981's "candidates dropped without a trace": only the counter
  `ttp_selection_candidates_not_offered` exists
  (`stage3f_ttp_select.py:519`) — no per-candidate review/trace; the other
  #981 presentation variants were not all tried.

## 2. Announced features, not delivered, no open issue

### #958 item 3 (PR #1058) — `kill_chain_phases` on malicious Indicators; part 2 (LLM) of #958 not done

- **In code on main:** delivered by ADR-0139's deterministic path:
  `pipeline/object_properties.py:545-553` sets `kill_chain_phases` when a
  mention sentence names an ATT&CK phase, cited; `indicator_types` comes from
  the observable's role (#958). The LLM part is **not wired**:
  `object_property_infer` is a parameter of `build_stix_bundle`
  (`pipeline/stage4_stix_mapping.py:852`) but `pipeline/orchestrator.py`
  never passes it.
- **Remains:** inject the production inferer (or declare the deterministic
  path the shipped behaviour).

### #960 (PR #1072) — the 3f barrier missing from `verifier-bench`, `docs/eval` and `--llm auto`

- **In code on main:** the bench exists (`evaluation/verifier_bench.py`,
  [verifier-bench-2026-12-13.md](verifier-bench-2026-12-13.md)) but
  `BARRIERES = ("3b", "3d", "3e")` (`verifier_bench.py:57`) — **3f is not
  measured**; `--llm auto` exists (`evaluation/__main__.py:1665`) and measures
  3d/3e only.
- **Remains:** add the 3f (TTP citation) barrier to the bench, the published
  doc and the `--llm auto` path.

### #951 step 3b (PR #1188) — 3d verification accounting for coreference, not implemented

- **In code on main:** `pipeline/coref.py` exists (document-level coreference
  resolution, #951; `coref_enabled()`), but `pipeline/stage3d_verify.py` has
  **no reference to coref** — 3d still requires both endpoint names in the
  quote, so a quote saying "the group" cannot verify. Not implemented.
- **Remains:** make 3d resolve `coref_chain` before demanding the name in the
  citation.

### #975 / ADR-0139 (PR #1190) — `object_property_infer` wired nowhere; per-value editing deferred to #1040 (closed)

- **In code on main:** as above, `object_property_infer` is accepted by
  `build_stix_bundle` (`stage4_stix_mapping.py:852,2750`) and never injected
  by the orchestrator. Per-value persisted editing still needs a write on
  the entity row API (`api/routes/entities.py`) — ADR-0139 point 8 records it
  as open; #1040 is closed, so the follow-up has no issue.
- **Remains:** wire the inferer or drop the parameter; open an issue for
  per-value editing.

### #969 items 4-5 (PR #992) — UI link to the passage; re-run Stage 3 on failed passages only

- **In code on main:** rerun is a whole child job
  (`api/routes/rerun.py: rerun_job`, #690 pattern) — there is no endpoint to
  re-run Stage 3 on the failed chunks only. In the UI, `Review.tsx` shows
  `evidence_text` but has **no link/jump to the passage** in the source
  document.
- **Remains:** both items were deferred to #690, which is closed and
  off-topic; they remain open here.

### #966 (PR #1075) — the announced `BUNDLE_AFFECTING` entry is not on main

- **In code on main:** no entry mentions #966 in
  `pipeline/bundle_revisions.py` (`BUNDLE_AFFECTING`, checked on `1ad0a955`).
- **Remains:** add the entry (or record why the change does not affect the
  bundle output) — the register is shared, edited by its owner.

### #976 point 5 (PR #1034) — parent / `subtechnique-of` decision not taken

- **In code on main:** the parent-fallback decision **was** taken and
  measured under #935 (`TTP_PARENT_FALLBACK`, off by default,
  `stage3f_ttp_select.py:42,116`); no `subtechnique-of` relationship is
  emitted anywhere in `pipeline/` (no occurrence of `subtechnique-of`);
  `docs/stix-output.md:254` only notes the #976 review.
- **Remains:** decide and, if adopted, implement the `subtechnique-of` edge
  emission.

### #1142 (PR #1181, #1191) — preview vs real import comparison on a live OpenCTI not done

- **In code on main:** the preview is delivered and tested against local test
  servers (`tests/test_opencti_preview_issue_1142.py`); ADR-0136 itself records
  "Not verified on a live instance".
- **Done 2026-12-24:** the comparison between the preview and the real import on
  a live OpenCTI ([results](opencti-preview-1142.md)). It was **not done** on
  2026-12-19; #937 (open) only covers the scheduled
  requalification, partially.

### ADR-0090 lot 7 (PR #206–#208) — A4 control (upsert and trust rule) on a real OpenCTI; `STIX_ENRICHMENT_ENABLED` activation

- **In code on main:** A4 was executed on 2026-10-25 on the pinned throwaway
  Docker OpenCTI **7.260930.0** — 12/12 expectations (ADR-0090, "Lot 7",
  acceptance table A4); A6 states that **no live OpenCTI or MISP export** was
  used (repository fixtures only). `STIX_ENRICHMENT_ENABLED=true` is on by
  default on main (`.env.example:461` uncommented;
  `contract/config.json` records `{"set": true, "values": ["true"]}`).
- **Remains:** the A4-type control against OpenCTI versions other than the
  pinned throwaway one is #937's scope (open).

## 3. Method

Every "in code on main" statement above was checked with `git grep` /
`git show` against `origin/main` at `1ad0a955` on 2026-12-19 (worktree
`CTIParsor-wt/1220`). Open PR branches (`fix/1187-export-requires-validated`,
`fix/1194-worker-assertion-json`) are named as such and are **not** counted as
delivered on main. Sections 4 and 5 of issue #1220 (robustness limits, process)
are out of this document's scope; each of their lines can become its own issue
when taken.
