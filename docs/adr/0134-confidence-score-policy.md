# ADR-0134 — The score policy of the bundle's confidence: what a confidence means, and the cap by production mode

**Status:** Accepted (implemented 2026-12-17)
**Date:** 2026-12-17
**Relates to:** [ADR-0051](0051-calibrated-ner-thresholds.md) (calibrates only the NER discard cutoffs),
[ADR-0060](0060-evaluation-protocol.md) (the evaluation protocol the measurement follows),
[ADR-0094](0094-what-1-0-promises.md) (no precision threshold is promised),
[pipeline/calibration.py](../../pipeline/calibration.py), [evaluation/calibration.py](../../evaluation/calibration.py),
[pipeline/decisions.py](../../pipeline/decisions.py) (`AUTO_ACCEPT_LEVEL`), the measurement page
[docs/eval/confidence-calibration-2026-12-17.md](../../docs/eval/confidence-calibration-2026-12-17.md)

## Context

Every relationship of the exported bundle carries a `confidence` (0-100), and the review UI auto-accepts
entities at or above `AUTO_ACCEPT_LEVEL` (0.90); OpenCTI uses a confidence to decide whether an import
rewrites an existing object. Issue #934 found that nothing calibrated that score except the NER cutoffs
(ADR-0051): on the in-house jeu the 90-100 tranche of relations had a precision of 0.347
([docs/eval/relation-false-positives-2026-11.md](../../docs/eval/relation-false-positives-2026-11.md)),
and no reliability curve was published.

## Measurement (ADR-0060 protocol, no extraction relaunched)

`python -m evaluation calibration --name <run> | --inhouse <run>` (new command, `evaluation/calibration.py`)
reads an existing run — the per-document records, and for in-house runs the exported bundles, the only
place a relationship's confidence is recorded — labels each item against the gold, and prints the
precision per confidence tranche, per layer and per production source, with denominators, plus the ECE
and the auto-accept count at 0.90. Published with denominators in
[docs/eval/confidence-calibration-2026-12-17.md](../../docs/eval/confidence-calibration-2026-12-17.md):

- AnnoCTR dev (`nerswap-e2e-cand`, 16 reports) and train (`ner-train-raw-1ef9638`, 70 reports): entities
  and techniques; relations carry no confidence in an AnnoCTR run record, and AnnoCTR annotates no IoC
  layer — both stated on the page, not guessed.
- In-house jeu with bundles (`qualified-vllm-inhouse-1`, 8 reports; `inhouse-bundle-candidate`, the run of
  the 0.347 figure): all layers including relations.
- Headline figures: the 90-100 relation tranche is 0.347 (268 found, 93 correct) on the 2026-11 candidate
  run and 0.317 (271/86) on the qualified run, made almost entirely of `stated` relations scored 0.9-1.0 by
  the LLM; inferred edges are far below (attack-reference 0.006, transitive ~0, co-mention 0.0). ECE:
  relations 0.69-0.71, malware/threat_actor 0.53-0.56; only the IoC layer is calibrated (ECE 0.02, precision
  0.98 at confidence 1.0). The auto-accept tier at 0.90 measures 0.57 precision on dev, 0.48 on train,
  0.65-0.68 on the in-house jeu — never 0.90.

> **Corrected 2026-12-26 (#1580, #1581).** The tool counted every IoC that is not in the gold, and every
> repeat of an entity already found, as correct. The IoC layer is **not** calibrated: its precision at
> confidence 1.0 is 0.40 (169/427) and 0.50 (160/320), not 0.98. The auto-accept tier at 0.90 measures 0.53
> on dev, 0.45 on train and 0.40-0.45 on the in-house jeu, and the isotonic tables of decision 3 lower it
> (0.401 to 0.365) instead of raising it. The relation figures do not change, so the decision stands: the
> caps act on relations, and the tables are still not wired in. Corrected tables are in the eval page.

## Decision

1. **A confidence is the producer's score, not a calibrated probability.** It is documented as such in
   `docs/stix-output.md`. No precision threshold is attached to any score or tranche (ADR-0094).
2. **Cap by production mode (implemented).** An edge the report does not state in one quoted sentence is
   an inference of the pipeline; it never carries a score at or above `AUTO_ACCEPT_LEVEL`. The ceilings are
   the policy constants of `pipeline.calibration.MODE_CONFIDENCE_CAP` (0.89 for `attack-reference`,
   `transitive`, `long-distance`, `policy_pin`, `co_mention_targets`, `indicator_association`,
   `rule_title`, `product`), applied where the confidence is written: Stage 4b's inferred edges
   (`_make_inferred_rel`) and Stage 4's detection-rule-title edges. They are chosen a priori, learned from
   no measurement set, so measuring them on any jeu is fair. `cap_confidence` leaves stated links
   (`stated`/`extracted`) and plumbing (`based-on`) uncapped, and **fails closed** on any other mode —
including an unknown rule label with no cap entry, capped at `DEFAULT_CONFIDENCE_CAP`, so a new
producer can never ship a score at the auto-accept tier by omission (security review of #934).
3. **Isotonic tables are learned on AnnoCTR train/dev only, never on the measurement jeu.** The tables
   (`fit_score_tables` per layer and source) were fitted on `ner-train-raw-1ef9638` + `nerswap-e2e-cand`
   (2 260 items) and measured on the disjoint in-house run: applying them (plus the caps) to the recorded
   scores moves the auto-accept tier from 939/640 (precision 0.682) to 706/513 (0.727), and lowers the
   ECE of malware 0.557→0.114, threat_actor 0.536→0.163, techniques 0.320→0.150. They are published as a
   measurement in the eval page, **not wired into the runtime**: no runtime table exists, and learning one
   on the measurement jeu would be circular.
4. **Measured effect of the adopted correction (the caps).** Relations 90-100: 268/93 (0.347) → 265/93
   (0.351) on `inhouse-bundle-candidate`, 274/86 (0.314) → 271/86 (0.317) on `qualified-vllm-inhouse-1` —
   the three `rule_title` edges leave the 0.90 tier (they were all incorrect); auto-accept tier 826/540
   (0.654) → 823/540 (0.656). The `stated` LLM relations keep the model's own score: remapping them would
   require a table learned on the measurement jeu (relations have no confidence on AnnoCTR), which is
   refused.
5. **The table is reproducible from a run**: `python -m evaluation calibration` (registered subcommand in
   `evaluation/__main__.py`, implementation in the new `evaluation/calibration.py`), writing
   `data/eval/calibration-<run>.json` and optionally a Markdown page.

## Consequences

- No inferred edge reaches the 0.90 tier in the bundle — Stage 4b and rule-title edges are capped at 0.89,
  policy pins and co-mention products ship no confidence, indicator associations ship 0.8 (the `based-on`
  plumbing edge keeps its fixed 0.90 and is not a claim) — so neither the review UI's auto-accept nor an
  OpenCTI rewrite decision treats an inferred edge as near-certain.
- The stated LLM relations remain over-confident (measured 0.32 in the 90-100 tranche on the in-house jeu):
  this is now documented rather than hidden; fixing it needs relation confidences on AnnoCTR or a runtime
  calibration table, both out of this ADR's scope.
- Entity scores (gazetteer 0.92, IoC 1.0, NER model scores) are unchanged; the published curves show which
  sources are calibrated (IoC) and which are not (CyNER/spaCy/gazetteer on named entities), which the review
  UI can read as "a score to sort by", never as "a probability".

## Amendment (2026-12-27, #934)

[A later study](../eval/selective-export-934.md) fitted Platt, isotonic and logistic estimators on relationships, and
applied each one to events it had never seen. On the current code none is shown to sort the relationships better than the
shipped score, and an aim of 90 % exports next to nothing. The decision stands: no fitted table in the runtime, and no
precision attached to a score. The study read another run than the ones above, and it adds a caution to two of their
figures, both measured against an annotation that leaves out whole kinds of relationships:

- The precision of the 90-100 tranche. In that later run the annotation gives 0.41, and two AI models who read the
  reports give 0.80 (166 of 207).
- The titles of detection rules, none of them right by the annotation. In that later run 28 of 34 are right for a reader.
  Their cap at 0.89 stays, because the reason for it is the way they are produced, not that measure.
