# Decisions taken and proofs still open on 2026-12-24 (#1509)

This page continues [follow-ups-2026-12-19.md](follow-ups-2026-12-19.md). It
lists the decisions the maintainer took that day, and the proofs nobody can
produce from the code. "Merged" says that the code is on `main`: it is not a
decision.

## The twelve ADRs left "Proposed"

The maintainer chose on 2026-12-24: **eleven are accepted**, because the code is in
service and each rests on what the last column gives. **0145 stays proposed**. The
column also says what was not measured: accepting does not fill it.

| ADR | Subject | What it rests on, and what is missing |
|---|---|---|
| [0142](../adr/0142-intrusion-set-vs-threat-actor.md) | A group ATT&CK knows ships as `intrusion-set`, any other as `threat-actor` | Merged (#977). The new type gives the object another id. What becomes of a group already exported to OpenCTI as a `threat-actor` was not measured |
| [0143](../adr/0143-opencti-draft-export.md) | Export to an OpenCTI draft | Merged (#1146), checked on a throwaway OpenCTI 7.261215.0. Off unless asked for |
| [0145](../adr/0145-taxii-interop-qualification.md) | Qualification of the TAXII push | Two runs passed on 2026-12-22. Missing: the acceptance itself and a run on a release candidate. The capability stays experimental until both are done |
| [0146](../adr/0146-retain-llm-related-to.md) | A `related-to` nobody decided waits for review | Merged (#1153), measured: [related-to-1153.md](related-to-1153.md) |
| [0148](../adr/0148-administrable-settings-registry.md) | Settings changed from the interface: registry and revisions | Merged (#1447) |
| [0149](../adr/0149-settings-preview-and-write.md) | Their preview and save | Merged (#1448). Builds on 0148 |
| [0150](../adr/0150-settings-history-and-restore.md) | Their history and restore | Merged (#1449). Amends 0149 |
| [0151](../adr/0151-ioc-associations-need-evidence.md) | An IoC association needs a sentence, a row or a title | Merged (#1144). The associations it holds no longer ship before a review |
| [0152](../adr/0152-provider-and-model-choice.md) | Text provider and model chosen from the settings | Merged (#1450). Amends 0148 |
| [0153](../adr/0153-json-schema-default.md) | Answers constrained by a JSON schema by default | Measured on one local server (#955). `ollama`, `lmstudio` and the remote providers are not measured |
| [0154](../adr/0154-relationship-score-and-review.md) | A relationship's score does not decide its review | Measured on recorded bundles (#1364): [relation-review-1364.md](relation-review-1364.md) |
| [0155](../adr/0155-figures-and-ocr-settings.md) | Figures and OCR from the settings | Merged (#1452). Amends 0148 and 0152 |

## Other decisions

| Subject | State |
|---|---|
| Proof of re-reading of each pull request, proposed in #1220 (section 5): a branch rule that requires a review, by a person or by a documented automatic reviewer | **Decided on 2026-12-24: an approval on GitHub becomes mandatory.** Not active yet: it is a setting of the `main` ruleset, and a second account has to exist to approve ([ADR-0078](../adr/0078-repository-security-settings-and-workflow-hardening.md), amendment of 2026-12-24). The pull request template already asks for a result, a decision or an open issue per criterion |
| Automated replay of `funnel-compare` | Postponed. The annotated corpora cannot be redistributed and an LLM's answers vary between servers. The rule for the manual comparison and its exceptions is in [CONTRIBUTING.md](../../CONTRIBUTING.md#closing-an-issue-and-when-to-measure). To reopen when answers of authorised reports can be recorded |
| Screenshots, GIF and an example with an LLM for the [tutorial](../tutorial/first-report.md) (#944, #1420) | **Decided on 2026-12-24: produced**, with `scripts/capture_tutorial.mjs` for the screens and [example-llm.md](../tutorial/example-llm.md) for the run with an LLM |

## Proofs that need someone else

| Proof | State |
|---|---|
| A person from outside follows the tutorial without help (#944) | Not done. Nobody has been asked, so there is no feedback to join |
| `external_install` gate of [1.0-readiness.md](../releases/1.0-readiness.md) | `not_run`, until that feedback exists |

## Settled here

- **#966 in `BUNDLE_AFFECTING`** (the entry its pull request #1075 announced). The change `d7c41a97` (2026-12-12) was
  missing. It is added with the scope `extraction`: it records the positions of
  each entity in Stages 1 to 3, and Stage 3b keeps a name that an extractor
  located. A rebuild does not find the positions a run did not record, so only a
  new run clears it. No other stored bundle becomes stale: whoever predates it
  also predates the later `extraction` entries, which already ask for a new run.
  The entry adds the reason.
- **ADR index**: 0144 and 0145 are listed, and `tests/test_adr_index.py` compares
  each ADR with its row.
- **Stage ids**: `3t` and `3i` are in the four lists, and a test compares them with
  the orchestrator.

## State on 2026-12-27

| Subject | State |
|---|---|
| [ADR-0145](../adr/0145-taxii-interop-qualification.md), qualification of the TAXII push | **The maintainer accepted it on 2026-12-27**, after the live tests passed a second time. The push stays experimental: the run on a release candidate is still missing (#1044) |
| Mandatory approval of a pull request | Still not active: the ruleset of `main` asks for 0 approvals. A second account has to exist first |
| Screenshots, GIF and example with an LLM | Done, in the [tutorial](../tutorial/first-report.md). The README links to it from its first section |
| A person from outside follows the tutorial, and the `external_install` gate | Still not done. This is the only proof of #1509 left, and no change of code can give it |
