# ADR-0116: An observable's role in its citing sentence decides whether it gets an Indicator

**Status:** Accepted
**Date:** 2026-12-06
**Deciders:** maintainer
**Relates to:** ADR-0082 (a held decision waits for an analyst, with its
reason), ADR-0095 (a legitimate observable ships without an Indicator),
ADR-0061 (the mapping ledger), ADR-0028 (evidence is a locatable quote),
issue #958 (part 1: rules; the LLM question with citation is part 2), the
diagnostic [docs/eval/ioc-role-2026-12.md](../eval/ioc-role-2026-12.md)

## Context

An Indicator is a detection: a consumer that loads the bundle alerts on it. A
report does not only cite the attacker's values — it names the victim's mail
server, a public service the malware queries to test its connectivity, a domain
a researcher sinkholed, a link to the analysis it summarises. Stage 2 extracts
every one of them; `pipeline/benign.py` refuses what lists recognise (audit
B 8.1.7, ADR-0095). What was left depended on the words around the mention, and
nothing read them. The in-house diagnostic (2026-12-06, 258 FP IoCs on the
qualified run) shows the dominant causes are figure/table misreads — but the
context slice exists: victim mentions, reference links, sinkholed domains,
abused public services.

## Decision

1. **A role per observable, from its own context, before any Indicator is
   built** (`pipeline/ioc_role.py`, rules only — no model call in this part):
   `malicious` (C2, payload, exfiltration, phishing), `victim`,
   `legitimate_abused`, `neutralized` (sinkholed, seized, taken down),
   `reference`, `undetermined` (reserved for the part-2 LLM question; no rule
   returns it). The role is read in the window around each mention — the line
   of the sentence located in the report text, defang-tolerant, word-bounded —
   under the nearest section title (headings carry a level; an unrecognized
   sub-heading inherits its recognized ancestor). **Every** mention of the
   value is evaluated and the most malicious role wins; a malicious keyword in
   the window beats the softer roles; a negated keyword (« was NOT sinkholed »)
   never fires; victim/« legitimate service » keywords must stand *before* the
   value and its position must be known (« X redirected victims to … » is an
   attacker action). Phrase rules fire on a sub-window bounded by the mention
   (60 chars before, 80 after its end); section rules (IOC first, then
   Victimology, then References — never for a hash, References only for a
   link-like value, Victimology not for a bare file name) fire only when no
   phrase matched.
2. **Order: lists first, then context** — `benign_reason` runs before the role
   rules at Stage 4, the order the state of the art recommends (list filter,
   then model; #958 comment of 2026-11-16).
3. **No rule fires → the default stays `malicious`**, today's behaviour: a
   missed rule costs nothing, a wrongly fired rule would lose a detection.
4. **Consequences in the bundle** (Stage 4):
   - `malicious` (or no rule) → the Indicator is built, as today;
   - any other role → **no Indicator**; the SCO still ships (ADR-0095: the
     analyst wants to see the value), and the ledger says the role and why —
     on the SCO's entry: `no_indicator: "role:<role>"`, `role`, `role_reason`,
     `role_matched`, `role_section`, `role_sentence`; an IoC association naming
     the value is dropped with `reason: "role:<role>"`; a relationship routed
     through the missing Indicator is dropped as `role_observable`. The shape
     is ADR-0095's (`no_indicator: benign`), the visibility ADR-0082's: a
     retention with its reason, reviewable — this is what #673/#674 build on.
     `verify_ioc_coverage` counts these under `held_by_role`, not as missing.
5. **The mention travels with the entity**: Stage 2 keeps the citing sentence
   in the entity's `context` (the one column the job store keeps for every
   row, unlike `evidence_text` which only TTP rows carry), Stage 4 locates it
   in `report_text` (quote first, then the value, defang-tolerant, then
   `evidence_start`). Sentence bounds are computed once per report, so Stage 2
   stays linear (`tests/test_stage2_performance.py`).
6. `IOC_ROLE_FILTER=false` turns the role rules off (default on), mirroring
   `BENIGN_IOC_FILTER`.

## Measures

`docs/eval/ioc-role-2026-12.md`: on the 8 in-house reports of the qualified
run, the Indicator layer goes from P=0.358 / R=0.602 to P=0.360 / R=0.602
(re-measured after the 2026-12-06 review) — 2 false positives held by role,
**0 gold IoC held** (checked case by case: `starter.ps1`, `lapas.live`).
Mentions are searched in the normalised text (defang brackets dropped, every
scheme read as `http`), so defanged occurrences are aggregated with exact ones
and the most malicious role wins — a C2 cited defanged keeps its Indicator
even when another mention reads « sinkholed » (`tests/test_edge_958.py`).
The extraction layer is unchanged (the SCO ships). Unit tests:
`tests/test_ioc_role_issue_958.py` (58 tests: phrases by role, section titles,
whole-word mentions, all-occurrences aggregation, negations, line-clamped
windows, headings, defanged mentions, bundle without Indicator + ledger reason,
coverage, filter off — the reviewer's repros included).

## Consequences

- A bundle loses Indicators it should never have had (a victim's address, a
  sinkholed domain, a reference link); the observables stay visible, with the
  role in the ledger and on the review graph.
- A rule that fires wrongly loses a detection — the reason the rules are
  conservative (keyword proximity, keyword-before-value for victim, no rule →
  malicious). The part-2 LLM question with citation will refine the
  `undetermined` cases.
- New ledger reasons (`role:*`, `role_observable`) are rendered in words on the
  Graph page (`frontend/src/components/graph/provenance.ts`); unread codes
  fall back to the raw string, as always.

## Alternatives rejected

- **Drop the observable too (hold the SCO out of the bundle).** ADR-0095
  rejected it: the report names the value, the analyst reading the bundle wants
  to see it; only the detection is wrong. Issue #958 says the same (« l'observable
  (SCO) est gardé avec son rôle, sans Indicator »).
- **Indicator typed `benign`.** ADR-0095 rejected it: consumers that do not
  read `indicator_types` alert on it.
- **Let the LLM decide the role now.** That is part 2 of #958 (a question with
  citation); part 1 is rules, measured first — the order the diagnostic and the
  state of the art both recommend.
- **Read the role in the whole paragraph.** Measured on the in-house set: a
  600-char window mis-holds gold IoCs (`lapas.live`, `bithill.com`,
  `starter.ps1`); the mention-bounded sub-window holds none.
