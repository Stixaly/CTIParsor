# From the observable to the Indicator (issue #958)

What becomes of the IoCs that the in-house gold expects, once in the exported bundle: an Indicator, an
observable without an Indicator, or nothing. Measured on 2026-12-27 on archived runs, with no model call.

## Figures

- Set: the eight reports of the in-house gold, all scored, none excluded. Gold: `b056074a6a9e1c42`.
- Bundles: `7f5b92e398a9b067` (1.0 candidate), `72383ccd29304d48` (1.1.0 candidate), `ba65d12c8b6caa8e` (schema
  on). Each is the start of the SHA-256 of the list of the SHA-256 of its files, one per line, in the order of
  the file names. The gold and the bundles are not in the repository.
- Projection: `evaluation.bundle.project`, that is the observables and patterns of the exported bundle, and not
  the entities of the run.

| Measure | 1.0 candidate `qualified-vllm-inhouse-1` | 1.1.0 candidate `inhouse-rel-1.1.0-b60d6d07` | Schema on `schema955-on-r1` |
|---|---:|---:|---:|
| Expected IoCs with an Indicator | 157 / 249 | 150 / 249 | 150 / 249 |
| Expected IoCs in the bundle without an Indicator | 9 / 249 | 9 / 249 | 9 / 249 |
| Expected IoCs missing from the bundle | 83 / 249 | 90 / 249 | 90 / 249 |
| Benign observables in the bundle | 8 / 15 | 8 / 15 | 8 / 15 |
| Benign observables with an Indicator | 0 / 15 | 0 / 15 | 0 / 15 |
| Right links among those proposed for an expected IoC | 42 / 98 | 49 / 113 | 51 / 112 |
| IoCs with an expected link, left without any link to an object of the gold | 34 / 76 | 19 / 76 | 21 / 76 |

These are three single runs of different versions: the gap between two columns is not a measured effect.

## What it shows

- **Loss before the bundle dominates.** 90 of the 99 expected IoCs without an Indicator in the 1.1.0 candidate
  are not in the bundle at all. That is the extraction (#1365), not the role nor the filter.
- **The filter holds back five expected IoCs.** The ledger of the last two runs gives `benign`, for five private
  or shared addresses that the report uses as attacker addresses. The other four are CVEs, which leave as a
  Vulnerability: no Indicator is expected for them.
- **No role rule holds back an expected IoC** in the last two runs; the first has no ledger, so its reasons are
  unknown. No benign observable of the gold is promoted in any of the three, but the gold has only 15 of them:
  this says little about reports with many.
- **The links are the weak point after extraction** (#1144): fewer than half of the links proposed for an
  expected IoC are in the gold. The gold is known to miss relations (#933), so part of the rest may be true.

A link counts whatever its verb and direction. It joins an expected IoC to an object that the gold names, in a
relation that the report states. A link to an object outside the gold is not among the 98, 113 and 112 proposed:
an IoC that has only such links counts as left without any.

## Why two totals, 201 and 249

[ioc-role-2026-12.md](ioc-role-2026-12.md) gives 121 TP + 80 FN = 201 Indicators expected for the 1.0 candidate.
[ioc-fp-causes-958.md](ioc-fp-causes-958.md) gives 157 + 92 = 249, on the same run and the same gold.

| | First page | Second page |
|---|---:|---:|
| Source | `bundle_indicated`, the list in the run record | Projection of the exported bundle |
| Expected | 201 | 249 |
| Left out | 41 hashes, 4 CVEs, 3 registry keys | None |
| True positives | 121 | 157 |

The list in the run record names a file by its name and never by its hash. The 36 more true positives are all
hashes: 9 MD5, 12 SHA-1, 15 SHA-256. On the other types both pages count the same 121. The second page is the one
to compare a later run with, by `python -m evaluation.ioc_promotion_958`.

## The strata of the audit and the existing roles

| Stratum | Role | Indicator |
|---|---|---|
| Victim | `victim` | No |
| Reference | `reference` | No |
| Legitimate service abused | `legitimate_abused` | No |
| Neutralized | `neutralized` | No |
| Undetermined | `undetermined` | No |
| Malicious use, compromised host | `malicious`, or no rule | Yes |
| Example, contact address, research observatory | No rule | **Yes** |

Without an Indicator, the ledger keeps the role, the rule and the passage, which the review card shows. The last
row is a limit **accepted for 1.2**: these values get an Indicator, unless a list, a section title or another rule holds
them back. The annotated reports have no value of these three strata marked as such, so a rule for them could not be
measured, and a wrong one would hide a real detection. The analyst rejects such a value in the review. `tests/test_issue_958_promotion.py` fixes one sentence per stratum.

## Not measured

- **Exactness of a role**, by this program: the gold has no role per occurrence. It is measured apart, on provisional
  annotations decided by an AI: 145 of 183, in [annotated-fields-2026-12.md](annotated-fields-2026-12.md).
- **Transitions between two versions**: #1400.
