# Bundle consistency: first measure (#963)

Date: 2026-12-27. The [consistency checks](../stix-output.md#bundle-consistency-checks-963) ran on two sets of bundles:

- **In-house set:** its 8 reports, extracted on 2026-12-27 with the local model.
- **Real reports:** 7 extractions kept in the project's measurement database, whose bundles were built again on 2026-12-27 with the
  code of this change. Two of them come from the same report.

| Rule | In-house, 8 bundles | Real reports, 7 bundles |
|---|---|---|
| L01 missing reference | 0 | 0 |
| L02 same name twice in one type | 0 | 2 |
| L03 same name in two types | 18 | 9 |
| L04 verb weakened by Stage 4 | not evaluated | 22 |
| L05 duplicate or opposite relationship | 1 | 0 |
| L06 isolated object or Indicator without its observable | 561 | 436 |
| L07 dates out of order | 0 | 0 |
| L08 relationship without evidence or origin | not evaluated | 0 |

L04 and L08 read the mapping ledger, which the in-house archives do not hold.

## What it shows

- **No bundle is broken:** no missing reference and no impossible date in the 15 bundles.
- **L06 is most of the count.** It lists objects without a relationship, mostly observables a report only quotes. It measures how
  connected a bundle is, not its errors.
- **L03 is the one to look at.** In the real reports, some names are both a threat actor and a malware. One of the two is
  often wrong, and only an analyst can say which.

## Severity: decision

The checks keep two levels, `warning` and `info`, and **none blocks a bundle**. L01 aside, a finding can be right: a report may
well give one name to an actor and to its malware. Stage 5 remains the only check that refuses a bundle. To be confirmed by
the maintainer.

## Limits

- The sets are small, and the counts depend on the length of a report. They serve to compare two versions on the same
  reports, not to judge one bundle.
- Nobody read the findings one by one: the measure counts them and does not say how many are right.

To follow them on an installation, read `ctiparsor_bundle_lint_findings` in [`/metrics`](../operations.md).
