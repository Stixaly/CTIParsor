# The status of a claim, from the sentence to the receiving platform (#954)

Does a reader still see that a report denies a link, doubts it, places it in the past or attributes it to someone
else, once the bundle has been reviewed, rebuilt and imported? Checked on 2026-12-27 on `cefd60fe`.
[opencti-ranges-claims-2026-12-27.md](opencti-ranges-claims-2026-12-27.md) checked the import of a bundle that
Stage 4 built directly. This page follows each status through the whole chain, and compares a platform that drops
custom properties with a server that keeps them.

## What was run

`tests/test_assertion_readback_954.py` takes one invented actor and seven malware families, one per status and one
that combines three. Each link goes through the verification of Stage 3d, the database, the API of the review page
and two rebuilds. The model's answers are fixed in the test, so this checks the code, not the reading of a model.

```bash
CTIPARSOR_ASSERTION_BUNDLE=/tmp/claims.json python -m pytest -q tests/test_assertion_readback_954.py
python scripts/opencti_import_bundle.py /tmp/claims.json   # with the pycti venv of TESTING.md
```

The bundle (18 objects, 7 of them relationships) then went to two local test servers: OpenCTI 7.261215.0, imported
twice with the matching `pycti`, and the TAXII 2.1 server medallion, with CTIParsor's own TAXII client.

## Result

| Step | Sentence | Four dimensions | `Claim:` line |
|---|---|---|---|
| Review page (API) | Kept, 7 of 7 | Kept, 7 of 7 | Not shown there: the badge gives the status |
| Bundle rebuilt twice | Kept, 7 of 7 | Kept, 7 of 7 | Right for the 6 qualified links, absent from the plain one, the same after each rebuild |
| medallion (keeps custom properties) | Kept, 7 of 7 | Kept, 7 of 7 | Kept: the 18 objects come back identical |
| OpenCTI (drops custom properties) | Kept, 7 of 7 | **Lost, 7 of 7** | Kept: the 7 descriptions come back identical |

So on this version of OpenCTI the description is the only place that says that the report denies or doubts a link.
A filter, a rule or a playbook that reads the fields alone sees a sure link: all seven keep the confidence they were
sent with, 90.

OpenCTI refused nothing and the second import changed nothing. One check of the import tool fails: this server holds
another identity named "CTIParsor", which the bundle did not bring.

## A true sentence that says nothing of the link

| Answer of the verification | What the code does |
|---|---|
| The quote is not in the report | Held for review |
| The quote is in the report, the link is "probable" or "hypothetical", and the word that says so is not in the quote | Held for review |
| The quote is in the report but says nothing of the link, and the model calls the link verified | **The link ships**, with that quote |

The last row is a limit, and a test records it. The code checks that the sentence exists; that it speaks of the two
names is left to the model. The reader sees the quote in the review page and in the description, which is where the
mismatch can be caught. A plain check that the quote holds both names would also hold the true links stated with a
pronoun or an alias, so it needs a measure before it becomes a rule. How often a real model does this was not
measured here.

## Not covered

- Other versions of OpenCTI, and other platforms.
- A ceiling on the confidence of a denied or doubtful link: that decision is #1047, and waits for the annotated
  measures of #1407.
- The dates of a past link: the test does not run the stage that finds them.
- Whether a model gives the right status on real reports.
