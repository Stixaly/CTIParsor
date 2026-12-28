# The checks of a relationship, alone and together (#960)

This page fixes how the results are read. It was written before the measure; the results go under it.

## Question

Which wrong relationships does each check stop, and what does it cost in right ones? The checks are 3b (are both names
in the text?), 3d (does a second reading quote the sentence?) and 3e (does a second
extraction of the report find it too?). In the product 3e asks another provider. Here it is the same model, which does
not see the relationship: these figures say nothing about two different models.

## Material

| Set | What it is | What it can say |
|---|---|---|
| Changed relationships | relationships of the annotation, each changed in one way (subject, object, type, direction, denied, only named together) | which kind of error a check sees. The share of wrong ones is made up |
| Judged relationships | 346 relationships of a run, read one by one | what a check changes on real errors |
| Frozen passages | 20 invented passages, 10 causes in two languages, each with one right and one wrong relationship. No passage for a wrong time or a wrong source: the triple is right there | whether a cause is seen at all: one pair is an example, not a rate |

The annotation is version 3. It was prepared by an AI and one person settled the doubtful cases. The passages are
invented, so they can be published.

## Rules fixed before the figures

1. Every arm is read on the same candidates. A candidate that one check could not judge leaves all the arms, and their
   number is given.
2. The reference is 3b alone, because it costs no call.
3. An interval draws the events again, not the relationships. Two reports of one event are drawn together.
4. A check helps when its precision rises over the reference and the interval of the difference excludes 0. The recall
   it loses is always written beside the gain.
5. 3d can keep a relationship and mark it denied or hypothetical. The text does not affirm it, so it is counted as
   marked, not as kept.
6. 3e only lowers a confidence in the product. The arm with 3e shows what a strict use would keep, not what ships.
7. The precision of the changed relationships is never quoted as the precision of the product.
8. A result against a check is published like the others. No threshold and no default changes in this work.

## Commands

```bash
python -m evaluation.verifier_arms_960 run --llm auto --gold <folder> --out changed.md
python -m evaluation.verifier_arms_960 run --llm auto --gold <folder> --readings <file> --out judged.md
python -m evaluation.verifier_arms_960 table changed.json
python -m evaluation.relation_causes_1022 --llm auto --out <folder>
```

The annotation and the readings quote reports, so they are not in the repository.
