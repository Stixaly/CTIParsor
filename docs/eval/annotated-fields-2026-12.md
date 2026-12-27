# Roles, commands and properties, measured on provisional annotations (#958, #974, #975)

Three rules of the pipeline had no published precision, because the in-house gold did not say the role of an
observable, nor the commands of a report, nor the properties of its objects. They are annotated now, **provisionally**.

**No default changes.** The measure supports the current ones: commands, mutexes and properties stay off.

## Who annotated

An AI proposed and decided the values of the eight in-house reports. The maintainer then read a sample of 78
decisions, half of them doubtful ones, over all the fields: they agreed with the AI on 39 of 39 sure decisions and
31 of 39 doubtful ones. The values they corrected are used. In the tables below, a person read 36 of the values.

**This is not a gold standard.** The sample is small, one person read it, and they saw the AI's answer before giving
theirs, which favours agreement. A difference of a few points here means nothing.

## Run

- 2026-12-27, the eight in-house reports, no model called, no figure read.
- `python -m evaluation.annotated_fields ANNOTATIONS`. The annotations stay on the machine: they quote the reports.
- Each rule runs alone on the text of the report. The properties are read on the entities of the gold, so that a wrong
  entity does not count as a wrong property.

## Role of an observable (#958)

183 annotated IoCs are in the text. 62 others are not in it, and no rule can see them.

| | Count |
|---|--:|
| Role of the rules is the annotated one | 145 / 183 |
| IoCs annotated as something else than malicious | 39 |
| of these, withheld from the Indicators by a role rule | 1 |
| of these, on a list of legitimate values | 5 |
| Malicious IoCs withheld by a role rule | 0 / 144 |

**The rules do no harm and almost no good.** 145 of 183 is close to what "always malicious" gives (144). The 38 missed
are 24 undetermined, 8 legitimate services abused and 6 of the victim. Most of the undetermined ones are the machines and
addresses of a single network, in one report. No sentence gives their role, which the rules look for: more phrases in
the rules will not find these.

## Commands and mutexes (#974)

| Type | Annotated | Kept | Precision | Recall |
|---|--:|--:|--:|--:|
| `command_line` | 46 | 4 | 3/4 | 3/46 |
| `mutex` | 0 | 0 | — | — |

The fourth command kept is the inner part of a longer one. **The recall is the problem**: programs out of the list,
commands cut by a line break, and options given in prose are not read. Some annotated entries are only
fragments of a command, which the extractor leaves out on purpose.

The reports hold no mutex: the reading published in [host-artifacts-974.md](host-artifacts-974.md) remains the only one.

## Properties of the objects (#975)

The deterministic lexicon only: the question to the model is not measured. A property is on by default from a precision
of 0.80 (ADR-0139).

| Property | Right | Wrong | Missing | Precision | Recall |
|---|--:|--:|--:|--:|--:|
| `malware_types` | 47 | 16 | 19 | 0.75 | 0.71 |
| `is_family` | 6 | 9 | 4 | 0.40 | 0.60 |
| `tool_types` | 1 | 7 | 21 | 0.12 | 0.05 |
| `primary_motivation` | 0 | 1 | 2 | 0/1 | 0/2 |

**None reaches 0.80, so none is turned on.** `malware_types` is the only one close to it. What goes wrong, by reading:

- the sentence names several objects, and the lexicon gives the type of one to all of them;
- "sample" and "variant" near a name give `is_family: false` for a family;
- "scan" near any tool gives `vulnerability-scanning`, even to a storage service or a browser;
- nothing is read in the Ukrainian report.

## Limits

- 47 of the 66 annotated malware types come from one report, whose annex describes each malware in one sentence. There
  the precision is 44/54. On the seven other reports together it is 3/9, for 19 annotated values.
- The other properties (`capabilities`, `aliases`, languages, architectures) are not annotated, so not measured.
- A property that the annotator overlooked counts as wrong.
- Decisions of default need values read by two people (#933).
