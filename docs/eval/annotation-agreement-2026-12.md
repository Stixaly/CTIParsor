# Two annotators on three reports: how far apart are they? (2026-12-27)

Issue #933 asks for a second annotation of at least three reports by a second **person**. No second person is available, so
the maintainer accepted, as a provisional measure, a second annotation made by an AI. **This is a `human/ai` agreement. It is
not the agreement between two people that #933 asks for, and does not replace it.**

## Result

F1 of one annotation against the other, on exact values, with `python -m evaluation agreement`:

| Layer | `cert-ua` | `industroyer2-eset-2022` | `shinyhunters-gcb-2026` | The three together | Both / first only / second only |
|---|---:|---:|---:|---:|---|
| IoCs | 0.889 | 1.000 | 0.977 | **0.933** | 83 / 7 / 5 |
| Named entities | 0.952 | 0.903 | 0.750 | **0.882** | 30 / 7 / 1 |
| Techniques | 0.696 | 0.769 | 0.800 | **0.763** | 37 / 5 / 18 |
| Relationships | 0.730 | 0.486 | 0.636 | **0.639** | 39 / 24 / 20 |

The last two columns add up the items of the three reports. Three reports are three observations: no interval is given.

**What it means for the scores of the pipeline.** On relationships, two careful readings of the same text agree on less than
two items out of three. Part of what the in-house score counts as a wrong relationship is a choice the guide leaves open.
This does not turn the figures into a ceiling: the pair says how much the annotation varies, not how good a system can be.

## Who annotated what

- **First**: the in-house gold of 2026-11-07. An AI annotated, a Claude model read it again against the source, and the
  maintainer ruled on the disputed points. The command calls it `human` from its `annotator` field.
- **Second**: a Claude Sonnet model, one separate agent per report, on 2026-12-27. It read the original PDF and version 2
  of the [guide](annotation-guide.md), and was forbidden to open the gold, the runs and the evaluation pages. Each one
  reported that it had opened none of them.

Three limits follow:

- The two annotations are **not independent**: a Claude model had a hand in both. The agreement may look better than the one
  between two people.
- The first gold follows version 1 of the guide, the second version 2. The definitions of the four layers did not change;
  observables and assertions were added.
- Each agent had the index of the project's working notes in its context without asking for it. It names the evaluation set.
  The agents saw no answer about their report in it. That is their word, not a check.

The three reports were picked before any annotation was compared: short enough to be read whole, and from three publishers.

## Where they differ

Read item by item from the two files. No gold was changed.

| Cause | Layer | Example |
|---|---|---|
| **Who is the subject of `uses`**: the group, or its script | Relationships | The first writes that the group uses `sshpass`, the second that the group's script does |
| **`drops` or `related-to`** for a loader and its payload | Relationships | Three loaders of one wiper: `related-to` for the first, `drops` for the second |
| **How far `indicates` goes** | Relationships | The first links the hash and the file name to the malware, the second only the hash |
| **Is a system utility a tool?** | Entities, relationships | `ssh`, `pv`, `ifconfig` and `rundll32` are tools for the first only; `shred` and `dd` have relationships in the second only |
| **How deep to go into techniques** | Techniques | The second adds 18 the first does not have: discovery, cleaning of logs, industrial techniques, and a finer level for some |
| **Reading a small figure** | IoCs | `40 115.exe` for the first, `40_115.exe` for the second. The figure shows a space, and the text of the report has a similar name with an underscore: undecided |

**One of these had already been settled.** On 2026-11-07 the maintainer ruled that a system utility the attacker uses is a
tool. The ruling was applied to the gold and never written in the guide, so the second annotator could not follow it. The
general rulings of that day are now in [section 9 of the guide](annotation-guide.md#9-rulings). They change no
gold: it already follows them.

The subject of `uses`, `drops` against `related-to`, the reach of `indicates` and the depth of the techniques are still
open.

## Left to do for #933

- A person who annotates without seeing the gold. The files of the second annotation do not serve for that.
- Rulings on the four open differences above, then the rules they give in the guide, with a new version number.

The gold and the second annotation are not in the repository, because the reports cannot be redistributed. To reproduce,
where they exist:

```bash
python -m evaluation agreement data/eval/inhouse/<report>/gold.json data/eval/inhouse-second/<report>/gold.json
```
