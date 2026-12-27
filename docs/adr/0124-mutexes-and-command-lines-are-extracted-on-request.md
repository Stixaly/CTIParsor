# ADR-0124: Mutexes and command lines are extracted on request

**Status:** Accepted (2026-12-16)
**Date:** 2026-12-16
**Deciders:** maintainer
**Relates to:** ADR-0049 (linear regexes), ADR-0061 (mapping ledger), ADR-0066
(STIX ids are OpenCTI's), ADR-0082 (what is uncertain is not shipped), ADR-0116
(an observable's role), ADR-0117 (extraction scope), ADR-0118 (OpenCTI export),
issue #974 (lot 1).

## Context

A mutex name or a command line is often the most useful part of a report for
writing a detection. Stage 4 could map a mutex an analyst typed, but no stage
extracted one, and a command line gave its executable's name and nothing else.

Neither has a shape of its own: a mutex is any string, and the end of a command in a
sentence is not marked. Guessing gives wrong detections.

## Decision

1. **`EXTRACT_HOST_ARTIFACTS`, off by default.** Off, nothing is extracted. A command line
   or a mutex typed by hand, and a row stored while the setting was on, still ships at a
   rebuild: the setting stops extraction only. The run configuration records the value.
2. **A mutex needs its word.** The name follows `mutex`, `mutexes` or `mutant` as a
   whole word, in quotes, as a `Global\` or `Local\` name, as a GUID, or after a label;
   in a table, in the cell after that word. Since 2026-12-27, also after "mutex value",
   "mutex with the name", and the quoted key `"Mutex"` of a configuration. A value of a table
   keeps its row and the header of that table as its sentence.
3. **A command needs a known program and an argument.** The programs are a fixed list
   (PowerShell as `powershell` or `pwsh`, cmd, rundll32, reg, schtasks, certutil, wmic,
   bash, curl), with their
   path if the report gives it. The value is the one of the report text after
   refanging, as for every other observable. It is never run, decoded or completed.
4. **An uncertain end is not guessed.** A command followed by prose, or cut by the
   page layout, is left out and counted in the Stage 2 report.
5. **Limits are said.** A value over 2,048 characters is refused, and a report keeps
   256 mentions; either limit, or a failure of the pass, degrades Stage 2.
6. **A command line is a STIX `process`** with `command_line`, and its Indicator is
   `[process:command_line = '...']`. Its id is the one OpenCTI computes for a process
   without a PID, the command trimmed as JavaScript's `trim()` does (U+FEFF is trimmed,
   U+001C to U+001F are not), so that a second import does not create a duplicate. STIX
   asks for a UUIDv4 there: Stage 5 turns that one error into a warning, only when every
   object of the bundle with that id is such a PID-less process. A second object on the
   id (another command, or a PID) keeps the error. Any other error still refuses the
   bundle.
7. **The API refuses a hand-typed command line for what extraction refuses:** a control,
   bidi, zero-width, format or surrogate character, or a blank other than the space. Tab is
   allowed. The answer is a 400 on create and on edit, before anything is written. Other
   types are unchanged.

## Measure

On 24 reports (eight in-house, 16 of AnnoCTR dev), with the setting on: six command
lines, no mutex, 33 candidates left out as ambiguous and six refused for a character
they may not hold. The gold annotates neither
type, so recall is not measured and no precision is published. That is why the setting
is off by default. On 2026-12-27, 94 reports were read by an AI assistant to count both; the
setting stays off, for the reasons in the page. The method and the counts: [docs/eval/host-artifacts-974.md](../eval/host-artifacts-974.md).

## Options rejected

- **A random id for each process.** Every rebuild would create another object in
  OpenCTI.
- **Cut a command at the first word that looks like prose.** `and`, `in` and `for` are
  also part of real commands.
- **Ask the LLM.** To be judged once these types are annotated.

## Consequences

- A strict STIX validator outside CTIParsor can refuse the `process` id.
- The rules miss commands of other programs, and those whose end is uncertain.
- The new types do not change how Sigma and YARA rules are ranked.
- Not covered: wallets, user agents, scheduled tasks, services, named pipes, JA3/JA4.
