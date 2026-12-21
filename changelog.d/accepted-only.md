- **The "Reviewed only" export is now called "Accepted only".** It also ships what the auto-accept policy
  accepted, and the button says how many elements nobody read. The API identifier `reviewed_only` does not
  change; the downloaded file ends in `_stix_accepted_only.json`.
- **Correcting a row counts as reviewing it.** Changing the type, name, verb, ends or dates of a
  row that was accepted automatically makes the acceptance the analyst's.
- **The evidence label is no longer presented as a reliability level.** Measured on eight reports,
  `observed` relationships were right less often (0.138) than `reported` ones (0.282).
