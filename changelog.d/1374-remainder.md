- **A file name with spaces is read under a "File name" column heading (#1376).** It was read only in a row that
  starts with "File name". The presentation stability bench now covers this case, and names such as `agent.pdb` that
  are no domain (#1374).
- **A CVE of an impossible year is refused (#1661).** `CVE-0000-1234` or `CVE-9999-9999` no longer gives a
  vulnerability; the Stage 2 report counts it as `impossible_cve_year`. The years kept go from 1999 to the next one.
- **The quote of a very long URL starts with the URL (#1647).** Beyond 300 characters it was taken from its middle.
- **`SPACY_MAX_TEXT_CHARS` is read with its range (#1246).** A value out of range gives a warning and the default.
