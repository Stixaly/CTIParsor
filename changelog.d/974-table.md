- **A mutex or a command line found in a table keeps the header of the table and its whole row (#974).** The same value in
  two tables keeps both. Only with `EXTRACT_HOST_ARTIFACTS`, still off by default.
- **More mutex names are read (#974):** after "mutex value" or "with the name", under the quoted key `"Mutex"` of a
  configuration, and at the end of a line that closes with a no-break space. A longer key such as `'Use a mutex'` no
  longer gives a false name.
