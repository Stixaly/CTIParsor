- **An analysis records the version of its data** (#1467): the ATT&CK release and the revision
  of each public detection corpus, with the number of its rules in the store. It is in the run
  configuration the API shows (`run_config.data_versions`). What cannot be read is `unknown`,
  and private corpora are counted without being named.
