- **Gazetteer policy: the trace counts every occurrence (#1637).** In shadow mode it stopped at
  the first occurrence of a name, so the counters of the stage report were too low. In apply
  mode it now also lists the repeated occurrences the policy lets through. A paragraph is read
  once, however often a name is repeated in it.
