- **The in-house score counts victims and detection rules apart (#1022).** The
  annotation holds one of these links, and the score took the others as errors. From a
  bundle, `inhouse-score` adds `relations.covered`, without them, and the number set
  aside. It is now the main score of the relationships. `relations.stated` does not
  change, and `inhouse-compare` compares both and shows the number set aside.
