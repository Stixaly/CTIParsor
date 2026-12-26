- **Air-gap install: restoring a volume can no longer pull an image (#1217).** It runs with no
  network, and stops if the bundle's alpine image is missing. CI restores a volume this way.
