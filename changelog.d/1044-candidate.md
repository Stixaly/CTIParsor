- **The TAXII 2.1 push was run from a published image (#1044).** The image of `main` sent a validated bundle of 52
  objects to medallion and to OpenCTI: every object was read back, an identical push added nothing, and a lost answer
  did not make it send twice. The push stays experimental. A bundle rebuilt after a review gives its relationships and
  its Report new ids, so a server that knows objects only by their id keeps the former ones too.
