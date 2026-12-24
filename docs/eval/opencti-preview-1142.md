# The OpenCTI preview against the real import (#1142)

The preview of ADR-0136 says, for each named object of a bundle, whether the
export will create an object, join one, or neither can be said. This page
compares it with what an import then did, on a throwaway OpenCTI, with
CTIParsor's own routes. The procedure is in [TESTING.md](../../TESTING.md)
(`scripts/check_opencti_preview.py`). The seeds, the cases and the invented names
are in the script: nothing here comes from a report.

- OpenCTI 7.261215.0, image digest sha256:83ffb14f5485c903c60868ad531d3360789627f86b833a6613fe2abd74a51279
- CTIParsor 92423592195c3d960a88d47de656da3f844c12f5
- 2026-12-24T11:31:04Z; the names carry the prefix `Ctp73e0b6a8`, left out below
- Result: every expectation holds

| Case | Object of the bundle | Preview | Import | What OpenCTI holds for it afterwards |
|---|---|---|---|---|
| new-malware | malware Nova | new | created | Malware Nova |
| new-actor | threat-actor Osprey (alias Kestrel) | new | created | Threat-Actor-Group Osprey (aliases Kestrel) |
| joins-name | malware Orchid | joins (Orchid) | joined | Malware Orchid |
| joins-alias | intrusion-set Thistle | joins (Bramble) | joined | Intrusion-Set Thistle (aliases Bramble) |
| new-accent | tool CAFE | new: OpenCTI holds this name with other accents or letter forms; the import does not join it | created | Tool CAFE |
| joins-case | malware MARIGOLD | joins (Marigold) | joined | Malware MARIGOLD (aliases Saffron) |
| joins-plain | malware ROSE | joins (Rose) | joined | Malware ROSE |
| joins-actor | threat-actor Heron | joins (Heron) | joined | Threat-Actor-Group Heron |
| joins-campaign | campaign Lantern | joins (Lantern) | joined | Campaign Lantern |
| new-renamed | malware Sorrel | new | created | Malware Sorrel |
| ambiguous-type | malware Twin | ambiguous | created | Malware Twin |
| ambiguous-two | malware Alder (alias Birch) | ambiguous | joined | Malware Alder |
| unverified-sector | identity Sector | unverified: the export does not yet send this type as OpenCTI stores it | created | — |
| unverified-place | location Land | unverified: the export does not yet send this type as OpenCTI stores it | absent | — |
| unverified-type | vulnerability CVE | unverified: this object type or subtype is not covered by the preview | created | — |

Objects created: 6. Renamed: [{'before': 'Bramble', 'after': 'Thistle'}, {'before': 'Rose', 'after': 'ROSE'}, {'before': 'Marigold', 'after': 'MARIGOLD'}]. Gone: —. Refused by the import: [{'id': 'location--6ae8b084-6893-5bf2-90f9-25a032be5939', 'type': 'location', 'error': 'Type Location has not available resolution'}].

| Reading | Requests | Seconds | new / joins / ambiguous / unverified |
|---|---:|---:|---|
| the cases (14 names) | 1 | 0.12 | 4 / 6 / 2 / 4 |
| 1100 names (at most 20 requests, 20.0 s) | 20 | 0.27 | 1000 / 0 / 0 / 101 |
| nothing listens at the destination: "the OpenCTI lookup could not be verified" | 1 | 0.01 | 0 / 0 / 0 / 16 |
| the token is refused: "the OpenCTI lookup could not be verified" | 1 | 0.02 | 0 / 0 / 0 / 16 |
| no time left: "the OpenCTI preview budget was exceeded" | 0 | 0.01 | 0 / 0 / 0 / 16 |
| the export | 16 | 0.64 | — |

Seeded before the preview: Malware Orchid; Intrusion Set Bramble (alias Thistle);
Tool Café; Malware Rosé; Malware Rose; Malware Marigold (alias Saffron); Threat
Actor Heron; Campaign Lantern; Tool Twin; Malware Alder; Malware Birch;
Malware Sorrel, then renamed Bracken in OpenCTI.

## What it shows

- **`new` and `joins` match the import**, for every case, after one correction.
  The first run, on `075c8549`, failed: the preview announced that `CAFE` joins
  `Café`, and the import created a second Tool. OpenCTI's read folds accents; the
  id its import builds from the name does not. Such an object is now `new`, and
  its `reason` says that the name exists with other accents.
- **An object an analyst renamed is not joined.** OpenCTI rebuilds its id from the
  new name and does not keep the one of the old name. The import then creates the
  old name again, as the preview announces. The same holds for an object that an
  earlier import had joined through an alias, once the analyst has renamed it and
  removed that alias.
- **An ambiguity changes nothing in the bundle**: the stored bytes are the same
  before the preview, after it and after the export. The import settles it in its
  own way. A Malware named like a Tool is created beside it. A Malware whose name
  leads to one object and whose alias leads to another joins the first, without
  the alias.
- **A join can rename.** The import wrote the bundle's spelling over OpenCTI's
  (Bramble became Thistle, and kept Bramble as an alias; Marigold became
  MARIGOLD), as ADR-0132 measured. The preview shows OpenCTI's name beside the
  bundle's; it does not say that the name will change.
- **`unverified` never reads as new.** Its causes here are a type the preview does
  not read (sectors, places, vulnerabilities), a destination that does not answer,
  a refused token and an exhausted budget. The dialog writes "Unverified" and the
  reason, which `OpenCtiExportDialog.test.tsx` checks.
- **The reading is bounded.** 1,100 names cost 20 requests, and the names beyond
  the first 1,000 are `unverified`.

## Limits

- One version of OpenCTI, one run, an almost empty instance on the same machine:
  the durations say nothing of a loaded one. The Report has no preview state.
- **Sectors and places (#1141, open).** The sector was created. The place was
  refused by OpenCTI ("Type Location has not available resolution"): the export
  does not send it as OpenCTI stores it. Both stay `unverified` until #1141.
- **Vulnerabilities (#1143, open).** They are exported without a preview state;
  their CVSS fields were not compared here.
