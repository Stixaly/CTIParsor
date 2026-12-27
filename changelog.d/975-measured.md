- **A property of a STIX object is written by default only when its precision was measured (#975, ADR-0139 amended).** None
  has a published measure yet, so new bundles carry no `malware_types`, `primary_motivation`, `tool_types`,
  `indicator_types` or other governed property. `is_family` stays `true`, because STIX requires it.
  `OBJECT_PROPERTY_<NAME>=true` brings one back, with its citation.
