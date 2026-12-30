# Portable STIX 2.1 §2.9 ID Profile Evaluation Harness (#931)

`evaluation/portable_stix_id_profile_eval.py` and
`scripts/eval_portable_stix_id_profile.py` provide a standalone, pure-stdlib,
deterministic offline evaluation harness and STIX 2.1 §2.9 verifier for
comparing candidate portable STIX identifier profiles alongside the shipped
OpenCTI scheme. Related context:
[ADR-0066](../adr/0066-stix-ids-are-opencti-standard-ids.md),
[ADR-0090](../adr/0090-enriching-an-existing-stix-bundle.md), and
[README.md](README.md).

> **Offline only:** Default runs evaluate bundled synthetic scenarios using
> RFC 5737/2606 identifiers and synthetic names with
> `source="synthetic_offline_fixture"` and `real_llm_executed=False`. No
> network requests, live LLM calls, model downloads, or changes to
> `pipeline/stix_ids.py`, Stage 4, baseline enrichment, or API defaults are
> made.

## Background: why schema validation misses §2.9 rules

Since [ADR-0066](../adr/0066-stix-ids-are-opencti-standard-ids.md),
`pipeline/stix_ids.py` generates standard OpenCTI-compatible UUIDv5 IDs so
exported objects land directly on existing OpenCTI entities without alias
records. That scheme intentionally departs from two STIX 2.1 §2.9 `MUST NOT`
rules (and one `SHOULD` rule surfaced by the validator as `{103}`):

1. **SCO-reserved namespace on non-SCOs (`MUST NOT`).** Non-observable objects
   (SDOs, `indicator`, `marking-definition`) are hashed as UUIDv5 under
   `00abedb4-aa42-466c-9c01-fed23315a9b7`, which §2.9 reserves exclusively for
   deterministic SCO IDs.
2. **Cross-type UUID suffix sharing (`MUST NOT`).** The STIX `type` prefix is
   not included in the hashed payload, so a `malware` and a `tool` (or
   `campaign`, or `infrastructure` / `vulnerability`) with the same normalized
   name share the same UUID suffix (`malware--X` and `tool--X`).

Standard JSON schema validation passes because schemas do not check UUIDv5
namespace provenance or cross-type suffix collisions.

## Shipped `pipeline/stix_ids.py` inspection

The harness inspects `pipeline/stix_ids.py` and `pipeline/stage4_stix_mapping.py`
read-only via Python's `ast` module:

- `OASIS_NAMESPACE`: `00abedb4-aa42-466c-9c01-fed23315a9b7`
  (`uses_sco_reserved_namespace=True`).
- `_BY_NAME` types: `campaign`, `infrastructure`, `intrusion-set`, `malware`,
  `tool`, `vulnerability`.
- `_gen` hashes `stix_type`: `False`.
- `incident_id` departs from OpenCTI (`True`): omits `created` so rebuilds stay
  deterministic.
- Public functions (`10`): `attack_pattern_id`, `course_of_action_id`,
  `identity_id`, `incident_id`, `indicator_id`, `js_trim`, `location_id`,
  `marking_id`, `named_object_id`, `process_id`.
- Stage 4 `stix_ids.*` AST call sites: `25` (`24` ID-generation calls plus `1`
  `js_trim` call): `indicator_id` (7), `named_object_id` (6), `identity_id` (3),
  `attack_pattern_id` (2), `location_id` (2), `course_of_action_id` (1),
  `incident_id` (1), `marking_id` (1), `process_id` (1), `js_trim` (1).

## Profiles compared

1. **`opencti` (shipped default, unchanged).** Mirrors `pipeline/stix_ids.py`
   exactly using pure-stdlib RFC 8785-compatible canonical JSON and UUIDv5 under
   `00abedb4-aa42-466c-9c01-fed23315a9b7`.
2. **`portable_uuidv5` (candidate deterministic portable profile).** Uses a
   dedicated evaluation-only namespace UUID
   (`9b869e17-ba14-5645-a43a-da5ed491d484`, derived deterministically from
   `uuid.NAMESPACE_OID` and `"ctiparsor:stix-id-profile:portable:v1"`) and
   includes `stix_type` in the canonical JSON payload for all non-SCO objects.
   SCO objects (such as `process`) remain eligible for UUIDv5 under the OASIS
   SCO namespace per §2.9.
3. **`portable_uuidv4` (random non-SCO UUIDv4 profile).** Uses seeded pseudo-UUIDv4
   (`random.Random(seed)`) for non-SCO objects while keeping deterministic SCO
   `process` IDs. Demonstrates full §2.9 `SHOULD` compliance (`{103}` cleared)
   versus the loss of stateless re-export determinism.

## Bundled synthetic scenario suite

The default suite (`synthetic-portable-stix-id-profile-v1`) evaluates `37`
objects across `6` scenarios (`2` SCO `process` objects, `3` ADR-0090 baseline
objects, and `32` newly minted non-SCO objects):

1. `sc-01-opencti-reference-vectors` — All `15` canonical `pycti`/OpenCTI
   vectors pinned in `tests/test_stix_ids.py`.
2. `sc-02-cross-type-name-collision` — Same-name pairs across distinct types
   (`malware`/`tool` `"Cobalt Beacon"`, `malware`/`campaign` `"Stormwave"`,
   `infrastructure`/`vulnerability` `"SharedLab"`).
3. `sc-03-capec-and-blank-mitre-id` — `CAPEC-112` name fallback, blank
   `mitre_id` handling, and `course-of-action` IDs.
4. `sc-04-sco-and-js-trim-process` — `process` SCO objects exercising JS trim
   semantics (`U+FEFF` trimmed, `\x1c` preserved) beside non-SCO objects.
5. `sc-05-incident-and-normalization` — `incident` (ADR-0066 departure from
   `pycti`'s `created`-hashed ID) and case/whitespace normalization.
6. `sc-06-adr0090-enrichment-preservation` — Incoming ADR-0090 baseline IDs
   (two UUIDv4s and one legacy UUIDv5) mixed with newly extracted objects.

## Measured offline results (seed `931`)

| Profile | Objects | SCO NS misuse | Cross-type collisions | Invalid fmt/ver/dup | MUST NOT pass | SHOULD `{103}` warnings | Determinism | ADR-0090 preserved |
| --- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |
| `opencti` | 37 | 32 | 3 | 0 | FAIL | 33 | 37/37 (1.0000) | 3/3 (1.0000) |
| `portable_uuidv5` | 37 | 0 | 0 | 0 | PASS | 33 | 37/37 (1.0000) | 3/3 (1.0000) |
| `portable_uuidv4` | 37 | 0 | 0 | 0 | PASS | 1 | 5/37 (0.1351) | 3/3 (1.0000) |

Key observations:

- Under `opencti`, all `32` newly minted non-SCO objects fail the SCO-namespace
  check (`3` baseline objects are preserved verbatim and the `2` `process` SCOs
  are permitted by §2.9), and all `3` same-name cross-type pairs collide on UUID
  suffix (`35` total `MUST NOT` violations).
- Under `portable_uuidv5`, both `MUST NOT` violation classes drop to `0` while
  keeping `37/37` determinism across independent re-exports and `3/3` ADR-0090
  baseline preservation. The `33` validator `{103}` `SHOULD` warnings remain
  (`32` non-SCO UUIDv5s plus `1` preserved baseline UUIDv5 indicator).
- Under `portable_uuidv4`, `MUST NOT` violations are `0` and `{103}` drops to
  `1` (the preserved baseline UUIDv5 indicator), but only `5/37` IDs remain
  stable across independent stateless re-exports (`2` SCO `process` IDs plus
  `3` preserved baseline IDs).

## Trade-off summary

| Profile | Default | Non-SCO UUID | Hashes type | §2.9 MUST NOT | §2.9 SHOULD v4 | Consumer compatibility | Determinism | Diffability | Migration cost |
| --- | :---: | :---: | :---: | :---: | :---: | --- | --- | --- | --- |
| `opencti` | Yes | v5 | No | FAIL | No | Exact OpenCTI/`pycti` match; no foreign-ID alias | High | High | None (shipped default) |
| `portable_uuidv5` | No | v5 | Yes | PASS | No | Clean on §2.9 `MUST NOT`; OpenCTI merges by properties and keeps alias | High | High | Moderate (assign permanent namespace, one-time ID change) |
| `portable_uuidv4` | No | v4 | No | PASS | Yes | Clears `{103}`; ID-keyed consumers duplicate without state | None (stateless) | Low (stateless) | High (requires persistent ID ledger) |

## Non-goals

- Does not change the default `opencti` ID profile (ADR-0066).
- Does not modify `pipeline/stix_ids.py`, Stage 4, or ADR-0090 baseline
  enrichment.
- Does not implement MISP export (#714) or TAXII server export (#701).
- Does not assign a permanent production UUID namespace.
- Does not add ADRs or database migrations.
- Does not run live LLM calls, model downloads, or network requests.

## CLI usage

```bash
python scripts/eval_portable_stix_id_profile.py
python scripts/eval_portable_stix_id_profile.py --seed 42 --json
python scripts/eval_portable_stix_id_profile.py --json-out out.json --markdown-out out.md
python scripts/eval_portable_stix_id_profile.py --input bundle.json
```

`--input` accepts either a custom scenarios JSON document (`{"scenarios": [...]}`)
or a STIX 2.1 bundle (`{"type": "bundle", "objects": [...]}`). When given a
STIX bundle, the verifier inspects it directly using both suffix collision
checks and candidate SCO-namespace recomputation (no provenance sidecar needed).
Exit code is `0` on success and `2` on invalid input.
