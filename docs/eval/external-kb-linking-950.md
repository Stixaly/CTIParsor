# External KB Entity Linking Evaluation Harness (#950)

`evaluation/external_kb_linking_eval.py` and
`scripts/eval_external_kb_linking.py` provide a standalone, pure-stdlib,
deterministic offline evaluation harness for linking malware and threat actors
beyond MITRE ATT&CK using pinned Malpedia and MISP-galaxy manifests. Related
context:
[ADR-0012](../adr/0012-hallucination-measurement-and-canonicalization.md),
[ADR-0021](../adr/0021-type-aware-alias-resolution.md),
[ADR-0060](../adr/0060-evaluation-protocol.md),
[ADR-0087](../adr/0087-an-attack-release-is-a-track-a-run-selects.md), and
[README.md](README.md).

> **Offline only:** Default runs evaluate bundled RFC 2606 synthetic scenarios
> with `source="synthetic_offline_fixture"`, `live_network_executed=False`, and
> `real_llm_executed=False`. No live network fetches, LLM calls, or changes to
> `pipeline/aliases.py`, `pipeline/data/`, `api/`, or frontend code are made.

## Problem modeled

In the shipped pipeline, `pipeline/aliases.py` resolves entity aliases solely
from `pipeline/data/gazetteer.json` (1,827 rows covering 1,119 unique MITRE
ATT&CK IDs: 847 malware, 177 threat actors, and 95 tools, with 23 ambiguous
surface forms including 17 cross-family forms). Malware families and threat
actors cataloged only in Malpedia or MISP galaxies stay unmatched, and
cross-KB integration introduces three concrete hazards:

1. **Cross-KB type conflicts** when the same name denotes a `threat-actor` in
   one KB and `malware` in another.
2. **Shared ambiguous aliases** when two distinct canonical groups claim the
   same alias across KBs.
3. **Unverified or unlicensed external feeds** incompatible with reproducible,
   air-gapped deployments.

## Manifest readiness and conflict resolution policy

Every `KBEntry` passes `validate_kb_entry_manifest()` before entering the
source-tagged alias index (`SourceTaggedAliasIndex`):

| Check | Failure status |
| --- | --- |
| Source in `mitre_attack`, `malpedia`, `misp_galaxy` | `rejected_unknown_source` |
| `offline_pinned` is `True` | `rejected_network_source` |
| Non-empty `source_version` | `rejected_missing_version` |
| Non-empty `license_id` | `rejected_missing_license` |
| Valid 64-hex `sha256_digest` | `rejected_invalid_checksum` |
| `sha256_verified` is `True` | `rejected_unverified_checksum` |
| HTTPS URL with exact allowlisted hostname (`urlsplit`) | `rejected_invalid_url` |
| Supported entity type (`threat-actor`, `intrusion-set`, `malware`, `tool`) | `rejected_invalid_entity_type` |

Linking resolves within entity families matching `pipeline/aliases.py`
(`actor` = `threat-actor` / `intrusion-set`; `software` = `malware` / `tool`):

- **Exact canonical overlap (same family):** entries merge into one identity
  cluster using ATT&CK-first canonical precedence (`mitre_attack` > `malpedia`
  > `misp_galaxy`) and preserve all `external_references` deterministically.
- **Cross-family conflict (`actor` vs `software`):** routes to
  `review_type_conflict` with all conflicting IDs listed; never silently
  renames across families.
- **Shared alias across distinct canonical entities (same family):** routes to
  `review_ambiguous` with all candidate IDs listed; zero silent wrong merges.
- **Unknown or rejected-only entity:** returns `unmatched`.

## Bundled synthetic scenarios

The default suite (`synthetic-external-kb-linking-v1`) contains 12 RFC 2606
synthetic scenarios:

1. `sc-01-attack-baseline-actor`: ATT&CK-only actor baseline match.
2. `sc-02-attack-baseline-malware`: ATT&CK-only malware baseline match.
3. `sc-03-malpedia-only-malware`: Malpedia-only malware recovered.
4. `sc-04-misp-only-actor`: MISP-galaxy-only threat actor recovered.
5. `sc-05-cross-kb-type-conflict`: `threat-actor` (MISP) vs `malware` (Malpedia) routed to review.
6. `sc-06-single-kb-family-mismatch`: actor mention matching only Malpedia malware routed to review.
7. `sc-07-shared-ambiguous-alias`: shared alias `night-owl` across two distinct actors routed to review.
8. `sc-08-exact-overlap-merge-refs`: canonical actor overlap across ATT&CK and MISP preserves both refs.
9. `sc-09-license-missing-rejected`: missing `license_id` rejected fail-closed.
10. `sc-10-checksum-and-airgap-rejected`: unverified SHA-256, malformed digest, and `offline_pinned=False` rejected.
11. `sc-11-malware-tool-overlap-preserved`: `tool` (ATT&CK) and `malware` (Malpedia) overlap preserves both refs.
12. `sc-12-out-of-kb-freetext`: out-of-KB free-text entity stays unmatched.

## CLI usage

```bash
python scripts/eval_external_kb_linking.py
python scripts/eval_external_kb_linking.py --seed 42 --json
python scripts/eval_external_kb_linking.py --json-out out.json --markdown-out out.md
python scripts/eval_external_kb_linking.py --input archived_cases.json
```

Exit code is `0` on success and `2` on invalid input.

## Reported metrics

- Entity link precision, recall, and F1 for `attack_only_baseline` vs `attack_plus_external_kbs`.
- Recall gain and F1 gain from external KB linking.
- Extended silent wrong-merge count (mandatory invariant: `0`).
- Conflict review routing accuracy (`review_type_conflict` and `review_ambiguous`).
- Manifest rejection accuracy across license, checksum, and air-gap checks.
- `external_references` preservation rate for multi-KB overlap merges.
- Order invariance rate under deterministic `random.Random(seed)` shuffling.
