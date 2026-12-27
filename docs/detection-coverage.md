# Detection Coverage — How-To

A practical walkthrough for setting up Sigma, Suricata and YARA corpora and
reading the coverage matrix. For the design rationale see [ADR-0006](adr/0006-multi-corpus-detection-ingestion.md),
[ADR-0007](adr/0007-in-app-configuration-panel.md), [ADR-0008](adr/0008-detection-coverage-matrix.md),
[ADR-0014](adr/0014-observable-driven-detection-proposals.md),
[ADR-0015](adr/0015-multi-format-detection-matching.md),
[ADR-0020](adr/0020-filtered-multi-format-export.md),
[ADR-0022](adr/0022-per-format-coverage-breakdown.md),
[ADR-0025](adr/0025-evidence-keyed-detection-coverage.md).

> **Readiness, not validation.** Coverage tells you whether a detection *exists*
> (and from how many independent corpora) for each extracted technique — not that a
> rule was tested against live telemetry.

> **Evidence-gated since [ADR-0030](adr/0030-evidence-gated-coverage-and-corroboration-scoring.md).**
> The panel lists only rules that hold a value the report actually contains —
> a hash, a C2 domain, a campaign filename, a malware family name. Sharing an
> ATT&CK tag is no longer enough. Expect the list to be **short**: across the
> seven reports measured, the tag join proposed 86,453 rules and 1,011 of them
> held anything from the report. On a fresh campaign it can be zero, because
> that campaign's indicators are by construction absent from public corpora.
> **That is the answer, not a failure** — the uncovered artifacts are your
> detection-engineering backlog. The unfiltered tag join is still what the ZIP
> export packages.

> **Brand evidence, since [ADR-0031](adr/0031-brand-evidence-from-campaign-domains.md).**
> A rule whose *title* names what the report targets is admitted too, marked
> `by name` in the banner. It sorts below every rule holding a literal value and
> never counts as corroboration. This is what a campaign built on freshly
> registered infrastructure leaves you: on the UNC6671 vishing report no public
> rule held any of its 98 values, but "okta" recurred across 7 of its domains and
> the panel now serves the 31 Okta and Scattered Spider rules that matter.
>
> Brand lookup needs the rule-title index (`rule_text`, a PostgreSQL `tsvector`
> since ADR-0053). `bootstrap` and the Settings page's **Rebuild index** build it
> with the rule store, from the canonical rules, so a rebuild keeps it current
> (#363). `scripts/build_rule_text.py` rebuilds it alone, without re-reading the
> corpora. While it is absent, brand evidence is simply not produced; nothing
> else degrades. Titles are indexed with `-` and `_` turned into spaces, and the
> CVE query gets the same treatment, so `CVE_2024_3400`, `CVE 2024 3400` and
> `CVE-2024-3400` all match one another (#424). An index built before this change
> keeps its old tokens until it is rebuilt, which the next rule-store rebuild does.

## Working from *Proposed detections*

The Review tab's **Proposed detections** panel ranks rules by what the report
contains, and it reaches further than the coverage panel: measured on the
ShinyHunters report, **199 of its 200 proposals are outside the coverage set**.
Two controls turn that list into something actionable:

- **Add** (the checkbox on each row) puts the rule into the coverage selection.
  It then counts in the format board, in the byte totals and in the export.
  Promotions are per report and survive a reload.
- **Clicking the rule title** opens its body, tags, source link and licence, so
  you can judge whether it actually fits the report before adopting it. Long
  bodies are truncated at 20,000 characters — some rules run past 800,000.
  Every report value that matched is highlighted directly in the rule text
  (hover a highlight for which field it matched), not just summarised in the
  row's evidence chip.

A licence of `none` means ALL RIGHTS RESERVED: use it for local coverage, do not
redistribute it. The drawer says so on the rule itself, and the export manifest
repeats it per rule. Such corpora are opt-in: see [Corpora without a
licence](#corpora-without-a-licence-are-opt-in).

## 1. Configure corpora

Two registry files:

| File | Tracked | Holds |
|---|---|---|
| `detection_corpora.yaml` | committed | public corpora — Sigma, YARA and Suricata, enabled by default unless they carry no licence (opt-in, below) |
| `detection_corpora.local.yaml` | gitignored | private corpora + local overrides |

The local overlay is merged over the committed file: an entry with an existing
`name` overrides it (e.g. `enabled: false` to disable SigmaHQ); a new `name` is
appended.

### Corpora without a licence are opt-in

A corpus whose licence is `none` (no LICENSE file upstream: all rights
reserved) or unknown is `enabled: false` in the committed file, so `bootstrap`
and `sync_corpora.py` do not clone it onto your machine and its rules are not in
the store. Today that is `russianpanda` and `mthcht`. The entries stay listed so
that you can turn one on, as your own decision:

- **From the UI:** Settings, the corpus row, **Enable**; then **Redownload**,
  which clones it and re-ingests the store. This writes `enabled: true` to the
  local overlay. If the folder at `path` is already there but is not the clone
  of this corpus's `git` remote (another URL, or not a clone at all), Redownload
  refuses with the reason and runs nothing: remove the folder by hand, then
  Redownload again (#367).
- **By hand:** put this in `detection_corpora.local.yaml`, then run steps 2 and
  3 below (in the containers the overlay is `/app/state/detection_corpora.local.yaml`,
  on the `cti-state` volume):

  ```yaml
  corpora:
    - name: russianpanda
      enabled: true
  ```

Disabling a corpus later does not delete the rules already in the store: a
rebuild replaces the rules of enabled corpora only. A rule you export from an
enabled opt-in corpus keeps `license: none` in `MANIFEST.json`, and the export
panel warns about it (section 5).

**From the UI:** open **Settings** → add a repo (name + git URL + license). It's
written to the local overlay.

**By hand (private repos):**
```bash
cp detection_corpora.local.yaml.example detection_corpora.local.yaml
# edit: add your private Sigma repo entries
```

## 2. Fetch the clones

```bash
docker compose run --rm app python scripts/sync_corpora.py
```
Clones/pulls each repo with a `git:` remote using your **ambient git auth** —
public repos need none; private repos use your SSH agent / credential helper.
Clones land under `./corpora/` (the `path:` of each corpus in
`detection_corpora.yaml`). In the `app`, `worker` and `bootstrap` containers
`./corpora` is a symlink to `/app/cache/corpora`, on the `cti-cache` volume
(Dockerfile, `docker/entrypoint.sh`). From a checkout, and in the `dev`
container, it is the repo's own gitignored `corpora/`. No credentials are
stored.

`bootstrap` runs this step and the next one for you; `docker compose --profile
bootstrap run --rm bootstrap bootstrap --no-models` repeats both later without
re-downloading the models.

A corpus with a `tarball:` URL instead of `git:` (ET Open, which is not
published as a git repository) is downloaded, checked against its published
`.md5` sidecar, and extracted into its `path`. A tarball has no revision to
pin, so the fetch records the URL and content hash in `<path>/.sync.json`
(ADR-0015 §5). A failed download or checksum mismatch leaves the previous
copy in place.

Two byte caps apply (`pipeline/detection/sync.py`). `CORPUS_TARBALL_MAX_BYTES`
(default 2 GiB) refuses a download whose `Content-Length` is above it, before
reading, or whose stream passes it while reading; the partial file is deleted.
`CORPUS_EXTRACT_MAX_BYTES` (default 8 GiB) refuses an archive whose members
add up to more than it before anything is extracted. In both cases the
previous copy stays in place, and the sync reports the failure without the
reason, which goes to the server log.

## 3. Build the rule store

```bash
docker compose run --rm app python scripts/build_detection_index.py
```
Parses every enabled corpus's local clone into the `detection_rules` /
`rule_techniques` / `rule_atoms` tables and the `rule_text` title index in
PostgreSQL (`DATABASE_URL`, ADR-0053). Re-runnable and idempotent. The **Rebuild index** button on the
Settings page does the same from already-cloned repos.

If your store was built before ADR-0014, add the atom index in place — no
re-clone needed, it re-derives everything from the stored rule bodies:

```bash
docker compose run --rm app python scripts/build_rule_atoms.py
docker compose run --rm app python scripts/build_rule_text.py
```

## 4. Read the matrix

Open `/coverage/:jobId` for any processed report.

At the top, the **format board** carries one card per rule language — Sigma
(`.yml`, SIEM), Suricata (`.rules`, IDS) and YARA (`.yar`, scanner) — each showing
how many of its rules are selected, their byte volume, and a tick per technique
in the report. All three cards are always shown: a format with no rule for this
report is a visible absence, not a missing lane.

Below it, techniques are laid out in ATT&CK-tactic columns and coloured by score:

| Score | Meaning | Action |
|---|---|---|
| 3 — Corroborated | rules in ≥ 2 corpora | high confidence |
| 2 — Covered | rule in 1 corpus | corroborate before relying on it |
| 1 — Telemetry only | data-source mapped, no rule (not computed yet — see Troubleshooting) | write a detection |
| 0 — No coverage | extracted, no rule | gap — prioritise |

> **This scoring is superseded.** It answers "does a rule carry this ATT&CK tag?",
> which turns out not to be a statement about your report. Measured across the two
> reports in the local store: the technique key selects **25,493 rules of which 4
> match anything in them**, and **58 of 64 cells scoring ≥2 have no matching rule
> at all**. See [ADR-0025](adr/0025-evidence-keyed-detection-coverage.md) and the
> artifact coverage below, which scores the report's own technical content instead.

## Artifact coverage (ADR-0025)

`GET /api/jobs/{id}/coverage/artifacts` scores one row per **technical artifact**
the report gives you to match on, rather than per technique. The Coverage page
does not display it yet: read it through the API.

| Score | Meaning |
|---|---|
| 3 | corroborated by ≥ 2 independent corpora |
| 2 | 1 corpus |
| 1 | weak match only |
| 0 | no rule matches this value |

Every score above 0 names the rule and the field it matched, so the claim is
checkable rather than asserted.

**What counts as corroboration depends on what the artifact is.** For everything
except a malware family, only an exact value match inside a rule's detection
block can reach 2 or 3. For a **malware identity**, a rule whose *title* names the
family counts too — YARA rules are named after families and ET signatures likewise,
so that title is the detection artifact, not a passing mention. Measured: capping
it made `BlackEnergy` (28 rules across 3 corpora) score 1 while the LOLBin `Ping`
scored 2. A tool name never earns title corroboration, and a mention in a
*description* stays weak in every case.

**One element, one row.** A binary yields both `file` and `image` observables and
a value typed as both a domain and a file yields three — they fold into a single
artifact on the normalized value, and the score is recomputed over the combined
evidence. `classes` lists what was folded; `corpora` is what drove the score;
`evidence_corpora` is every corpus with any evidence, which for a title-only match
is the informative one.

Rows are grouped by **Pyramid of Pain** tier, and coverage is reported per tier —
never as one number, because a hash match and a tool-identity match are not the
same detection claim:

| Tier | Classes | What a match is worth |
|---|---|---|
| trivial | hash | the adversary changes it by recompiling |
| easy | ip, domain, url, cve | changed by moving infrastructure |
| annoying | file, image, registry, user, port | costs them tooling changes |
| challenging | tool / malware identity | costs them capability |

Expect this view to be **sparse**, and read that as the truth rather than a fault:
a fresh campaign's indicators are by definition not yet in public rule corpora.
Measured over three real reports (146 artifacts, 30 covered), the per-tier shape
is the thing to read:

| Tier | Covered |
|---|---|
| 1 trivial (hashes) | 3.7% |
| 2 easy (IP / domain / URL / CVE) | 5.6% |
| 3 annoying (files, registry) | 21.4% |
| 4 challenging (tool / malware identity) | 38.2% |

On the CERT Polska energy-sector report, **none of its 22 hashes is covered** and
the only two tier-2 hits are `github.com` and `pastebin.com` — legitimate services
named in rules that detect exfiltration behaviour, not that intrusion. The
uncovered list is the deliverable: it is your detection-engineering backlog.

Two kinds of row are shown but left out of the totals: `vocabulary` (the value is
carried by so many rules that it is corpus vocabulary, not an indicator — the
threshold is `max(20, 0.0005 × canonical_rules)`) and `not_matchable`.

### The ATT&CK phase band

ATT&CK stays, unscored, as the answer to *where in the kill chain is this
intrusion* — two rows that are never derived from each other:

- **report** — tactics of the techniques extracted from the report. Off-matrix ids
  (mobile, ICS, CAPEC, or a tactic id in a technique field) are listed separately
  as extraction noise rather than quietly placed in a column.
- **covered** — tactics of the rules that actually matched an artifact, taken from
  each rule's own ATT&CK tags.

The gap between the rows is the roadmap. On the ShinyHunters report the intrusion
spans 14 phases and the matched detections reach 6 of them.

Each cell carries three thin ticks on its right — one per format — filled when
that format has a selected rule for the technique, faint when it has rules but
none are selected, and hollow when it has none. Hovering gives the score and the
per-format split (`Corroborated · Sigma 6 · Suricata 9`).

Clicking a cell's **body** drills into it; the strip underneath then lists every
rule covering that technique, in three format columns, with its corpus, severity,
licence and (where the Detections ranking found one) the observable it matched.

## Scoring details (fork-safe corroboration)

Logical rules are identified by their **Sigma `id`** (or content hash) across
corpora and attributed to the first corpus they're seen in. So a rule **mirrored**
in two repos collapses to one corpus (score 2), while two **independent** rules for
a technique corroborate it (score 3). Forks/mirrors never inflate the score.

`license` travels with every rule; honor it before exporting or sharing rules.
The export's `MANIFEST.json` names the licence of each rule, and its
`README.txt` lists the licences present with their corpora. Rules under a GPL
licence or Elastic-2.0 carry obligations when you pass them on
([THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)).

## 5. Select and export rules

Every checkbox on the page drives one selection, and it rolls up: rule →
technique → ATT&CK tactic → corpus → format. A scope shows `✓` when all of it is
selected, a dash when only part is, and empty when none is. Clicking a format
card toggles that whole format; clicking a tactic column header toggles every
rule under it.

Everything matching the report starts selected — the same default the plain
export has always had — so the workflow is *deselect what you don't want*. The
export panel at the bottom shows the consequences live: per-format counts, total
size, a licence warning when any selected rule is all-rights-reserved, and a
preview of the actual ZIP layout. Group the table **by ATT&CK tactic** to answer
"what covers this attack step", or **by format · corpus** to answer "what am I
about to deploy where". The grouping never changes the selection.

`Download ZIP` sends the full set through `GET /detections/export` when nothing
is excluded, and POSTs the exact rule ids otherwise. Either way the archive is
identical in shape:

```
<report>_detection_rules.zip
├─ rules/sigma/     · N × .yml
├─ rules/suricata/  · N × .rules
├─ rules/yara/      · N × .yar
├─ MANIFEST.json    · licence + source per rule, and what was excluded
└─ README.txt       · formats present, excluded counts
```

Each rule keeps the extension its tool requires (a Suricata rule written as
`.yml` loads in nothing), and `MANIFEST.json` records the excluded count — an
export that silently dropped rules would otherwise look identical to one where
they never matched.

Your selection is remembered per report in `localStorage`.

## 6. Read the proposals

The coverage matrix tells you *whether* a rule exists. The Review **Detections**
tab tells you *which rules to read first* — a different question, answered from
the report's own technical content (ADR-0014).

A tag-only join proposes every rule sharing a technique: on a real Linux/WebLogic
intrusion that is **2 688 rules**, the largest bucket being 760 PowerShell rules.
Ranking on observables cuts that to a handful of rules that actually name the
report's artifacts.

Each rule's `detection:` block is indexed into normalized **atoms** (the literal
values it looks for — `Image`, `CommandLine`, `TargetFilename`, `TargetObject`,
`Hashes`, `DestinationHostname`, …) and each report's IoCs, file paths, registry keys, tool
names and CVEs are normalized into the same vocabulary. Proposals are ranked on
that overlap, weighted by how rare each value is across the whole corpus, then
adjusted for platform:

| Signal | Effect |
|---|---|
| **Observable overlap**, weighted by IDF | a match on `cmd.exe` (in thousands of rules) scores ~0; a match on a campaign-specific binary scores ~1 |
| **ATT&CK technique** | still counted — just no longer the only selector |
| **Platform** | a Windows rule is demoted on a Linux report, never dropped |

Proposals land in three tiers:

| Tier | Meaning | Read it because |
|---|---|---|
| **Matched this report** | a rule field matches an extracted observable | it names your artifact — start here |
| **Behavioural** | ATT&CK technique match, platform-compatible | it covers the behaviour, not your specific IoC |
| **Off-platform** | technique match, but the rule targets another OS | usually noise; kept for mixed intrusions |

Each proposal shows *why* it ranked: `Image ≡ meshagent64-v2.exe` (exact) or
`cmdline ⊃ sshpass` (substring). Rules carrying **no ATT&CK tag** (1 049 of
11 396 in the default corpora) are reachable here even though the coverage
matrix cannot see them. Open the rule body to
see every one of those matches highlighted in place, not just the first one
summarised in the row.

This panel only ever ranks rules already in your local corpora (Sigma,
Suricata, YARA). A rule the *report itself* quotes verbatim — a vendor
publishing their own YARA/Suricata/Sigma alongside the write-up — is a
different feature: it never goes through corpus matching at all, and instead
lands directly in the exported STIX bundle as its own `indicator` object. See
[Detection rules embedded in the report itself](stix-output.md#detection-rules-embedded-in-the-report-itself)
and [ADR-0042](adr/0042-embedded-yara-rules-as-indicators.md).

The list is one ranked table with **format as a column**, not one section per
tool — the top of the list is the top of the list whichever tool the rule belongs
to. The `All / Sigma / Suricata / YARA` chips filter it and carry live counts.
Because this path keys on observables rather than ATT&CK tags, it reaches rules
the coverage matrix structurally cannot: on a report whose matrix shows **0**
YARA rules, the Detections tab can still rank YARA candidates.

Ranking is deterministic and offline — no model is involved (ADR-0008).

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `[build] skipped <corpus>: <reason>` | the reason names the fix: run `sync_corpora.py` first when `path` does not exist, or correct the corpus `subdir` (a folder missing under an existing `path`) or the `adapter` (#374) |
| corpus shows `0` rules | rules untagged with `attack.tXXXX`, or pointed at a non-rules dir |
| private repo won't clone | ensure your SSH agent has the key; `git clone` it manually to confirm access |
| `git remote refused: not a safe remote to fetch` | the remote carries credentials, uses a port other than 443, 8443, 80 or 8080, or its host is or resolves to a loopback, private, link-local or cloud-metadata address (the log line says which). A repo on an internal server: `git clone` it by hand under `corpora/` and register its `path` only |
| a technique reads 0 despite a known rule | the rule lacks an `attack.tXXXX` tag — coverage keys on ATT&CK tags (the Detections tab still finds it via its atoms) |
| Detections warns the atom index is empty | run `docker compose run --rm app python scripts/build_rule_atoms.py`; until then rules can only be ranked by technique |
| no proposal is tiered "Matched this report" | the report has few IoCs, or its observables appear in no rule — the behavioural tier is then the real answer |
| every YARA lane reads 0 | YARA rules carry no `attack.tXXXX` tags, so a technique-keyed join cannot reach them (ADR-0020). The board, ticks and drill-in show this as an honest absence; the Detections tab still finds YARA via observables |
| sizes all show `0 B` | the `rule_bytes` side table is empty on a store built before ADR-0022 — run `docker compose run --rm app python -m scripts.backfill_rule_bytes` (no corpus re-clone needed) |
| the coverage page seems cut off | it scrolls itself; if it does not, the page's own scroll container is missing — `body`/`#root` are `overflow:hidden` by design so the Review page can own its panes |
| score never reaches 1 ("telemetry only") | the ATT&CK data-source enrichment (ADR-0008 Phase 1) isn't built yet — scores are rule-based (0/2/3) until then |
| artifact coverage is almost all 0 | expected, and true: a current campaign's indicators are not in public corpora yet. Read the per-tier fractions and treat the uncovered list as the backlog (ADR-0025) |
| a technique sits in the "Other" tactic column | it is genuinely off the enterprise matrix (mobile/ICS/CAPEC), or the column list drifted from `mitre_index.json`. `pipeline/detection/phases.py` carries fifteen enterprise tactics — `stealth` (TA0005) and `defense-impairment` (TA0112) included — and a test fails if the index ever adds another |
| artifact coverage takes ~4 s | the title/description sweep dominates it. A `LIKE` there costs ~3.6 s whatever the needle, so it is done as one streaming pass over all canonical rules rather than one query per value |

## Corpus Provenance, Integrity, and Offline Rollback

CTIParsor relies on two distinct families of CTI reference data. Provenance tracking,
integrity checks, updates, and rollbacks treat them separately:

1. **MITRE ATT&CK release tracks** (committed in the repository):
   - Default track: `pipeline/data/attack_manifest.json` (currently release `19.2`).
   - Versioned tracks: `pipeline/data/attack/<version>/attack_manifest.json` (for example `20.0`).
   - Selected per process via `ATTACK_RELEASE` (managed by `pipeline/attack_data.py`).
   - Every track records its release version, source bundle URLs/origins, SHA-256 digests,
     collection metadata, known exceptions, license (`LicenseRef-MITRE-ATTACK`, plus
     `LicenseRef-MITRE-CAPEC` when CAPEC entries are included), and expected SHA-256 hashes
     for every generated index file.

2. **Detection-rule corpora** (fetched locally into gitignored directories under `./corpora/`):
   - Formats supported: `sigma`, `yara`, and `suricata`.
   - Public registry: `detection_corpora.yaml` (committed).
   - Local overlay: `detection_corpora.local.yaml` (gitignored; overrides by `name` or appends new entries).
   - Synced with `scripts/sync_corpora.py` and ingested into the rule store offline by
     `scripts/build_detection_index.py`.

### Linking Analyses and Indexes to Data Versions

`pipeline/detection/provenance.py` provides `build_analysis_provenance_link(repo_root, config_path)`,
which resolves the active `ATTACK_RELEASE` track (via `pipeline.attack_data.requested()`) and pairs
its manifest SHA-256, license, and per-file index hashes with the public detection-rule corpora
summary (excluding private sources unless explicitly requested locally).

Each analysis records it in its run configuration, under `data_versions`, which
`GET /api/jobs/{job_id}` returns in `run_config`. A corpus carries the revision of its files on disk
(`revision_or_hash`) and the number of its rules in the store (`rules_indexed`). The store keeps no
revision of its own: files synced since the last `build_detection_index.py` are ahead of it. What
cannot be read is `"unknown"`. An analysis made before this record existed has no `data_versions`.

### Provenance CLI Usage

All operations are exposed through `scripts/audit_cti_corpora.py`:

```bash
# Public inventory (ATT&CK tracks + detection corpora; private entries redacted)
python scripts/audit_cti_corpora.py inventory --offline --markdown

# Verify ATT&CK track integrity offline (used by CI)
python scripts/audit_cti_corpora.py verify --offline --attack-only

# Verify ATT&CK tracks and local detection corpora (fails on drift or partial sync)
python scripts/audit_cti_corpora.py verify --allow-partial-corpora

# Read-only upstream revision check (never modifies active directories)
python scripts/audit_cti_corpora.py check-updates --offline
python scripts/audit_cti_corpora.py check-updates --fail-on-error

# Validate a downloaded tarball before activating it
python scripts/audit_cti_corpora.py stage-validate \
  --archive /path/to/emerging.rules.tar.gz \
  --name et-open \
  --adapter suricata \
  --subdir rules \
  --expected-md5 <md5-hex>

# Save and restore checksum-verified offline rollback snapshots
python scripts/audit_cti_corpora.py snapshot --name et-open --snapshot-dir ./backups/corpora
python scripts/audit_cti_corpora.py rollback --name et-open --target ./corpora/et-open --snapshot-dir ./backups/corpora
```

### Private Corpus Exclusion

A corpus is treated as **private** if either:

- its merged registry entry sets `private: true`, or
- it is defined only in the gitignored `detection_corpora.local.yaml` overlay without an explicit `private: false`.

When `include_private=False` (the default for the Python API, CLI, reports, exports, and CI),
private corpora are completely omitted from output — their names, URLs, paths, and licenses are
never printed. Only the aggregate integer `private_redacted_count` is reported.

### Offline Enforcement and Remote Restrictions

Upstream update checks refuse **all** network calls when `--offline` is passed or when any of
`CTIPARSOR_OFFLINE`, `HF_HUB_OFFLINE`, or `TRANSFORMERS_OFFLINE` is set to a truthy value
(`1`, `true`, `yes`, `on`). Such corpora are reported as `offline_skipped`.

When online checks are permitted:

- `git:` remotes pass `pipeline.detection.sync.git_remote_refusal` (`https://` only, no credentials, public IPs only).
- `tarball:` URLs pass `pipeline.web_capture.validate_url`.
- Disallowed targets are reported as `blocked_remote`.
- Unreachable or invalid upstream responses are reported as `unreachable` — never as `up_to_date`.

### Pre-Activation Staging, Controlled Rebuild, and Offline Rollback

1. **Pre-activation staging validation (`validate_staged_tarball`)**:
   - Computes actual SHA-256 and MD5 digests and rejects mismatches against expected values.
   - Extracts into an isolated temporary directory using `pipeline.detection.sync._safe_members`
     (with `filter="data"` when supported), rejecting corrupt, truncated, or empty archives.
   - Runs the corpus's configured adapter (`sigma`, `yara`, or `suricata`) and requires at least
     one valid parsed rule before approval.
   - Always deletes the temporary staging directory; active directories are never touched.
2. **Offline snapshot (`snapshot_validated_corpus`)**:
   - Writes `<snapshot-dir>/<corpus-name>/<timestamp>/corpus.tar.gz` and `snapshot.json`
     (recording name, adapter, license, creation time, archive SHA-256, revision/hash, and file count).
3. **Offline rollback (`rollback_corpus_offline`)**:
   - Never accesses the network.
   - Verifies `corpus.tar.gz` SHA-256 against `snapshot.json` **before** modifying the target directory.
   - Extracts safely into a sibling staging directory and swaps atomically, keeping a temporary
     backup until activation succeeds and restoring it if renaming fails.
4. **Controlled rebuild**:
   - After activating a new corpus version or rolling back, rebuild the detection-rule store offline:
     `python scripts/build_detection_index.py`.

### Automated CI Check

`.github/workflows/cti-corpora-integrity.yml` (`CTI Corpora Integrity`) runs weekly on Mondays
(`43 6 * * 1`), on `main` pushes and pull requests touching manifests or provenance tooling, and via
`workflow_dispatch`. It runs with `permissions: contents: read`, installs only PyYAML from the hashed
`requirements/requirements-docs.lock.txt`, executes offline ATT&CK integrity verification and public
inventory reporting, and never passes `--include-private`.

### Known Source-Specific Limits

- **ET Open tarball checksums**: Emerging Threats publishes only an `.md5` sidecar next to
  `emerging.rules.tar.gz` (no SHA-256 digest or cryptographic signature). Furthermore, ET Open
  licenses rules by SID range; the corpus-level license recorded in `detection_corpora.yaml` must
  be re-checked whenever upgrading to a new release drop.
- **CAPEC upstream version**: The 615 CAPEC entries embedded in `mitre_index.json` (and carried
  over into versioned ATT&CK tracks such as `20.0`) originate from a CAPEC bundle whose upstream
  version was not recorded.
- **Shallow git clones**: `scripts/sync_corpora.py` uses `git clone --depth 1`, so local clones
  record only the current `HEAD` commit hash and commit date, not full upstream commit history.
- **Fresh checkouts and CI**: Third-party detection-rule corpora are not committed and are not
  cloned in CI, so automated CI verifies ATT&CK tracks and registry metadata offline only.
