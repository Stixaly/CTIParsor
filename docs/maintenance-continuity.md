# Maintenance continuity

CTIParsor has one maintainer. The designated release deputy is **none
(no one has accepted)**. If the maintainer is unavailable, an official fix,
security response or release may have to wait. [SECURITY.md](../SECURITY.md#reporting-a-vulnerability)
announces a first answer to a vulnerability report within 14 days; nobody is
designated to give it while the maintainer is away. There is one supported
release line and no promised support duration; see the
[maintenance policy](support-policy.md#maintenance-of-1x).
An installed copy can still be operated and restored by its operator.

## Who can act

| Role | Authority and limits |
|---|---|
| Current maintainer | Reviews and merges changes, approves the candidate, and cuts the official release. Repository and package settings require the corresponding admin access; see [Releasing](releasing.md#one-time-repository-settings). |
| Release deputy | **Vacant.** No release authority has been delegated by this runbook. |
| Contributor or user | Can read and verify public artifacts, prepare changes locally, and operate their own copy. A contribution or a fork does not grant access to upstream tags, release assets, package publishing, or private advisories. |
| Installation operator | Controls the installation, operator credentials, backups and restore. That access does not confer any project release authority. |
| Release workflow | Publishes the upstream release and image version names under its job-scoped permissions after the release tag is pushed. It cannot supply the human approval or recover an account. |

### Delegate one official release

1. The maintainer obtains explicit consent from the proposed deputy. Record
   the person's GitHub account, the exact release and actions delegated, and
   the end of the grant in a private project record. The public deputy entry
   stays vacant until a person accepts and the maintainer confirms the grant.
2. The maintainer and deputy walk through [Cutting a release](releasing.md#cutting-a-release)
   and [The candidate dossier](releasing.md#the-candidate-dossier). Agree who
   reviews the evidence, approves the candidate, pushes the tag and handles a
   failed run. Check the effective repository and package permissions and
   current rules before assigning those steps.
3. Use the deputy's own account and the minimum access for the agreed steps.
   The maintainer handles admin-only steps the deputy cannot perform. Do not
   share account credentials, copy workflow tokens, or relax release
   protections to make a handoff work. If the required approval or access is
   unavailable, leave the official release pending.
4. Rehearse with the read-only checks below before the handoff. For an
   authorized release, use the normal upstream workflow. Record the approved
   commit, digest and evidence; after verification, remove temporary grants
   and record the handoff's end.

## Workflow secrets

This table inventories the secrets named in
[`.github/workflows`](../.github/workflows) (`secrets.NAME` or `secrets['NAME']`). It holds names and locations only.

| Name | Location and use | If lost or unavailable | Renewal |
|---|---|---|---|
| `GITHUB_TOKEN` | Per-job Actions token; used for GHCR login in [`ci.yml`](../.github/workflows/ci.yml) and [`release.yml`](../.github/workflows/release.yml). Shell steps use the same job token through `github.token` as `GH_TOKEN`, including the weekly [OpenCTI check](../.github/workflows/opencti-qualification.yml). | The affected CI, registry or release step cannot authenticate or perform a required operation. | No standing token to recover. Have an authorized maintainer check the job permissions and repository/package access; a subsequent authorized run receives its own token. Use [the failure procedure](releasing.md#when-the-workflow-fails) if publication already started. |
| `ANTHROPIC_API_KEY` | Actions secret supplied to `model-tests` in [`ci.yml`](../.github/workflows/ci.yml). It is used for live Anthropic calls, outside the release gates. | The job cannot exercise authenticated Anthropic inference. | The provider account holder issues a replacement and an authorized project admin updates the Actions secret at its configured scope. Revoke the old key and check the next eligible model-test run without printing the credential. |

Two other project access paths matter:

- **Maintainer account and CLI access.** The authorized person's account is
  used for upstream approvals and tag operations; local CLI authentication
  belongs to that person. The location of any private recovery material is
  not documented. If access is lost, use that account's recovery procedure
  and confirm effective repository and GHCR rights before resuming; an
  existing authorized admin can grant access to a consenting deputy.
  Without either path, there is no upstream handoff.
- **Signing identity.** The publish jobs request `id-token: write` and
  `attestations: write` in `ci.yml` and `release.yml`. This workflow identity
  is separate from application OIDC and is not a private signing key to copy.
  If it is unavailable, proof cannot be produced. Restore the authorized
  workflow permissions and rerun as described in [Releasing](releasing.md#when-the-workflow-fails).

## Installation secrets and backups

These are controlled by the operator. They do not unlock project publishing.
Store the configuration and the secret files separately from the data backup;
restrict secret directories to mode `700` and files to `600`. One exception:
`setup.sh` leaves `.secrets/db_password` at `644` inside its `700` directory,
because the containers read it under their own user ids. Keep it that way.

| Name or access | Location and use | If lost or unavailable | Recovery or renewal |
|---|---|---|---|
| `CTI_DB_PASSWORD` | `.env`, materialized by `setup.sh` in `.secrets/db_password` for Compose. | Database clients cannot authenticate with a missing or mismatched password. | Recover the protected operator copy or rotate the database role and the mounted secret together. For a restore into an empty project the operator can choose a fresh value, keeping the role and database names the dump expects. See [Data and backups](docker.md#data-and-backups). |
| `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `MISTRAL_API_KEY`, `LMSTUDIO_API_KEY`, `VLLM_API_KEY`, `OLLAMA_API_KEY` | The operator's `.env`, for the configured provider where it requires a key; separate from the CI credential. | Calls that need the affected key cannot authenticate. | Issue a replacement at that provider, update the operator configuration and revoke the old key; see [LLM provider](configuration.md#llm-provider). |
| `HF_TOKEN` | Optional Hugging Face credential in the operator's `.env`, for model downloads (see [`.env.example`](../.env.example)). | Downloads that require the operator's access cannot use it. | Replace it through the operator's Hugging Face account and update `.env`. |
| Local passwords, API tokens and sessions | Users/clients keep their credentials; PostgreSQL holds their hashes. | A lost plaintext credential cannot be recovered from a dump. | Reset the password or issue and revoke tokens as appropriate; sign in again for a new session. See [Authentication](deployment.md#authentication). |
| OIDC client secret (`OIDC_CLIENT_SECRET_FILE`) | Operator-provided file mounted into the app; value issued by the identity provider. | OIDC sign-in cannot work without valid client credentials. | Replace it at the identity provider, update the mounted file and check sign-in as described in [OIDC](deployment.md#sign-in-with-an-identity-provider-oidc). |
| Proxy certificate, private key and `htpasswd` | `docker/nginx/`, for the optional TLS/password proxy. | The proxy cannot provide the configured TLS or password access. | Reissue the certificate/key or regenerate the password file and follow the [proxy setup](deployment.md#option-c--tls--password-proxy-in-front). |
| `METRICS_TOKEN`, Grafana admin password | Operator `.env` and scraper bearer configuration; `.secrets/grafana_admin_password` for Grafana provisioning. | External metrics scraping or Grafana admin login stops working, respectively. | Rotate both ends of the scraper credential; reset an existing Grafana admin via Grafana (the startup file applies on first initialization). See [Monitoring and alerts](operations.md#monitoring-and-alerts) and [Grafana](operations.md#grafana-dashboard-and-monitoring-profile-945). |
| `OPENCTI_TOKEN_FILE` | Operator's mounted token for OpenCTI export; separate from the test workflow. | Authenticated OpenCTI export cannot complete. | Issue a replacement in the target OpenCTI, replace the mounted file and revoke the old token; see [OpenCTI export](operations.md#opencti-export-677-adr-0118). |

## If the maintainer is absent

1. **Keep a working install on an identified version.** Save the official
   archive and its verification files, the full image name pinned by digest
   and, if long-term registry access is uncertain, an operator-controlled copy
   of the image. Verify the archive and image as described in
   [Verifying a release](releasing.md#verifying-a-release). A digest confirms
   the bytes selected; it does not keep an image available or provide fixes.
2. **Restore operator data.** Keep the matching database dump and `cti-state`
   archive, plus the operator configuration and secrets held separately.
   Follow [Data and backups](docker.md#data-and-backups) to restore into an
   empty Compose project and verify it before any cutover. Use the release
   that took the backup or a newer compatible release; see
   [Upgrading](upgrading.md#from-one-release-to-the-next). No upstream access is
   needed for a restore with the necessary local artifacts and operator access.
3. **Build or fix locally.** Clone the public source or use a fork, record the
   source commit, and follow the source-build path in [Quick start](../README.md#quick-start).
   Use a separate Compose project and test data for the build. Without
   upstream access a contributor cannot merge the fix, start an official
   tag release, publish to the official package, or administer its settings.

### A recovery build from a fork

If publication is necessary, the fork operator needs write access to the fork and
to its registry namespace, not to this repository. Build and push by hand, under a distinct image
name and a distinct label:

```bash
# From a clean checkout of the fork commit. Not run in the exercise below.
docker build --build-arg GIT_REV="$(git rev-parse HEAD)" \
  -t "ghcr.io/<fork-owner>/ctiparsor-recovery:recovery-1.0.0-1" .
docker push "ghcr.io/<fork-owner>/ctiparsor-recovery:recovery-1.0.0-1"
```

Do not use the repository's workflows for this. In a fork, `ci.yml` publishes to
`ghcr.io/<fork-owner>/<fork-name>`, and `release.yml` accepts only a `vX.Y.Z` tag
that `scripts/release.py check` agrees with: it would produce a version number
that looks like an official one, and it refuses `recovery-1.0.0-1`.

Label the notes and artifacts **unofficial recovery build**. Publish the exact
fork commit, upstream base, changes, image digest, checks performed and
upgrade/restore limits. An image pushed by hand carries no attestation; say so.

Users can tell the difference by the registry namespace, digest, and signer.
The [official verification commands](releasing.md#verifying-a-release) require
the upstream repository and its `ci.yml` on `main` or `release.yml` on the
official tag. A recovery image does not pass them, and it does not inherit the
upstream qualification.

## Maintainer-absent exercise

Run on 2026-12-17 against [the public 1.0.0 release](https://github.com/Stixaly/CTIParsor/releases/tag/v1.0.0).
The exercise used a temporary directory, empty CLI configuration, and no
GitHub credentials or installation secrets. It created no tag and made no
remote changes. The checks can be repeated with `curl`, Docker with Buildx, a
`git` that has `clone --revision` (run with 2.53 and 2.55) and a GitHub CLI that
has `gh attestation verify`, native to the shell: a Windows `gh.exe` called from
WSL does not receive `GH_CONFIG_DIR`.

```bash
work="$(mktemp -d)" && cd "$work" && export GH_CONFIG_DIR="$work/gh-empty"
git clone --depth=1 --no-tags --filter=tree:0 --no-checkout \
  --revision=refs/tags/v1.0.0 https://github.com/Stixaly/CTIParsor.git source
git -C source rev-parse HEAD         # ee7847f...; git warns that the tag "is not a commit" first
git -C source tag --list             # prints nothing
for file in SHA256SUMS ctiparsor-1.0.0.tar.gz ctiparsor-1.0.0-image.cdx.json ctiparsor-1.0.0.intoto.jsonl; do
  curl -fsSL --max-time 300 --retry 2 -O \
    "https://github.com/Stixaly/CTIParsor/releases/download/v1.0.0/$file"
done
sha256sum -c SHA256SUMS
for file in ctiparsor-1.0.0.tar.gz ctiparsor-1.0.0-image.cdx.json; do
  gh attestation verify "$file" -R Stixaly/CTIParsor \
    --bundle ctiparsor-1.0.0.intoto.jsonl \
    --signer-workflow Stixaly/CTIParsor/.github/workflows/release.yml \
    --source-ref refs/tags/v1.0.0
done
docker buildx imagetools inspect \
  ghcr.io/stixaly/ctiparsor@sha256:93fc081530d1f7f014221935ffb05ba2ecf3fa166e4de6af483806c5621af28d
```

| Step | Result on 2026-12-17 |
|---|---|
| Clone from the public Git endpoint with `--depth=1 --no-tags --filter=tree:0 --no-checkout --revision=refs/tags/v1.0.0`; read `HEAD` and `git tag --list`. | Passed with Windows Git: detached `HEAD` was `ee7847f359cbc5001a871768439e33439a0b7d94` and the local tag list was empty. |
| Read the release metadata and download the four assets listed under [What the Release contains](releasing.md#what-the-release-contains). | Passed anonymously. The metadata reported publication at `2026-11-15T21:14:05Z` and `immutable: true`. The notes named `sha256:93fc081530d1f7f014221935ffb05ba2ecf3fa166e4de6af483806c5621af28d`. |
| Run `sha256sum -c SHA256SUMS`, inspect the archive and verify it using the downloaded `.intoto.jsonl` bundle. | Both the archive and the image SBOM returned `OK`. The archive held `README.md` and `compose.yaml`. `gh attestation verify` with `--bundle`, the upstream `release.yml` signer and `refs/tags/v1.0.0` returned one verified archive attestation; the same command passed for the SBOM. |
| Read the pinned image manifest with `docker buildx imagetools inspect`. Try the documented `gh attestation verify` command for the image. | The public registry reported the same digest as the notes. Image attestation verification was attempted but did not complete: `gh` requested authentication and exited `4`, including when asked to fetch the bundle from OCI. The digest check is not an image attestation check. |
| Rehearse release commands on the downloaded source using `scripts/release.py check v1.0.0`, `version --next minor` and `notes 1.0.0`. | Passed: `1.0.0`, `1.1.0` and nonempty notes, respectively. `prepare` and the hosted [dry run](releasing.md#the-dry-run) were **not run**: the former edits version files and the latter is a workflow job. |
| Check the restore instructions locally. | `scripts/check_clean_install.sh --print-blocks` found the install, backup, check, restore and upgrade command blocks. An actual restore was **not run**: this exercise did not use an operator backup or start a Compose project. |
| Build, publish or transfer privileges. | **Not run**: no image was built or started, no fork was published, and no role, token, GitHub setting or upstream release was changed. The exercise tested public access and local release checks, not a live handoff. |

## Consolidated dependency check dashboard (#1468)

[`scripts/dependency_dashboard.py`](../scripts/dependency_dashboard.py)
consolidates dependency check coverage, freshness SLAs, expiring exceptions,
and cross-file advisories across the six supply-chain ecosystems introduced in
#1459–#1467. It uses only the Python 3.12+ standard library and PyYAML, runs
fully offline (honoring `--offline`, `CTIPARSOR_OFFLINE`, `HF_HUB_OFFLINE`, and
`TRANSFORMERS_OFFLINE`), and makes no network calls. When each check last ran comes from
a file: [`scripts/dependency_snapshot.py`](../scripts/dependency_snapshot.py) reads it from
the GitHub Actions API and writes the JSON that `--github-snapshot` takes.

| Ecosystem | Check read on `main` | Fails on findings |
|---|---|---|
| `python`, `frontend` | CI, *Dependency audit* | yes |
| `container-images` | Compose Image Scans, *Scan …* jobs | no |
| `github-actions` | CodeQL, *CodeQL (actions)* | no |
| `nlp-models` | NLP Models Provenance, weekly run only (the others may not compare with upstream) | yes |
| `cti-corpora` | CTI Corpora Integrity | on the ATT&CK files only |

The pending updates are the open Dependabot pull requests. Python has none (`n/a`):
Dependabot does not manage its locks.

### Data sources and refresh SLAs

| Ecosystem | Primary repository sources | Refresh schedule / SLA |
|---|---|---|
| `python` | `requirements/requirements*.lock.txt`, `requirements/audit-exceptions.toml`, `requirements/osv-scanner.toml`, `requirements/dependency-graph-exceptions.toml`, [`.github/workflows/python-locks-maintenance.yml`](../.github/workflows/python-locks-maintenance.yml), [`.github/workflows/dependency-graph.yml`](../.github/workflows/dependency-graph.yml) | Weekly audit (`8` days SLA) / quarterly lock maintenance (`95` days) |
| `frontend` | `frontend/package-lock.json`, `frontend/osv-scanner.toml`, [`.github/dependabot.yml`](../.github/dependabot.yml) | Weekly (`8` days SLA) |
| `container-images` | `compose.yaml`, `docker/*/compose.yaml`, `.grype.yaml`, [`.github/workflows/third-party-image-scans.yml`](../.github/workflows/third-party-image-scans.yml) | Weekly (`8` days SLA) |
| `github-actions` | `.github/workflows/*.yml`, [`.github/dependabot.yml`](../.github/dependabot.yml) | Weekly (`8` days SLA) |
| `nlp-models` | `requirements/nlp-models.toml`, [`.github/workflows/nlp-models-check.yml`](../.github/workflows/nlp-models-check.yml) | Weekly (`8` days SLA) |
| `cti-corpora` | `pipeline/data/attack_manifest.json`, `pipeline/data/attack/*/attack_manifest.json`, `detection_corpora.yaml`, [`.github/workflows/cti-corpora-integrity.yml`](../.github/workflows/cti-corpora-integrity.yml) | Weekly (`8` days SLA) |

The read-only [`Dependency Check Dashboard`](../.github/workflows/dependency-dashboard.yml)
workflow runs weekly on Mondays (`11 7 * * 1` UTC) and on changes to the
dashboard script, workflow, or exception/model manifests. It emits only the
`public` summary and uses no repository secrets: the workflow's own token, with
`actions: read` and `pull-requests: read`, reads the runs and the open updates. Without a snapshot file, as on a local run,
every ecosystem reports `no_results`.

### Status model

Each ecosystem reports one explicit status — missing, stale, or failed
collection is never reported as clean:

- `passed_clean`: fresh snapshot within `freshness_sla_days`, zero findings, no collection errors.
- `passed_with_findings`: fresh snapshot within `freshness_sla_days`, one or more findings.
- `ran_findings_elsewhere`: fresh snapshot of a check that does not fail on all it finds.
  Its findings are in the repository's Security tab (images, actions) or in the run
  (corpora), and are not counted here.
- `stale`: `now - last_success_at` exceeds `freshness_sla_days`.
- `collection_failed`: unreadable file, corrupt or missing snapshot passed on the CLI, a last run on
  `main` that did not pass, or collector error. The cause is under *Collection errors*.
- `no_results`: no `last_success_at` snapshot recorded yet.

### First scheduled run

The [run of 2026-12-28](https://github.com/Stixaly/CTIParsor/actions/runs/52350664048) is the first one started by
the schedule. It started at 17:45 UTC, ten hours after its time: GitHub may delay a scheduled run. It gave all six
ecosystems a date, a commit and the page of the check. Three were clean; the three others, whose checks do not fail on all they
find, were not shown as clean.

| Ecosystem | Status | Last success (UTC) | Commit |
|---|---|---|---|
| `python` | `passed_clean` | 2026-12-28 16:51 | `eb1edcd53` |
| `frontend` | `passed_clean` | 2026-12-28 16:51 | `eb1edcd53` |
| `container-images` | `ran_findings_elsewhere` | 2026-12-28 15:00 | `6214b312e` |
| `github-actions` | `ran_findings_elsewhere` | 2026-12-28 16:54 | `187a702af` |
| `nlp-models` | `passed_clean` | 2026-12-28 16:59 | `187a702af` |
| `cti-corpora` | `ran_findings_elsewhere` | 2026-12-28 17:16 | `187a702af` |

It also listed one open update for `frontend` and one for the images, one exception that ends within 30 days, and the
coverage gaps of each ecosystem.

That run met no late or failed check. The other states were tried by hand the same day, on the snapshot that
`dependency_snapshot.py` read from the same repository:

| Input | Result |
|---|---|
| the snapshot, read ten days later (`--now 2027-01-07`) | six `stale`, and the exception reads `expired` |
| a snapshot file cut in the middle | six `collection_failed`, and the cause under *Collection errors* |
| no snapshot | six `no_results` |
| the 78 closed Dependabot alerts of the repository | 46 advisories; one in several locks keeps the name of each file |
| `--audience maintainer` with no role | refused, exit code 1 |

The weekly workflow gives no advisory to the summary, which anyone can read. A maintainer passes them with
`--advisories-snapshot` on their own machine.

### Cross-file advisory deduplication

When `--advisories-snapshot` is provided, `deduplicate_advisories()` groups
findings by canonical ID or shared aliases (`CVE`, `GHSA`, `PYSEC`, `RUSTSEC`)
using transitive union-find merging. Each deduplicated row keeps the canonical
ID, all aliases, `max_severity`, and every affected `ecosystems`,
`environments`, `files`, `scanners`, and `packages` entry.

### Access control and secret redaction

- `--audience public` (default, and the only mode used in CI) strips
  maintainer-only fields (private notes, internal URLs, private corpus names,
  raw comments) and redacts token patterns (`ghp_...`, `github_pat_...`,
  `sk-ant-...`, bearer tokens) from all JSON and Markdown output.
- `--audience maintainer` **fails closed** (`AccessDeniedError`, exit code `1`)
  unless both an authorized role (`maintainer` or `admin`) and the
  `security:read` scope are supplied.
