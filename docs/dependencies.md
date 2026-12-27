# Dependencies

What CTIParsor depends on, how the version files fit together, and the
maintenance routine that keeps them current.

- [Packages](#packages)
- [Keeping dependencies current](#keeping-dependencies-current)

## Packages

Every Python requirement file is in `requirements/`, with the
`osv-scanner.toml` that applies to them.

### The light runtime (`requirements.txt`)

The pipeline without its ML models, and the API: what CI's fast tests
install, with the dev tools.

| Package | Purpose |
|---|---|
| `pdfplumber` | Text-layer PDF extraction + scanned PDF detection |
| `python-docx` | DOCX parsing |
| `python-pptx` | PPTX parsing — slide text, tables and speaker notes (#1025, ADR-0113) |
| `openpyxl` | XLSX parsing, always `data_only=True`: formulas are never evaluated (#1025, ADR-0113) |
| `beautifulsoup4` | HTML parsing |
| `soupsieve` | CSS selectors of `beautifulsoup4`; listed for its floor: 4.0 fixes CVE-2026-126190 |
| `defusedxml` | XML parsing hardened against entity-expansion attacks (DOCX internals) |
| `iocextract` | IPv6 candidates for Stage 2, which validates them (IPv4, URLs, emails and domains are Stage 2's own regexes) |
| `google-re2` | Linear-time regex engine, guards catastrophic backtracking (ADR-0049; the plain `re2` package on PyPI is abandoned and does not build on Python 3.12+) |
| `numpy` | Embedding cache (`.npy`) |
| `pyahocorasick` | Aho-Corasick multi-pattern scan (Stage 2b, 50× faster) |
| `rapidfuzz` | Fuzzy string matching (Stage 3b filter + Stage 3c normalisation) |
| `anthropic` | Claude API client |
| `pydantic` | LLM output schema validation |
| `stix2` | STIX 2.1 object + bundle construction |
| `stix2-validator` | Bundle JSON-schema validation |
| `jsonschema` | Not imported directly: capped below 4.25, whose extra pulls lark 1.x through `stix2-validator` and breaks `parsuricata`'s import — every Suricata rule would ship unchecked |
| `yara-python` | Compiles each YARA rule quoted in a report, as OpenCTI does on import; a rule that does not compile is left out (ADR-0067). Wheels up to CPython 3.13 |
| `pysigma`, `parsuricata` | Parse each Sigma / Suricata rule quoted in a report with the parsers OpenCTI uses (Snort: OpenCTI's own parser, copied in `pipeline/detection/opencti_snort/`); a refused rule is left out (ADR-0070) |
| `PyYAML` | Sigma rule parsing + the detection-corpus registry |
| `python-dotenv` | `.env` loading |
| `tenacity` | Retry with backoff on transient LLM errors |
| `pytest` | Test runner. It sits in the runtime set, so it also ships in the `app` image; the other dev tools are in `requirements-dev.txt`, installed only in the `dev` image |
| `fastapi` | REST API framework |
| `uvicorn[standard]` | ASGI server |
| `python-multipart` | File upload (multipart/form-data) |
| `aiofiles` | Async file I/O |
| `slowapi` | Request rate limiting |
| `argon2-cffi` | Argon2id hashes of local account passwords (ADR-0097) |
| `joserfc` | Checks the signature of the ID token in an OIDC sign-in (ADR-0097). Chosen over `authlib` because it is only the JOSE part, with no HTTP client or framework code, and `cryptography` is already a dependency |
| `httpx` | HTTP client of the OIDC sign-in: discovery document, JWKS, token request (ADR-0097). It was already installed through `anthropic` |
| `python-magic` | Upload content-type sniffing (libmagic) |
| `filetype` | Upload type detection fallback, pure Python |
| `psycopg` | PostgreSQL driver for both stores (ADR-0045, ADR-0053) |

### What the image adds (`requirements-full.txt`)

It starts with `-r requirements.txt`; the image installs it whole.

| Package | Purpose |
|---|---|
| `markitdown` | PDF / DOCX → structured Markdown |
| `pdf2image` + `pytesseract` | OCR for scanned PDFs |
| `sentence-transformers` | Semantic TTP embeddings (Stage 2c) |
| `transformers` | HuggingFace backbone (CyNER 2.0, Stage 2d) |
| `sentencepiece` | Tokenizer for CyNER 2.0's DeBERTa-v3 (Stage 2d) |
| `gliner` | Zero-shot NER (Stage 2e) |
| `spacy` | Optional NER fallback (no model downloaded by default) |
| `openai` | Client for every OpenAI-compatible provider: Gemini, Mistral AI, Ollama, vLLM, LM Studio |
| `playwright` | Headless Chromium for URL capture (ADR-0029) |

Playwright and Chromium are already installed in the image, system libraries
included (`Dockerfile`) — nothing to do. The API checks for a working
Chromium install once at startup and logs a warning if it's missing, so a
misconfigured server says so in its own logs instead of waiting for the
first URL-capture request to fail; `/api/ingest/url` responds 503 until then.

### Frontend key packages

| Package | Purpose |
|---|---|
| `react` + `react-dom` | UI framework |
| `react-router-dom` | Client-side routing |
| `@tanstack/react-query` | Server state + cache invalidation |
| `d3-force` | Physics simulation for STIX graph |
| `lucide-react` | Icon library |
| `react-markdown` + `remark-gfm` | Markdown preview (VS Code-like) |
| `react-pdf` (bundles `pdfjs-dist`) | The Source tab's PDF viewer: pdf.js renders the uploaded report in the analyst's browser, so a pdf.js advisory concerns the UI |
| `vite` + TypeScript | Build toolchain |
| `@playwright/test` (dev) | The browser journey (ADR-0094 item 4, TESTING.md): Chromium against the built UI and the API |
| `@axe-core/playwright` (dev) | axe-core's WCAG checks in that journey (MPL-2.0, as axe-core) |

## Keeping dependencies current

### How the version files work

| File | What it is | When to edit |
|---|---|---|
| `requirements.txt` | **Human-managed** — the light runtime: lower bounds + major-version caps | When a package the fast tests need is added, or a new major allowed |
| `requirements-full.txt` | **Human-managed** — `-r requirements.txt` and what only the image needs (ML models, OCR, `openai`, Playwright) | When the image alone needs a new package |
| `requirements.lock.txt` | **Machine-generated** — exact versions of `requirements-full.txt`, resolved for Python 3.14 with CPU-only torch, every file's sha256 from PyPI; what the image installs | Never by hand — run `make lock` |
| `requirements-torch.lock.txt` | **Machine-generated** — torch's CPU build and its hashes, from the PyTorch index | Never by hand — run `make lock` |
| `requirements-ci.lock.txt` | **Machine-generated** — `requirements.txt` and `requirements-dev.txt` at the versions of `requirements.lock.txt`, with hashes; what CI's fast tests install | Never by hand — run `make lock` |
| `requirements-dev.txt` | Pinned test / lint / type-check / fuzzing tools for CI: ruff, mypy, pytest-cov, reuse, schemathesis, atheris (Linux x86_64 only, ADR-0081), and `httpx` (a test imports it; `requirements.txt` has it too, for the OIDC sign-in, ADR-0097) | When you upgrade one of them on purpose |
| `requirements-audit.txt` / `.lock.txt` | pip-audit, pinned, and its hashed lock | When you upgrade pip-audit on purpose |
| `requirements-uv.lock.txt` | **Machine-generated** — the uv `make lock` installs, by hash, to resolve the other locks | Never by hand — `make lock` keeps it, `make update-deps` upgrades it |
| `requirements-opencti.txt` / `.lock.txt` | pycti, pinned to the OpenCTI of `docker/opencti-test/compose.yaml`, and its hashed lock (`make lock`): the venv of the OpenCTI check (TESTING.md), never the image or CI | When the check moves to another OpenCTI version: the pin, the lock and the compose file together |
| `requirements-opencti-overrides.txt` | **Human-managed** — fixed versions `make lock` puts in that lock where pycti's own ranges only allow vulnerable ones (opentelemetry, setuptools). The venv is installed with `--no-deps`, so pip accepts them | When pycti moves: drop the lines its ranges satisfy, then run the OpenCTI check (TESTING.md) |
| `requirements-docs.txt` / `.lock.txt` | **Human-managed** ranges for MkDocs, MkDocs Material and `mike`, and their hashed lock (`make lock`, ADR-0141): `.github/workflows/docs.yml`, never the image or CI | When bumping the documentation toolchain or raising a floor after an OSV advisory |
| `frontend/package.json` | npm semver ranges (`^`) | When you want to allow a new major version |
| `frontend/package-lock.json` | npm lock file | Never by hand — run `make npm-update` to update it |

The lock files are what gets installed, **by hash** (ADR-0080): the
`Dockerfile` runs `pip install --require-hashes` on
`requirements-torch.lock.txt` (PyTorch index only, `--no-deps`) and then on
`requirements.lock.txt` (PyPI only), and `npm ci`. CI installs
`requirements-ci.lock.txt` the same way, resolved under the image's versions, so
the versions CI tested are the versions the image ships. A file whose sha256
differs from the lock's fails the install. A rebuild never re-resolves on its own; only
`make lock` (keeps the pins that still fit the ranges) or `make update-deps`
(`--upgrade`) moves a version. The resolution uses the PyTorch CPU index,
which is what keeps the ~2.2 GB of CUDA wheels out of the image.

**The two indexes are never mixed at install time.** torch's `+cpu` wheels live
on a second index that also re-hosts common packages under PyPI's file names
but with other bytes: markupsafe 3.0.3's Linux wheel there has another sha256.
So torch is installed alone from its index first (`requirements-torch.lock.txt`,
`--no-deps`), then everything else from PyPI only: `requirements.lock.txt`
names no index. `make lock` (`scripts/lock.sh`) resolves with both indexes, to
pick the `+cpu` build, then rewrites every PyPI pin's hashes with the sha256
PyPI publishes for that release (`scripts/lock_pypi_hashes.py`): the resolver
had recorded the PyTorch index's copies for markupsafe, colorama and jinja2.

### The UI's lock

`frontend/package.json` has one `"overrides"` entry: `minimatch` `^11.0.1`
(2026-10-31). ESLint 10 and typescript-eslint 8, even in their latest
releases, ask for `minimatch` `^10`, and 10.2.6 lets a glob pattern grow
without bound before matching (Dependabot alert #7); the fix
is in 11.0.1 only. `npm run check` passes with it. Drop the override once
both ask for `^11`. The previous one, which forced postcss-selector-parser
past a Tailwind 3 dependency, went with Tailwind CSS 4 (2026-10-10).
`npm audit` reports nothing, dev dependencies included.

`@playwright/test` and `@axe-core/playwright` are pinned exactly, without
`^`: Playwright's Chromium build, CI's cache of it (job `browser-e2e`) and the
image `scripts/check_browser_e2e.sh --docker` runs
(`mcr.microsoft.com/playwright:v<version>-noble`) follow the installed
version, so it moves only on purpose. Raise them with npm 11, then run the
journey.

Change `frontend/package-lock.json` with npm 11, as `make npm-update`, CI
and the `Dockerfile` do. npm 10 drops the `libc` fields of the lock's native
optional packages, which choose between the glibc and musl builds: Tailwind
4's `@tailwindcss/oxide` and `lightningcss` are such packages.

### Quarterly maintenance workflow

```bash
# 1. Check for security vulnerabilities first
make audit

# 2. Upgrade Python packages within the capped ranges, re-run tests, re-lock
make update-deps

# 3. Review what changed: make update-deps rewrites all eight Python locks
git diff --stat -- requirements/
git diff requirements/requirements.lock.txt

# 4. Upgrade npm packages within package.json semver ranges
make npm-update

# 5. Commit every lock together: CI's lock is resolved under the image's
#    versions, so committing only the image's leaves CI on the old ones
git add requirements/ frontend/package-lock.json
git commit -m "chore: quarterly dependency update $(date +%Y-%m)"

# 6. Review the accepted vulnerabilities (below)
grep -n 'ignoreUntil\|expires' requirements/*.toml frontend/osv-scanner.toml

# 7. No range's floor may be a vulnerable version (below)
python3 scripts/check_requirement_floors.py

# 8. Triage the open Dependabot alerts (below); needs access to the repository's alerts
gh api --paginate 'repos/{owner}/{repo}/dependabot/alerts?state=open&per_page=100' --jq '.[] |
  [.security_advisory.ghsa_id, .security_vulnerability.severity, .dependency.package.name,
   .dependency.scope, .dependency.manifest_path] | @tsv' | sort
```

**Step 1: the audit.** `make audit` and the CI job `dependency-audit` run the same
script, `scripts/audit_locks.py`, on the eight locks, one by one, and print one
row per lock. pip-audit exits 0 when it could not look a package up, so the
script compares its answer with the pins of the file:

| State | Meaning | What to do |
|---|---|---|
| Verified | pip-audit looked up this name and version | Nothing |
| Complemented | pip-audit left it out, so it was looked up on its own. That is the case of `torch 2.14.0+cpu`, a local version PyPI does not have: the public version, 2.14.0, was looked up | Before a release, read [PyTorch's advisories](https://github.com/pytorch/pytorch/security/advisories) too: a flaw of the CPU build alone would not show |
| Excluded | The pin's marker is false on Linux x86_64 with CPython 3.14, wherever the audit runs; the marker is printed | Nothing: pip never installs that pin in the images, in CI or in the venvs. If a lock ever serves another platform, add that platform to `TARGET` in the script |
| Unanalysable | None of the above | The audit fails. Find why, never skip the pin |

A missing or empty lock, a lock the script does not list, a pin without a hash and a
scanner error fail the audit too. The other locks are still audited.

**What GitHub does not see.** Dependabot alerts on GitHub's dependency graph, and
the graph keeps one version of a package per file. When a lock pins two, one per
platform, the version Linux installs can be missing: on 2026-12-23 the graph held
`magika 0.6.2`, the Windows pin of `requirements.lock.txt`, and not `0.6.3`, the one
in the image. Step 1 does audit it. The workflow `dependency-graph.yml` runs
`scripts/compare_dependency_graph.py` on `main` every day, with a read-only token, and
writes in its summary, per lock:

| State | Meaning | What to do |
|---|---|---|
| Present | The graph of this lock holds this version | Nothing |
| Gap, masked | The graph holds only other versions, which are named | Check that step 1 audits the pin, then explain it in `requirements/dependency-graph-exceptions.toml` |
| Gap, absent | The graph does not hold the package | The same, after a day: GitHub may not have read the last push |
| Accepted | A gap that file explains, for this version and lock. It stays in the report | Remove the entry when the report says it matches no gap |
| Excluded | Missing, but pinned for another platform than Linux x86_64 | Nothing |
| Only in the graph | The lock no longer pins it | Nothing, unless it lasts more than a day |
| Not compared | After three attempts, GitHub's answer is missing or incomplete, or GitHub does not list or could not read this file | Nothing is known: run the workflow again |

"In the global inventory" says that the repository's SBOM has the version. The SBOM
does not say which file it comes from, so it never closes a gap. The check only
informs: gaps do not fail it, "not compared" does. To run it by hand:
`GH_TOKEN=$(gh auth token) python scripts/compare_dependency_graph.py`.

**Step 7: the floors.** The locks decide what is installed, and pip-audit
checks them. Scorecard's scanner, OSV-Scanner, may instead read a range such
as `python-multipart>=0.0.9` as version 0.0.9: in October 2026 that gave
eight advisories on python-multipart, whose locks pinned 0.0.32.
`scripts/check_requirement_floors.py` asks OSV about every floor in the five
lists and exits 1 when one is affected, naming the fixing releases. Raise
the floor to the last fix, with a comment saying so, as `python-dotenv` and
`pytest` do; the locks pin newer versions already, so `make lock` changes
nothing.

**Step 6: the accepted vulnerabilities.** SECURITY.md lists the vulnerabilities
the project ships knowingly ("Accepted vulnerabilities") or keeps out ("Not
shipped"), each with its reason. Every quarter, for each one:

1. Check whether a fix has shipped, and whether the reason still holds.
2. If a fix has shipped, upgrade, then remove the row and its rule.
3. If not, update the row's "Reviewed" date, and move its rule forward.

The rules come in three kinds:

- **`.grype.yaml`** (image scan): tied to the exact package version. A rule
  stops matching on its own when the image moves to another version.
- **`requirements/audit-exceptions.toml`** (`make audit`, CI): tied to a package
  version, to the locks it names and to a date, `expires`. After that date the
  audit fails until the review.
- **`osv-scanner.toml`** (Scorecard's Vulnerabilities check), in
  `requirements/` and in `frontend/`, next to the manifests they cover: tied to a date, `ignoreUntil`. After that date
  Scorecard reports the vulnerability again, and the score drops until the
  review sets a new date.

**Step 8: the open alerts.** Do this every quarter and before a release is
qualified. GitHub opens one alert per advisory and per file, so one flaw can show
several times. The repository's Security tab stays the place for the details.

1. Group the lines by advisory. For each one, note the versions, the locks it touches
   and where they run: the image (`requirements.lock.txt`, `requirements-torch.lock.txt`),
   the light API image, CI, or a tool.
2. Look for a fix already on its way: a Dependabot pull request, or a lock another
   pull request rewrites.
3. Take the image's locks first, then the highest severity. A flaw in code that reads a
   report comes before one in code nothing calls.
4. End each advisory in one of these ways:

   | Outcome | What it takes |
   |---|---|
   | Fixed | The lock is written again with `make lock` (never by hand, ADR-0080), the tests pass, and the alert reads "fixed" after the merge |
   | Accepted | No fix, or it cannot be taken yet: a row in SECURITY.md and its rules (step 6), with why the flaw is not reachable and a review date. The maintainer who merges the row answers for it |

5. Read the alerts again after the merge. GitHub closes a fixed one by itself. An
   accepted one stays open until its fix: do not dismiss alerts in bulk to empty the list.

For a release, write in its pull request the counts only: alerts open, advisories
behind them, fixed, accepted. A flaw that is not public yet, or that a user is still
exposed to, is never described in an issue or a pull request.

#### Images that wait for their publisher

Some images hold a flaw that is fixed in the package but not yet in the image its publisher releases. The scan keeps their
alerts open. This table says which ones wait, so none is forgotten. Update it at each step 8, and when a digest changes.

| Image | Used for | What it waits for | Look again by |
|---|---|---|---|
| Grafana | production, `monitoring` profile | a Grafana release whose bundled Prometheus plugin is rebuilt with a newer Go | 2027-01-31 |
| OpenCTI platform and worker | test bench | the next OpenCTI release | 2027-03-31 |
| cti-taxii-server | test bench | nothing expected: the publisher's `latest` is the image already used | 2027-03-31 |
| mock-oauth2-server, Elasticsearch, RabbitMQ, Silo | test bench | the next release of each | 2027-03-31 |
| node | development only | the next `trixie-slim` build | 2027-03-31 |

Test benches run on the developer's machine, without real reports, and are never deployed: their alerts come after those of
production. An image leaves the table when its scan no longer reports a flaw with a fix. Past its date, a line is either
renewed with a reason, or the image is replaced.

**A new digest is a new image.** The analysis made for the previous one does not carry over:

1. The pull request that changes a digest runs the image scan. Read its result before the merge: "it is only an update" is
   not a result.
2. Look at each accepted flaw again. A `.grype.yaml` rule stops by itself when the package version changes. A sentence in
   SECURITY.md does not: check that its reason still holds for the new image.
3. Update the line of the table, or remove it.

#### Automated quarterly lock PR

`.github/workflows/python-locks-maintenance.yml` runs the Python lock refresh
automatically on the first day of each quarter (`cron: "17 6 1 1,4,7,10 *"`) and
supports manual `workflow_dispatch` runs from `main` (with an optional `dry_run`
input that skips pushing and calling the GitHub API).

- **Two phases, least privilege.** The workflow starts with `permissions: contents: read`
  and only grants `contents: write` and `pull-requests: write` to its single job.
  The `prepare` step runs `scripts/lock.sh` with `LOCK_FLAGS=--upgrade` without
  `GH_TOKEN`, checks that none of the human-managed `requirements/*.txt` files or
  compatibility caps changed, verifies shared versions across the worker, API, CI,
  and PyTorch (`+cpu`) locks with `diskcache` excluded and SHA-256 hashes on every
  pin, checks that the `ruff` and `reuse` hooks in `.pre-commit-config.yaml` match
  `requirements-ci.lock.txt` (#1176), and runs `scripts/audit_locks.py` (#1460).
  Only the `publish` step receives `GH_TOKEN: ${{ github.token }}`.
- **One summary PR, never auto-merged.** When locks change, `publish` opens or
  updates a single pull request from `chore/quarterly-python-locks` to `main`.
  It never enables auto-merge, refuses to compete with another open PR that touches
  Python locks or requirement manifests, skips pushing when the existing maintenance
  PR already holds the same lock bytes, and refuses to overwrite manual edits on
  that branch, with or without an open PR: it pushes only when the last commit of
  the branch is its own.
- **Major bumps stay separate.** Because the workflow never edits
  `requirements/*.txt`, upper bounds remain intact; bumping a capped major version
  follows [Bumping a capped major version](#bumping-a-capped-major-version).
- **One-time repository setting.** For `github.token` to open pull requests, enable:
  **Settings → Actions → General → Workflow permissions → Allow GitHub Actions to
  create and approve pull requests → Save**.
- **Triggering required checks.** Pull requests created or updated with
  `GITHUB_TOKEN` do not always trigger `pull_request` workflows automatically. If
  required checks (including `dependency-audit` / #1460) do not start, close and
  reopen the pull request or push a follow-up commit before merging.

#### Manual recovery

When the automated run fails or skips opening a pull request, take over locally:

1. **Resolution conflict (`scripts/lock.sh` failed).** Run `make lock LOCK_FLAGS=--upgrade`
   locally to inspect the resolver error. Fix any incompatible range or upstream pin
   in `requirements/` intentionally (do not weaken security floors), or wait for an
   upstream release that relaxes the conflicting constraint.
2. **Pre-commit hook drift (`ruff` or `reuse`, #1176).** Move the matching `rev` in
   `.pre-commit-config.yaml` to the full 40-character commit SHA of the tag that
   `requirements/requirements-ci.lock.txt` now pins, and update its `# vX.Y.Z` comment
   on the same branch.
3. **Audit failure or expired exception (#1460).** Run `make audit` (or
   `python scripts/audit_locks.py`). Upgrade the affected package if a fix exists;
   otherwise review the finding and update `SECURITY.md`,
   `requirements/audit-exceptions.toml`, and `requirements/osv-scanner.toml` together.
4. **Open PR conflict or manual edits.** Merge or close the competing pull request
   (or finish the manual edits on `chore/quarterly-python-locks`, merge them and delete
   the branch), then re-run
   `python scripts/maintain_python_locks.py prepare --report-out /tmp/lock.json`
   locally or trigger `.github/workflows/python-locks-maintenance.yml` manually from `main`.
5. **Finish the PR.** Commit all eight lock files together (never a subset), verify
   `ruff check .`, `pytest tests/test_issue_1460.py tests/test_issue_1463.py tests/test_community_files_issue_941.py`,
   and wait for all required CI checks before merging.

### Bumping a capped major version

When a new major ships (e.g., `numpy 3.0`), bump the cap in `requirements/requirements.txt` (or `requirements-full.txt`) **intentionally** after verifying the breaking-changes list:

```bash
# Edit requirements/requirements.txt: change numpy>=1.24.0,<3  →  numpy>=1.24.0,<4
# Then:
make update-deps   # upgrades, runs tests, re-locks
```

Eleven packages have an explicit upper bound today: seven in `requirements.txt`,
four in `requirements-full.txt`. The table gives the reasons for four.
`jsonschema` and `parsuricata` have theirs in the runtime tables above.
`yara-python`, `pysigma`, `PyYAML`, `psycopg` and `spacy` stop at their next major
version; no reason is written down for those caps.

| Package | Cap | Reason |
|---|---|---|
| `numpy` | `<3` | numpy 3.x will remove more deprecated aliases (`np.bool_` etc.) |
| `openai` | `<3` | OpenAI SDK 2.x already had a breaking API rewrite from 1.x; 3.x unknown |
| `sentence-transformers` | `<6` | Each major changed `encode()` return types and model-loading API |
| `transformers` | `<6` | HuggingFace 5.x dropped several `AutoModel` keyword arguments |

`gliner` is held back without a cap of its own. Its releases 0.2.25 to 0.2.30 refuse
`transformers` 5.23.0 and later, and `transformers` starts at 5.25.0 here because of
CVE-2026-145808. The lock therefore holds `gliner` 0.2.24, the newest release without
that limit. A newer one comes back with `make update-deps` once upstream raises it.

`transformers` also installs `kernels`, which replaces model layers with compiled code
downloaded from the Hugging Face Hub, and turns it on by default. `pipeline/__init__.py`
sets `USE_HUB_KERNELS=NO`; an operator who wants it sets `USE_HUB_KERNELS=YES`.
