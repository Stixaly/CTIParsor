# Web UI

A tour of the analyst interface, page by page. Screenshots are in the
[README](../README.md#screenshots).

**Browsers.** The UI's styles are built with Tailwind CSS 4, which needs
Chrome or Edge 111, Safari 16.4 or Firefox 128, or later (all from 2023–2024).
An older browser skips the parts of the stylesheet it does not support
(cascade layers, among them Tailwind's reset), and the pages look off.

## Signing in

With `AUTH_MODE=off` (the default) the interface has no sign-in page and no user menu. With
authentication on, an address you open without a session goes to `/login?next=<the page>`. The page
shows a username and password form when local accounts are on, and a "Sign in with your organisation"
link when an identity provider is configured. After a sign-in you land on `next` when it is a path of
this site, else on the dashboard. A wrong password reads "Invalid username or password."; five failures
for a username lock it for 15 minutes, and the page says how long to wait. The sidebar shows your name
and role and a "Sign out" button (the Review page has no sidebar: sign out from the dashboard). The interface hides what your role cannot use (no "New report" for a
reader; Policy and Settings only for an admin; a reader's report opens read-only, see "Reader" under the
Review page); the server refuses it in any case. When the session
ends while you work (it lasts 12 hours from the last request), the next request takes you back to the
sign-in page and then to where you were.

## Access and My tokens

With authentication on, every user has a "My tokens" page (sidebar): the tokens made for their own
account, a form to create one (a name, and 1 to 365 days, 90 by default) and a Revoke button. A new token is
shown once, in a box with a Copy button and the warning that it will not be shown again; the page keeps
only its name, dates and last use. A token carries its user's role.

An admin also has an Access page. The Users table lists every account with its role, source (local or
identity provider), state and last sign-in. From it an admin creates a local user (username, display name,
role, a password of 12 characters or more), changes a role, disables or enables an account (disabling asks
first, ends the user's sessions and revokes no token), and sets a local user's password (it ends their
sessions, revokes their tokens and lifts their sign-in lock). A change of role ends their sessions and
revokes their tokens. Your own row cannot be disabled or demoted. The Tokens table lists
every token, creates one for a user and revokes one (it asks first). The server's error messages are shown
as they come. With `AUTH_MODE=off` neither page exists.

## Workflow

```
Ingest — one of three (ADR-0029)
  │   File   drag-and-drop or file picker (PDF/DOCX/PPTX/XLSX/CSV/HTML/TXT/MD, 50 MB)
  │   Paste  plain text, Markdown, or HTML source — markup is stripped
  │   URL    headless Chromium renders the page server-side; the PDF is
  │          archived for review, its DOM text is what gets ingested
  │
  ▼
Processing  ─── Real-time 5-stage progress bar (SSE)
  │               Stage 1: Ingestion   → chars + chunks
  │               Stage 2: Extraction  → IoCs + NER counts
  │               Stage 3: LLM         → chunk N/total (live)
  │               Stage 4: STIX mapping (+ 4b graph completion)
  │               Stage 5: Validation
  ▼
For Review  ──►  Reviewing  ──►  Completed
  (Kanban)       (Review page)   (Graph + Download)
```

A report whose bundle Stage 5 refuses (the STIX 2.1 JSON schemas, ADR-0084) does not reach Completed, and its bundle is not served. Finalize, the Graph page and the download show the refusal and its first errors, where they used to show a bundle that was not built yet. A rebuild that passes clears it.

## Review page

Five view modes toggled at the top of the document pane:

| Mode | Content |
|---|---|
| **Text** | Annotated source text — entity occurrences highlighted by type, click to focus in marginalia, keyboard shortcuts |
| **Preview** | Rendered markdown — VS Code-like typography (headings, tables, code blocks, task lists). Works on all file types; most useful for `.md` reports |
| **Source** | The original file, rendered inline for every supported format: **PDF** (pdf.js pages), **HTML/HTM** (sandboxed iframe), **TXT/MD** (raw source). PDF and TXT/MD carry the same entity highlights as the Text view and support click-to-locate; **DOCX** falls back to a download link (no browser-native rendering) |
| **Detections** | Sigma rules **ranked by this report's own technical content** — hashes, domains, binaries, paths, registry keys, CVEs — and by platform, each with the evidence behind its rank (ADR-0014) |
| **Table** | The report's entities and relationships as a filterable, sortable triage table — state, provenance, citation per row — with checkbox selection (the header checkbox selects the shown, filtered rows only) and bulk accept/reject/reset over that selection (#718, ADR-0127) |

**Top bar exports:** **Summary · MD** downloads a readable Markdown synthesis of the report (`<report>_summary.md`: identity and TLP/PAP, provenance, review state, what ships in the STIX bundle with the quoted evidence, what does not ship, coverage limits — ADR-0114, #695), and **Summary · HTML** opens the same synthesis as a printable HTML page in a new tab (Ctrl+P there). Both are reads, so a reader sees them too; a bundle Stage 5 refused answers 409 to both, as it does to the bundle download.

**Stages that did not run.** A stage of the job's stage report that failed, was degraded, or was refused by the egress policy is listed with its reason in a panel under the top bar. A degraded stage ran, but its output is incomplete (a missing optional dependency, a page the OCR could not read; #982), and the panel shows it in view with its reason, as for a failure ("Stage 3 — LLM enrichment: skipped — TLP:AMBER forbids sending the report to anthropic ..."). A stage refused by the TLP egress policy (ADR-0097) is marked and the panel says what to do: mark the report CLEAR or GREEN if that is allowed, or configure a local model. The ordinary skips (a disabled stage, one with nothing to do) are under “Run details”, below. The New report dialog gives the same warning before the import, under the TLP picker, and does not block it.

**Read in part.** When a bound made a stage read the document only in part (#940, ADR-0110 — spaCy's character cap, the document-level prompt ceiling, the figure cap, a candidate cap, GLiNER's token limit), an amber warning panel under the stage refusals lists each cut with its quantities ("Stage 2 — regex IoCs: spaCy NER read 100,000 of 412,300 characters (SPACY_MAX_TEXT_CHARS=100000)"). It is a warning, not an error: the stage ran, and an empty result at the end of the document may mean "nothing there", not "never read". Nothing is shown when no bound cut.

**Passages to check.** A long report is read by the model passage by passage, and some passages are not (#1381). A bar lists them, counted by reason, and the Text view marks them, with a sign in the margin of their paragraph. **Previous** / **Next** (`Shift+N` / `N`) go from one to the next; the filter shows **Not read** (by default) or **Read, nothing found**. What a neighbouring passage did read is not counted as unread. The bar only reads: nothing is sent to the server, and no passage is read again.

| Reason shown | Meaning |
|---|---|
| Too short to be sent to the model | the passage is under the size the model is asked about |
| No indicator and no known name in it: not sent to the model | the filter before the model found nothing to ask about |
| …: only techniques were looked for | not sent for indicators, names or relationships; the technique selection ran |
| The model did not answer | the provider request failed |
| The model's answer could not be used | an empty or unreadable answer |
| Reading it stopped on an error | the passage raised an error |
| Read, nothing found | the answer was read and nothing was kept from it: it held nothing, or the checks of Stage 3b removed all of it |

When no passage was read in full, the bar says so once and marks nothing. A passage whose position was not recorded is counted, with no jump to it. A report analysed before this record says that it was not recorded, never that everything was read. A separate line gives the result of the whole-document pass (3doc): it can fail when every passage was read, and the reverse.

**Run details.** One folded line under the warnings says how the run went: the stages skipped, the run configuration and the volumes of each stage. A click opens it and shows, in a panel that scrolls on its own, the reason of each skip, the recorded configuration (ADR-0112), and what each stage put out and removed (ADR-0109). What changes how the result is read stays in view without a click: no LLM, a failed, degraded or refused stage, a partial read, a removal without a recorded reason.

**Relationships rail.** The rail at the bottom is folded to its header while the report has no relationship, so the report keeps the space; its arrow opens it, "New" works from the folded header, and it opens by itself when a first relationship is added. Once you fold or open it yourself, your choice stays.

**Entity interaction:**
- Entities highlighted inline with type-colour coding
- Click a mark in the text → scroll + focus in the marginalia panel
- Click a card in the marginalia → scroll + highlight in the text
- Entities not found verbatim in text (e.g. LLM-paraphrased campaign names) → brief "not found" hint displayed

**Keyboard shortcuts:**

| Key | Action |
|---|---|
| `J` / `↓` | Next pending entity |
| `K` / `↑` | Previous pending entity |
| `A` | Accept focused entity |
| `R` | Reject focused entity |
| `U` | Reset to pending |
| `N` / `Shift+N` | Next / previous passage to check |
| `G` | Open STIX graph |
| `C` | Open the detection-coverage page |
| `F` | Finalize the bundle — once the review is completed, download it |
| `?` | Show shortcut help |
| `Esc` | Close the help, the drawer, and clear the focus |

A key pressed with Ctrl, Cmd or Alt held is ignored, so the browser's own shortcuts (Ctrl+C to copy, Ctrl+F to find) keep working. So are keys typed in a form field.

**Entity states:**
- **Pending** (default) — included in bundle (mode `all`); left out of the **Accepted only** export
- **Accepted** ✓ — by you, or by the auto-accept policy (90 % and above, marked `auto`); included in both exports. Correcting an `auto` row (its type, its name, its verb, its dates) makes the acceptance yours
- **Rejected** ✗ — excluded from bundle

**Exporting (ADR-0111, #929/#930).** Once the review is completed, the top bar offers
three downloads: **Download STIX** (every element that ships, reviewed or not — the stored
bundle's mode) and **Accepted only** (only elements with a recorded positive decision,
yours or the auto-accept policy's, built on demand with `?mode=reviewed_only`; its tooltip
says how many were accepted automatically and read by nobody, and its label how many pending
entities and relationships will be left out, from `GET /api/jobs/{id}/bundle/meta`).
A third download, **Human-reviewed only** (`?mode=human_only`), keeps only what an analyst
accepted, plus the objects of a STIX bundle supplied for enrichment. Nothing accepted
automatically, inferred or pinned is in it, so it is empty until someone reviews the report.
Next to them, a chip shows the stored bundle's Stage 5 verdict (**Validated** /
**Unverified** / **Unknown** / **Refused**): the same verdict travels in the downloaded
file (`x_ctiparsor_validation` on the Report), and the export mode in
`x_ctiparsor_export_mode`. Downloading an **unverified** or **unknown** bundle asks for a
confirmation first; an **unknown** one (built before verdicts were stored) also offers a
**Revalidate** button, which rebuilds and re-judges the bundle (a quick finalize) instead
of leaving it in that state. A **refused** bundle is not served (409) — the chip says so
and a rebuild that passes clears it. Each object of the bundle carries
`x_ctiparsor_review_status` (`human` / `automatic` / `unreviewed`), and the Report carries
the per-state counts (`x_ctiparsor_review_summary`).

When the stored bundle is older than the review (a rebuild that failed, an edit made from
another page), the page says **Bundle outdated** as soon as it opens and offers no download
until the bundle is rebuilt; a download from the dashboard or the graph asks for a
confirmation, and the OpenCTI and TAXII exports are refused (409).

**Held for review** (ADR-0082): a relationship Stage 3d could not decide, or a technique Stage 3f's selection could not, is stored pending with a `held` chip whose tooltip says why (the verification call failed, the answer said nothing about it, its quote is not in the text…). A malware, tool, threat actor or campaign that the report only names to say it was **not** observed is held too, with that sentence. Unlike other pending rows it is **not** in the bundle until you accept it, and only on its own card: accepting a type, a group or a selection skips it, and auto-accept never takes it. Rejecting a group may include it.

**The percentage on a relationship** is the score it was produced with. The STIX confidence of the export comes from it, at most 89 when no sentence is quoted (ADR-0134). It is not the chance that the link is right, and a relationship never waits for review because of it (ADR-0154): read the quoted sentence.

**Auto-accept:** when a job finishes, the worker accepts its entities with confidence ≥ 90% and records them as `auto_policy` (ADR-0058); opening the page writes nothing. A banner shows the count with an Undo option, and each card carries an `auto` chip. About one in ten of those entities (`REVIEW_CONTROL_SAMPLE_RATE`, default 0.10) is left pending with a `confirm` chip: your verdict on it measures how often auto-accept is right (`GET /api/thresholds` → `auto_accept_audit`).

**Saving your decisions:** each decision is sent to the server as it is made, and the page shows it at once. The page keeps your copy of a row only while its request is unanswered; once the server answers, the page shows the server's copy again, so a decision another session made appears after a refresh. If the server refuses a decision (403, 500, or no connection), the row goes back to the server's copy and a line appears above the document: the message, a **Retry** button (for the newest decision on that row), and **Dismiss**. A single-card refusal also raises the browser alert, as before. **Undo all** on the auto-accept banner sends one request per card: if some fail, the cards the server still holds as accepted stay accepted on screen, and the line says how many were not undone. A group or type action is applied by the server in one request; if it fails, its cards go back to the server's copy and the line offers a retry. A refusal of an earlier decision on a card, overtaken by a newer one, shows a line without a retry: the newer decision stands.

**Reader (read-only, ADR-0097):** a reader opens every report, and the Review page shows it with no control that changes it. There is no Accept, Reject, Change type, bulk accept or reject (by type, by group, by selection), no Undo of the auto-accept, no relationship creation or edit, no date edit, and no Complete Review. The Detection rules download is not shown either, since an analyst's export. Keys `A`, `R`, `U` and `F` do nothing, and the help overlay does not list them. The text stays readable, with the Text, Preview, Source, Detections and Table views (in the Table view a reader gets no accept/reject column), the Graph and Coverage pages, the bundle download once the report is completed, and the Summary · MD / Summary · HTML exports (ADR-0114). On the Dashboard a reader's "Analyse" opens a "For review" report without moving it to Reviewing, and no card has a delete button. A reader who asks the server for a write anyway gets a 403 (docs/api-permissions.md). Analysts and admins see the same page as before.

**Long reports:** the lists stop at 5,000 entities and 5,000 relationships. The filter rail and the relationship panel then give the number loaded and the total, and the actions by type are refused.

**Drag-to-relate:** Drag from one entity mark to another → opens relationship creator pre-filled with source and target. Text selected on the way is ignored; a drag that starts in a mark and ends in plain text is a text selection.

**Shift-click:** Shift-click two entity marks → opens relationship creator.

**Text selection:** Select text spanning two entities → opens relationship creator with the selected text as evidence. Select any other text of the Text view → adds it as an entity, and the selected occurrence becomes its first mention, with its sentence, whatever name or technique you give it, also in the bundle when it ships under its ATT&CK name (#1396). A defanged address (`evil[.]com`) is stored clean. If the report on the server no longer holds that text there, nothing is created and the page says so. A selection that includes the title, and an entity typed in the relationship creator, have no citation.

## Enrich mode (ADR-0090)

The New report modal offers a second pipeline when the server runs with
`STIX_ENRICHMENT_ENABLED` on, which is the default (`GET /api/baselines/status`
reports it; `STIX_ENRICHMENT_ENABLED=false` turns it off):

- **Full extraction** (the default): CTIParsor builds the bundle from the report alone.
- **Enrich an existing STIX 2.1 bundle**: CTIParsor merges what the report adds
  into a bundle you already hold. What the bundle holds is shown, not duplicated.

**In the modal.** Add the bundle as a `.json` file, by drop or by browsing. The
modal shows its name and size, with **Change** and **Remove** buttons, disabled
while it reads the bundle (**reading the bundle…**) and while the job is created.
It reads it at once through `POST /api/baselines/inspect`, which stores
nothing, and shows what the job would keep: the objects by type, the objects
outside the report's scope, the dangling references, the excluded objects with
their reason, and the warnings. The preview does not run the STIX JSON schemas:
they run when the job starts, and an object they refuse is left out then. A
bundle with several reports asks which one to enrich. The bundle's minimum TLP
and PAP are preselected, and a weaker level is disabled, because a lower marking
would weaken what the bundle already says. Switching back to full extraction
removes the bundle, and a level the bundle set is unset again. The submit button
names the step still missing: **Add the STIX bundle to continue**, **Fix the STIX
bundle to continue** (its inspection failed), **Choose the report to enrich**,
or, once the source is ready, **Set TLP & PAP to continue**. Otherwise it reads
**Create job**.

**On the Review page** (enrich jobs only):

- The ribbon has two enrich lines: `Already in STIX:` counts entities, and
  `Relationships: in STIX` counts relationships. Both count against the bundle:
  in STIX (the extracted rows that match a bundle object, plus the bundle objects
  found in the text), STIX only, and + New.
- The filter "Any source · + New · In STIX · STIX only" sits in the margin notes
  and in the relationships rail. A row you add by hand counts as + New.
- Badges: `+ new` (CTIParsor adds it), `in STIX` (the bundle already holds it),
  `STIX only` (from the bundle, not in the report text). A row from the bundle
  also carries the source chip `STIX` on its expanded margin card, with the
  tooltip "From the analyst's STIX 2.1 bundle".
- For a `STIX only` entity, the "not found" hint names the bundle, not the report:
  `"<value>" comes from your STIX bundle; it is not in the report text`.
- The `in STIX` badge of a relationship whose two ends are both `STIX only` rows
  says, in its tooltip, that its ends were matched through the bundle's names, not
  found in the text.
- A row from the bundle can be accepted or rejected. Its type, and for a
  relationship its verb and dates, are read-only: the server refuses an edit
  to them with 409, and the change belongs in the source bundle. The hover
  chip's "Change type" is off for them too.
- A banner says when the bundle already covers everything CTIParsor found.

**On the Graph page** (bundle view of an enrich job; the **Against your bundle**
button appears only there):

- An object your bundle supplied has a thin outer ring. The origin legend
  counts them as "From your STIX bundle" and "Added by CTIParsor".
- A relationship from your bundle is a link kind, "From your STIX bundle".
- **Against your bundle** opens a panel with four groups:
  - **Added by CTIParsor**: the objects and links that ship and were not in your
    bundle.
  - **Matched to your objects**: a CTIParsor object, and the object of yours that
    ships in its place.
  - **Left out of your bundle**: a rejected object, or an object whose reference
    left, named by that object; the report when none of its references ships, so
    it is not re-issued; the intake exclusions, with "and N more" past the listed
    ones. A note says that a rejection removes the object from this bundle only,
    because OpenCTI's upsert never removes a reference. The Differences panel
    lists the same objects with their reasons.
  - **Your report, re-issued**: the Report under its own id, with the references
    it adds and removes.
- A row imported from your bundle is joined to its object by STIX id, so a
  freshly built enrich bundle shows no ghost and no "out of date" for it.
- A relationship imported from your bundle cannot be deleted here: its Delete
  button is disabled and says to reject it in the review. If the server refuses a
  delete, the editor shows "Not deleted:" with the reason.

**On the dashboard**: an enrich job's card carries an **Enrich** badge.

**Dropping files**: a report and a STIX bundle dropped together, on the dashboard
or in the New report modal, open the modal in enrich mode with both. The bundle
is told apart by its content: a `.json` object that says `"type": "bundle"` in
its first 64 KB or its last 4 KB (UTF-8, or UTF-16 with its byte-order mark);
the modal's size limit (the `max_bytes` the status reports) then applies. A
bundle alone keeps the pasted text, and a chosen report stays. The modal names
every `.json` it does not use: one that is not a STIX bundle, and any bundle
after the first (one per job). With `STIX_ENRICHMENT_ENABLED` off, the modal
says the bundle was not used; when the server's status cannot be read, it says
that instead.

## Graph page

Custom **d3-force SVG graph** (not the OASIS stix-visualization iframe):

| Feature | Details |
|---|---|
| **Node icons** | Official OASIS STIX 2.1 icons (White/normal/SVG) for all SDO types; lucide-react stroke paths for SCO types (IPv4, Domain, URL, …) |
| **Layout modes** | Force (physics simulation) · Hierarchical (tier-based) · Radial (BFS from root) |
| **Type legend** | Click to toggle visibility · Double-click to solo a type |
| **Node search** | Search by name or type, jump-animate to result |
| **Relationship editor** | Accept / Reject / Reset / Delete relationships in the side panel; Add new relationships with evidence text. A relationship from your STIX bundle cannot be deleted (Delete is disabled, with the reason) |
| **Merge / split entities** (review view, analyst, #704 / ADR-0126) | A node's panel offers **Merge into…** and **Split…**, and dragging a node onto another opens the merge. Both open a panel that previews the effect before sending it: how many links are rewired, which become self-loops (deleted and listed), duplicate link groups after the operation, and any conflict (types differ, or a row of your STIX bundle would be touched). Confirming calls `POST …/relationships/merge` or `…/split` with the revision the page loaded (`expected_revision`): if another session edited the rows in between, the server answers 409 and the panel shows it — nothing is overwritten silently. After the operation the graph redraws and the bundle rebuild is scheduled like any review edit |
| **Origin legend** (enrich jobs, bundle view) | Counts the objects from your STIX bundle (thin outer ring) and those added by CTIParsor |
| **Against your bundle** (enrich jobs, bundle view) | Panel: added by CTIParsor, matched to your objects, left out of your bundle, your report re-issued (see Enrich mode) |
| **Labels** | Toggle all labels; strategic nodes (tier 0–1) always show labels |
| **Fit button** | Animate to fit all nodes in viewport |
| **Download** | Download STIX bundle directly from the graph page (a pending rebuild runs first) |
| **Bundle view** (default) | The bundle that ships (ADR-0061): links coloured by why they exist — from the report, from your STIX bundle, Stage 4 mapping, policy rule, ATT&CK reference, inferred — rows Stage 4 rewrote in amber, rows and entities it dropped drawn as hollow dashed ghosts with the reason, and a **Differences** panel listing everything dropped, rewritten, merged, or not yet rebuilt |
| **Review view** | The stored rows the analyst edits, each marked with its fate in the bundle; a link's panel jumps to it in the bundle view |
| **Auto-rebuild** | Every link edit schedules a quick finalize (4 s debounce), as on the Review page |

**Reader (read-only, #807):** a reader opens the graph in both views, with its filters, the **Differences** and **Against your bundle** panels and **Download STIX**. The **Edit links** button and the relationship editor are not shown, and no **Rebuild** or **Build it now** button is shown either: linking and rebuilding the bundle are analyst writes, and the server refuses them with 403. The **Merge into…** / **Split…** operations and the drop-a-node-on-another gesture are not offered either; the merge/split endpoints answer 403 to a reader as well. A notice that the bundle is out of date, or was never built, stays, without its button.

## Policy page

Reached from the **Policy** entry in the sidebar (`/policy`) — a global setting,
not a per-report one. It edits the relationship policy the pipeline applies at
Stage 4: which `source → verb → target` triples are **pinned** (the analyst
states the link, and the pin always wins over anything inference produces) and
which are left on **auto**.

- **Enforce my model / Full auto** — the `global` switch. On auto the rule list
  is ignored entirely.
- **Pinned links** — the rule table: add, filter by type or verb, enable or
  disable each triple.
- **Pin budget** — how `max_pinned_edges` is split between rules
  (`fair-share` by default, `sequential` for the legacy behaviour).
- **Evidence gate** — the `pin_evidence` window: how many sentences apart two
  objects may be and still be pinned together.
- **Completion** has no editor here. The page sends the `completion` block back
  unchanged on save (`frontend/src/pages/Policy.tsx`), so a block set through the API
  survives. The Stage 4b toggles (`alias`, `reference`, `transitive`, `long_distance`,
  `fuzzy_alias`, `semantic_alias`, `max_new_edges`) are set through the API, see
  [Relationship policy](api.md#relationship-policy).

Each field the page edits maps onto the payload documented under
[Relationship policy](api.md#relationship-policy); the page is a typed editor over it,
and the last run's per-rule accounting is read back from
`/api/relationship-policy/last-run`.

## Coverage page

Per-report **detection-coverage matrix** (`/coverage/:jobId`). The report's
extracted ATT&CK techniques are laid out in ATT&CK-tactic columns, but only an
enterprise-domain technique gets them: a mobile, ICS or CAPEC technique, and an
id the index lacks, go to the **Other** column (ADR-0025). Cells are coloured by
a **readiness score** (not lab validation):

| Score | Meaning |
|---|---|
| 3 — Corroborated | a rule tagged with the technique exists in **≥ 2** corpora |
| 2 — Covered | a rule tagged with the technique exists in **1** corpus |
| 1 — Telemetry only | reserved for an ATT&CK data-source mapping with no rule; nothing computes it yet, so no cell shows it |
| 0 — No coverage | technique extracted, no rule |

The score follows the rules' ATT&CK tags, but the rules listed under each
technique are only those that hold a value the report contains (ADR-0030). A
cell can therefore read *Covered* and list no rule: a rule carries the tag,
none matches this report. Rules promoted from the Review page's **Detections**
tab join the selection in a group of their own. A banner makes the
"readiness ≠ validation" distinction explicit.

The page header shows the ATT&CK release the API runs (`ATTACK_RELEASE`), as
`ATT&CK {release}`. Technique names and tactics come from that release's index,
read from `GET /api/attack/index` (ADR-0087; see
[ATT&CK release](configuration.md#attck-release)).

Below the matrix, the selection table and the export panel build the ZIP of
rules to deploy. The artifact view of ADR-0025 — coverage scored per hash,
domain or path rather than per technique — is not on this page; it is served by
`GET /api/jobs/{id}/coverage/artifacts`. Walkthrough:
[docs/detection-coverage.md](detection-coverage.md).

## Settings page

Manage **detection-rule corpora** (`/settings`): list configured Sigma repos with
live rule counts, add a repo (written to the gitignored local overlay), remove /
disable one, and **Rebuild index** to re-ingest the local clones. See
[Detection coverage](detection-coverage.md).

## Installation page (ADR-0112)

`/install`, in the sidebar for every signed-in role. It reads
`GET /api/llm/diagnostic` ([api.md](api.md#install-diagnostic-adr-0112))
and says what runs on this installation and what is skipped and why: the LLM
provider and whether it is configured (with the *names* of the missing
settings, never their values), whether the configured model answers (probed on a
local server only), whether the image probe passed, whether the default marking
may leave for the text and figure providers, and whether Stage 3 would run. It
then shows the **qualified configuration of ADR-0159** as a block to copy, with
the link to [docs/configuration.md#qualified-for-10](configuration.md#qualified-for-10).
The route answers no secret, so the page shows it as it is.

The same state is visible without opening the page (issue #939): a banner on the
**dashboard** while Stage 3 would not run on the installation, and a banner on
each **report** whose Stage 3 did not run (from its stored stage report), both
naming what the result is missing — technique selection, LLM relationships,
figure reading — and linking to this page. The review page also folds in the
run's own configuration (the allow-listed environment and models it ran with,
ADR-0094 item 13) under “Run details”, in “Run configuration”.

The page starts with **Evaluated by** (#1442): which process computed the
probes. `this process` when the API evaluates them; `the worker, <time>` when a
worker publishes them, with a warning when that answer is old, a note while a
worker runs but has published nothing, and an error when no worker runs (queued
reports wait). When several workers run, each one is listed with its state, and
a warning names the fields on which they disagree. **Refresh** asks the worker
to evaluate again (`POST /api/llm/diagnostic/refresh`). On a worker, the page
then reads the diagnostic every 2 seconds for at most 20 seconds, and says the
worker has not answered yet if no new answer arrives. A refused request (for
example, too many in a minute) appears in an alert, and the data on screen stays.

The probes say why they fail (#1443). The text probe words its status: the
server answers but does not serve the model, lists no model, refuses the access
(HTTP 401 or 403), gives no answer within the budget, cannot be reached, answers
an HTTP error, redirects, or sends something that is not a model list. An older
server that sends no status keeps the former wording. The image probe uses the
same words and adds that the model does not read images, or that no vision model
or backend is named. It also says where the vision model comes from: set by
`VISION_MODEL`, inherited from `VLLM_MODEL`, or the provider's default. A model
the server lists is shown under “Models the server lists (N)”, and listing a
model never means it reads images. When the server suggests a model id for a
name that does not match, the page shows `VARIABLE=value` with a **Copy**
button. Nothing is applied: change the value in `.env`, then restart the worker.

**Inference test** (#1445) asks a worker to call the text model and the vision
model once, now. The section says what is sent: one short fixed instruction and
one image generated for the test, and no report. The page reads the last test
when it opens and sends nothing by itself. Only an administrator sees the
**Run the test** button (`POST /api/llm/inference-test`); the other roles see
the last result and a sentence saying so. Each step is shown in its own block,
**Text** then **Image**, with its result in words (Succeeded, Failed, or Not
run), the provider, the model, the duration, the cause when it did not succeed, and whether the output
was structured. A step the settings disable, or the TLP policy refuses, is
**Not run**: neither a success nor a failure. An image step whose probe is
waived by `VISION_ASSUME_CAPABLE` says that its result comes from a real read of
the image. While the test is queued or running, the page reads it every 2
seconds, and stops at the end of it or after three failed reads in a row. A
result of an earlier request is never shown as the result of the new one; a later
request, from another administrator, is followed instead. If no
worker takes the test, or the worker stops, the test is **expired** and the
button runs it again. A refused start (403 for a non-administrator, 409 when no
worker runs or a test is under way, 429 within 30 seconds of the last test's
end) appears in an alert, and the last result stays on screen.

**Provider and model** (#1450), at the top of the LLM settings on the Settings
page, is for administrators. Off, the deployment's `LLM_PROVIDER` and its model
apply. On, the form lists the providers the deployment allows
(`LLM_ADMIN_PROVIDERS`), each with its host, whether it is local or remote, and
what the worker lacks to call it. The models a local server lists are suggested,
and a name can be typed. The address and the keys are not shown and cannot be
changed there. **Test this provider and model** runs the inference test above on
the pair typed, before it is saved. A new pair can be saved only when its text
step succeeded less than 15 minutes before; the image step is shown and does not
block. If the deployment withdraws the provider in use, the form says that new
analyses fail until another choice is saved.

**Figures** and **OCR** (#1452) follow, each on its own block, because each
fails for its own reasons. *Figures* sets the provider and the model that read
the images of a report: `auto` follows the text provider, `none` reads no
figure. **Test the figures' provider and model** asks a worker to read a test
image. A new pair can be saved only when that read succeeded less than 15
minutes before. Both test buttons send the two pairs on screen, because the
server keeps only the last test. *OCR* sets the language of the scanned pages
and shows whether the worker's Tesseract is ready. It suggests the languages
already installed; none is downloaded. A language that a running worker lacks is
refused. The Installation page shows the same OCR state, with the language and
the page limit of the deployment.

The dashboard banner names its cause in the headline (#1442): “No worker is
running”, “The worker has not reported its LLM state yet”, “No LLM is
configured” when the provider lacks its key, or “The LLM stage would not run”
when the provider is configured but the marking or another check refuses it.

## Where the types, the API client and the hooks live

For a developer changing the frontend (`frontend/src/`):

- `types/index.ts`: the shapes of the JSON the API returns, and the constants the UI shares with it.
- `api/client.ts`: one exported function per API endpoint; errors are thrown from its shared request helper.
- `hooks/useSSE.ts`: the progress stream of one job (`stage`, `partial_graph`, `done`).
- `hooks/useRuleSelection.ts`: the coverage rules selected for export, per job.
- `hooks/usePromotedRules.ts`: the rules promoted from the proposed detections, per job.
- `hooks/usePref.ts`, `hooks/useCoverage.ts`, `hooks/useAttackIndex.ts`, `hooks/useMitreSearch.ts`: the other hooks.
