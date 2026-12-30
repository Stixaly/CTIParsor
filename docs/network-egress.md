# Network egress

Every connection CTIParsor opens to another host, read from the code. [SECURITY.md](../SECURITY.md)
gives the promise in short; this page gives what is needed to check it.

- **Report content** is the text of a report, the images of its figures, the names found in it
  and the bundle built from it.
- **"Local"** is an address on the loopback or a private range, or a name listed in
  `LLM_LOCAL_HOSTS` (`localhost`, `ollama` and `host.docker.internal` by default), with no
  proxy in between. A listed name is resolved and must give loopback, private or
  100.64.0.0/10 addresses only; otherwise, or when it does not resolve, it is external (put the
  server's private IP address in the base URL). The HTTP client resolves the name again when it
  connects, so an answer that changes in between is not seen: list only names you trust. A model
  server that a team shares at a private address is local for this rule.
- **The TLP rule** ([ADR-0097](adr/0097-1-0-is-a-shared-service-for-one-team.md)): a CLEAR or
  GREEN report may go to any configured provider, any other only to a local one. A report
  without a marking takes `STIX_TLP`, AMBER when unset.
- **No flow has a PAP rule.** The PAP marking is written in the bundle and restricts nothing here.

## Flows that carry report content

| Flow | Default | Started by | Sent to | What is sent | Rule | Refused | Unreachable |
|---|---|---|---|---|---|---|---|
| Text model: Stage 3, its checks, and the search for distant relations (Stage 4c, off by default) | `LLM_PROVIDER=anthropic`; without a key nothing is sent | an analysis | the provider | passages of the report, names already found | TLP rule, before any call; the second provider of a consensus is checked on its own | the stage is skipped, its report says why | the report says how many passages were not analysed; Stage 3 fails when no answer could be used |
| Figures, Stage 1f | `VISION_PROVIDER=auto`: the provider of the text | an analysis of a PDF with figures | the provider | images of the figures, each with up to 1,200 characters of its page and the first 600 of the report | TLP rule, before any call | the stage is skipped, its report says why | the stage is skipped when the model does not answer the first check; later, the figure is kept with its error |
| OpenCTI export | off: no destination registered | an analyst | a destination an administrator registered | the validated bundle; for a draft, a request that creates the draft first | `max_tlp` and `max_pap` of the destination, against the markings of the report and those written in the bundle | 409 `tlp_too_high` or `pap_too_high`, nothing sent | tried again, then the export is marked failed |
| OpenCTI preview | as the export | an analyst | the same destination | names and aliases of the objects | the same | the same | the preview answers `unverified` |
| TAXII push | off: `TAXII_SERVER_URL` is empty | an analyst, or `main.py --push-taxii` | one collection | the validated bundle | `TAXII_MAX_TLP`, GREEN by default, against the same two markings; an unknown one is refused | 409, nothing sent | 502 |
| `scripts/probe_vlm_figures.py` | run by hand | an operator | Ollama, or Anthropic with `--backend anthropic` | whole pages of a PDF, as images | TLP rule, with `--tlp` or `STIX_TLP` | exit code 2, nothing sent | the error is printed for the page |
| Evaluation tools: `python -m evaluation`, measuring scripts of `scripts/` | run by hand | a developer | the configured model | the documents of the evaluation set | **the TLP rule is not applied by all of them**: use documents the provider may receive | depends on the tool | depends on the tool |

## Flows that carry one value of a report

| Flow | Default | Started by | Sent to | What is sent | Rule | Unreachable |
|---|---|---|---|---|---|---|
| CVE lookup, Stage 2f | off: `CVE_ENRICHMENT=false` | an analysis | `cve.circl.lu` | the CVE ids of the report that are not in the local cache, 25 at most per analysis | none | the lookups of the run stop; the ids are asked again by the next one |
| URL capture | needs `CTIPARSOR_CAPTURE_PROXY` | an analyst | the site of the URL, through the proxy | the requests of a browser: the page, what it loads, its redirects | none on TLP; public addresses only | the capture fails; without the proxy, 503 before any lookup, unless `CTIPARSOR_CAPTURE_ALLOW_DIRECT` is set, for development |

A CVE id sent to CIRCL, or the visit of a page, can tell a third party what you are working on.
Leave them off for a report whose subject must not be known.

## Flows without report content

| Flow | Default | Started by | Sent to | What is sent | Unreachable |
|---|---|---|---|---|---|
| Test of a model, install diagnostic | on request | an administrator | the configured provider | a question or an image made for the test, with a random code, and the API key; the diagnostic also asks a local server for its list of models | the test says so |
| OIDC sign-in | off: `AUTH_MODE=off` | a user who signs in | the identity provider | the code, the client id and secret; reads of its configuration and keys | back to the sign-in page |
| Webhooks | off: no webhook registered | a report changes status | an address an administrator registered | the ids of the event and of the report, the status, the time, and a signature | seven attempts in 14 hours, then an administrator can start it again |
| Models | when absent from the cache | the bootstrap, or the first analysis that needs one | `huggingface.co` | the name of the model, and `HF_TOKEN` when it is set | the stage that needs it does not run |
| Detection corpora | on request | an administrator, `scripts/sync_corpora.py`, the bootstrap | the remotes of `detection_corpora.yaml` | the request, with the git credentials of the account that runs it | the previous copy stays |
| Updates of the corpora | on request | `scripts/audit_cti_corpora.py check-updates` | the same remotes | the same | `unreachable` in its report |
| ATT&CK data and warning lists | on request | `scripts/download_attack.py`, `scripts/build_warninglists.py` | GitHub | nothing but the request | the script stops |
| Installation and image build | at install | `setup.sh`, `docker build` | PyPI, the PyTorch index, npm, Debian, GitHub, the image registry, the download site of Playwright for Chromium | nothing but the request | the build stops |

The test of a model follows the TLP rule too, with the default marking.

## Where each connection is opened

| Flow | Code |
|---|---|
| Text model | `pipeline/stage3_llm.py`; the rule is applied by `pipeline/orchestrator.py` (`text_egress`) |
| Figures | `pipeline/vlm.py`, called by `pipeline/stage1f_figures.py` |
| OpenCTI export and preview | `api/routes/export.py`, `api/opencti_client.py` |
| Webhooks | `api/webhooks.py` |
| TAXII push | `api/routes/export.py`, `main.py`, `api/taxii_client.py` |
| CVE lookup | `pipeline/stage2f_cve_enrichment.py` |
| URL capture | `pipeline/web_capture.py` |
| Test of a model, install diagnostic | `api/inference_test.py`, `pipeline/llm_diagnostic.py` |
| OIDC sign-in | `api/auth/oidc.py` |
| Models | `docker/warm_models.py`, `pipeline/model_pins.py`, and stages 2c, 2d and 2e when a model is missing |
| Detection corpora | `pipeline/detection/sync.py` |

## What opens no connection

- **The web interface** loads its fonts and scripts from the application, and shows no image of
  another site. Links to other sites open only when they are clicked.
- **Monitoring:** Prometheus reads the metrics of the application. The usage reports, the
  update checks, the news feed and the plugin downloads of Grafana are off in `compose.yaml`.
- **An install restored offline** sets `HF_HUB_OFFLINE` and `TRANSFORMERS_OFFLINE`: a missing
  model is then an error, not a download. An ordinary install does not set them.

## What proves it

| Claim | Test |
|---|---|
| No text above GREEN to a hosted provider | `tests/test_egress.py` |
| No figure either | `tests/test_egress.py` |
| An OpenCTI export above `max_tlp` or `max_pap` is refused, and its preview before any call | `tests/test_opencti_export.py`, `tests/test_issue_677_pap.py`, `tests/test_opencti_preview_issue_1142.py` |
| A TAXII push above its limit, or with an unknown marking, is refused | `tests/test_taxii_client.py`, `tests/test_taxii_api_and_cli.py` |
| The test of a model follows the TLP rule | `tests/test_issue_1445.py` |
| No webhook to a private address the operator has not named, nor after a redirect, and nothing of the report in it | `tests/test_issue_684.py` |
| CIRCL is not called by default | `tests/test_cve_enrichment.py` |
| No capture without the proxy | `tests/test_web_capture_egress_proxy.py` |
| A corpus remote that is private or not HTTPS is refused | `tests/test_detection_sync.py`, `tests/test_sync_corpora.py` |
| A cached embedding model makes no request, and the figure probe follows the TLP rule | `tests/test_issue_713.py` |

### Checked against a real service

| Flow | State |
|---|---|
| Local text and vision model, shared on a private network | the 1.0 qualification run ([record](releases/1.0-qualification.md)) |
| OpenCTI export | imported and read back on OpenCTI 7.260930.0 (same record) |
| OpenCTI preview | compared with a real import on OpenCTI 7.261215.0 ([measure](eval/opencti-preview-1142.md)) |
| TAXII push | read back from a medallion server when one is given to `tests/test_issue_1044.py`; **not verified** against OpenCTI or another product |
| Hosted text or vision model | **not verified**: only the rule that refuses it is tested |
| OIDC sign-in | **not verified** here against a real provider |
| Behaviour under load and after an interruption | **not verified** (#710) |

**Not verified either:** no test watches the traffic of a whole install from outside. This page comes
from reading the code of CTIParsor, not of each library it uses.
