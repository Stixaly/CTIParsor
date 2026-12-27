# CTIParsor

**Turn unstructured CTI reports into validated STIX 2.1 bundles, with the evidence behind every claim.**

CTIParsor ingests threat-intelligence reports (PDF, DOCX, PPTX, XLSX, CSV, HTML, TXT, Markdown, pasted text, or captured URLs), extracts observables, threat actors, malware, tools, campaigns, CVEs, and MITRE ATT&CK techniques, verifies LLM claims against verbatim source quotes, maps detection coverage against local Sigma, Suricata, and YARA corpora, and exports validated **STIX 2.1** bundles for OpenCTI.

> [!NOTE]
> **Published & measured limits:** The 1.0.0 release was qualified with one analyst, local vLLM, and OpenCTI 7.260930.0; the shipped Anthropic default was not qualified, and MISP is not supported in 1.0. See [Support Policy & 1.0 Promises](support-policy.md#capabilities-implemented-qualified-limits) and the [Evaluation Protocol](eval/README.md) for what is measured and what remains unmeasured.

## Quick links by role

| Profile | Start here |
|---|---|
| **Operator / Self-hoster** | [Docker](docker.md) · [Deployment](deployment.md) · [Configuration](configuration.md) · [Operations & Backups](operations.md) · [Drop Folder](inbox.md) · [Upgrading](upgrading.md) |
| **CTI Analyst** | [Web UI & Enrich Mode](web-ui.md) · [Review & Triage](review-triage.md) · [Related Reports](related-reports.md) · [Detection Coverage](detection-coverage.md) |
| **Integrator / Automation** | [REST API Guide](api.md) · [API Permissions](api-permissions.md) · [STIX 2.1 Output & OpenCTI](stix-output.md) · [Recorded Contracts](contracts.md) · [OpenAPI Contract Snapshot](../contract/openapi.json) |
| **Contributor / Architect** | [Architecture](architecture.md) · [Extraction Pipeline](pipeline.md) · [Development](development.md) · [Testing](../TESTING.md) · [ADRs](adr/README.md) |

## Interface preview

| Dashboard & intake | Review workspace |
|---|---|
| ![Dashboard — upload and kanban board](screenshots/homepage.png) | ![Review workspace — annotated entities, marginalia and relationships](screenshots/review-page.png) |

More captures: [Screenshots](screenshots/README.md).
