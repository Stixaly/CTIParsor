"""The minimum role of every operation (ADR-0097, Roles; docs/api-permissions.md).

`(METHOD, path template)` -> `reader`, `analyst`, `admin`, or `open` (no sign-in).
The template is the route's, as OpenAPI writes it (`/api/jobs/{job_id}`).
tests/test_auth_permissions.py fails for an operation of the app with no entry
and for an entry that matches no operation: a new route has to be given a role
here before it can ship.

Two rules are not a single role:
  * `DELETE /api/jobs/{job_id}` is `analyst` here; an analyst may delete only a
    report they imported, an admin any (`api/routes/jobs.py`, `may_delete`).
  * `/metrics` is not in this table. It is mounted outside `/api` (`api/main.py`,
    `_OWN_RULE_ROUTERS`) and has its own rule: a loopback client, or the `METRICS_TOKEN`
    bearer (`api/routes/metrics.py`; docs/api-permissions.md).
"""
from __future__ import annotations

OPEN = "open"

PERMISSIONS: dict[tuple[str, str], str] = {
    ("GET", "/api/health"): OPEN,
    # Sessions (api/routes/auth.py): a sign-in cannot need to be signed in.
    ("POST", "/api/auth/login"): OPEN,
    ("GET", "/api/auth/methods"): OPEN,
    ("GET", "/api/auth/oidc/login"): OPEN,
    ("GET", "/api/auth/oidc/callback"): OPEN,
    ("POST", "/api/auth/logout"): "reader",
    ("GET", "/api/auth/me"): "reader",
    # admin.py: users and tokens. A token route under /api/auth/ only touches the caller's own tokens.
    ("GET", "/api/auth/tokens"): "reader",
    ("POST", "/api/auth/tokens"): "reader",
    ("DELETE", "/api/auth/tokens/{token_id}"): "reader",
    ("GET", "/api/admin/users"): "admin",
    ("POST", "/api/admin/users"): "admin",
    ("PATCH", "/api/admin/users/{user_id}"): "admin",
    ("POST", "/api/admin/users/{user_id}/password"): "admin",
    ("POST", "/api/admin/users/{user_id}/unlock"): "admin",
    ("GET", "/api/admin/tokens"): "admin",
    ("POST", "/api/admin/tokens"): "admin",
    ("DELETE", "/api/admin/tokens/{token_id}"): "admin",
    # attack.py, baselines.py
    ("GET", "/api/attack/index"): "reader",
    ("GET", "/api/baselines/status"): "reader",
    # search.py (ADR-0115, #688): reads only what the job routes already read
    ("GET", "/api/search"): "reader",
    ("GET", "/api/jobs/{job_id}/related"): "reader",
    ("POST", "/api/baselines/inspect"): "analyst",
    # jobs.py
    ("GET", "/api/jobs"): "reader",
    ("GET", "/api/jobs/{job_id}"): "reader",
    ("GET", "/api/jobs/{job_id}/baseline"): "reader",
    ("GET", "/api/jobs/{job_id}/baseline/intake"): "reader",
    ("PATCH", "/api/jobs/{job_id}"): "analyst",
    ("POST", "/api/jobs/{job_id}/cancel"): "analyst",
    ("PUT", "/api/jobs/{job_id}/priority"): "analyst",
    # #978: the publisher, address and reliability of the report's source (the review page writes them)
    ("GET", "/api/jobs/{job_id}/source-info"): "reader",
    ("PUT", "/api/jobs/{job_id}/source-info"): "analyst",
    ("POST", "/api/jobs/{job_id}/finalize"): "analyst",
    ("DELETE", "/api/jobs/{job_id}"): "analyst",
    ("GET", "/api/jobs/{job_id}/source"): "reader",
    ("GET", "/api/jobs/{job_id}/bundle"): "reader",
    ("GET", "/api/jobs/{job_id}/bundle/signed"): "analyst",
    ("GET", "/api/jobs/{job_id}/bundle/ledger"): "reader",
    ("GET", "/api/jobs/{job_id}/bundle/lint"): "reader",
    # #1394: the review's unlinked-malware filter reads the bundle the lint reads
    ("GET", "/api/jobs/{job_id}/review/unlinked-malware"): "reader",
    ("GET", "/api/jobs/{job_id}/summary"): "reader",
    ("GET", "/api/jobs/{job_id}/navigator"): "reader",
    ("GET", "/api/jobs/{job_id}/bundle/meta"): "reader",
    ("GET", "/api/jobs/{job_id}/bundle/status"): "reader",
    ("GET", "/api/jobs/{job_id}/funnel"): "reader",
    # rerun.py (#690 rerun as a child job, #687 compare two bundles)
    ("POST", "/api/jobs/{job_id}/rerun"): "analyst",
    ("GET", "/api/jobs/{job_id}/compare/{other_job_id}"): "reader",
    # entities.py
    ("GET", "/api/jobs/{job_id}/entities"): "reader",
    ("POST", "/api/jobs/{job_id}/entities"): "analyst",
    ("PATCH", "/api/jobs/{job_id}/entities/{entity_id}"): "analyst",
    ("POST", "/api/jobs/{job_id}/entities/accept-pending"): "analyst",
    ("POST", "/api/jobs/{job_id}/entities/bulk"): "analyst",
    ("DELETE", "/api/jobs/{job_id}/entities/{entity_id}"): "analyst",
    # relationships.py
    ("GET", "/api/jobs/{job_id}/relationships"): "reader",
    ("GET", "/api/jobs/{job_id}/relationships/valid-types"): "reader",
    ("POST", "/api/jobs/{job_id}/relationships"): "analyst",
    ("POST", "/api/jobs/{job_id}/relationships/bulk"): "analyst",
    # #704: merge/split of entities from the graph (ADR-0126) — analyst writes.
    ("POST", "/api/jobs/{job_id}/relationships/merge"): "analyst",
    ("POST", "/api/jobs/{job_id}/relationships/split"): "analyst",
    ("PATCH", "/api/jobs/{job_id}/relationships/{rel_id}"): "analyst",
    ("DELETE", "/api/jobs/{job_id}/relationships/{rel_id}"): "analyst",
    # progress.py
    ("GET", "/api/jobs/{job_id}/progress"): "reader",
    # overrides.py
    ("GET", "/api/overrides"): "reader",
    ("POST", "/api/overrides/promote"): "analyst",
    ("POST", "/api/overrides"): "analyst",
    ("PATCH", "/api/overrides/{override_id}"): "analyst",
    ("DELETE", "/api/overrides/{override_id}"): "analyst",
    # policy.py
    ("GET", "/api/relationship-policy"): "reader",
    ("GET", "/api/relationship-policy/last-run"): "reader",
    ("PUT", "/api/relationship-policy"): "admin",
    # queue.py
    ("GET", "/api/queue/status"): "reader",
    # llm.py
    ("GET", "/api/llm/egress"): "reader",
    ("GET", "/api/llm/diagnostic"): "reader",
    # Read-only for the worker's answer; the refresh only asks the worker to answer again (#1442).
    ("POST", "/api/llm/diagnostic/refresh"): "reader",
    # Calls the text and the vision model on demand (#1445): an admin asks, anyone reads the answer.
    ("POST", "/api/llm/inference-test"): "admin",
    ("GET", "/api/llm/inference-test"): "reader",
    # coverage.py
    ("GET", "/api/detection-corpora"): "reader",
    ("GET", "/api/jobs/{job_id}/coverage"): "reader",
    ("GET", "/api/jobs/{job_id}/coverage/rules"): "reader",
    ("GET", "/api/jobs/{job_id}/coverage/artifacts"): "reader",
    ("GET", "/api/jobs/{job_id}/coverage/{technique_id}/rules"): "reader",
    ("GET", "/api/jobs/{job_id}/detections/proposals"): "reader",
    ("GET", "/api/jobs/{job_id}/detections/export/facets"): "reader",
    ("GET", "/api/jobs/{job_id}/detections/export"): "analyst",
    ("POST", "/api/jobs/{job_id}/detections/export"): "analyst",
    ("POST", "/api/rules/lookup"): "reader",
    # admin_settings.py (ADR-0148, ADR-0149): the preview writes nothing, the PUT appends a revision.
    ("GET", "/api/settings/llm"): "admin",
    ("POST", "/api/settings/llm/preview"): "admin",
    ("PUT", "/api/settings/llm"): "admin",
    # The history (ADR-0150, #1449): two reads, a restore preview that writes nothing, and the restore itself.
    ("GET", "/api/settings/llm/revisions"): "admin",
    ("GET", "/api/settings/llm/compare"): "admin",
    ("POST", "/api/settings/llm/revisions/{revision}/restore/preview"): "admin",
    ("POST", "/api/settings/llm/revisions/{revision}/restore"): "admin",
    # settings.py
    ("GET", "/api/settings/corpora"): "admin",
    ("GET", "/api/settings/formats"): "admin",
    ("POST", "/api/settings/corpora"): "admin",
    ("PATCH", "/api/settings/corpora/{name}"): "admin",
    ("DELETE", "/api/settings/corpora/{name}"): "admin",
    ("POST", "/api/settings/corpora/{name}/sync"): "admin",
    ("POST", "/api/settings/corpora/rebuild"): "admin",
    # thresholds.py
    ("GET", "/api/thresholds"): "reader",
    ("POST", "/api/thresholds/recalibrate"): "admin",
    ("PUT", "/api/thresholds/{source}/{entity_type}"): "admin",
    ("DELETE", "/api/thresholds/{source}/{entity_type}"): "admin",
    # audit.py (ADR-0097 item 17): who changed what, admin only.
    ("GET", "/api/audit"): "admin",
    # extraction_scope.py (ADR-0117): the types the import form offers
    ("GET", "/api/extraction-scope"): "reader",
    # upload.py, ingest.py
    ("POST", "/api/upload"): "analyst",
    ("POST", "/api/ingest/text"): "analyst",
    ("POST", "/api/ingest/url"): "analyst",
    # export.py (#677, ADR-0118): destinations are administered by an admin, the
    # push of a validated bundle is an analyst's, the ledger is readable.
    ("GET", "/api/export/destinations"): "admin",
    ("GET", "/api/export/opencti-destinations"): "analyst",
    ("POST", "/api/export/destinations"): "admin",
    ("DELETE", "/api/export/destinations/{name}"): "admin",
    # webhooks.py (#684, ADR-0157): where the installation sends its events is the admin's.
    ("GET", "/api/webhooks"): "admin",
    ("POST", "/api/webhooks"): "admin",
    ("DELETE", "/api/webhooks/{name}"): "admin",
    ("PUT", "/api/webhooks/{name}/key"): "admin",
    ("GET", "/api/webhooks/{name}/deliveries"): "admin",
    ("POST", "/api/webhooks/{name}/replay"): "admin",
    ("GET", "/api/jobs/{job_id}/export"): "reader",
    ("POST", "/api/jobs/{job_id}/export/opencti"): "analyst",
    ("POST", "/api/jobs/{job_id}/export/opencti/preview"): "analyst",
    ("POST", "/api/jobs/{job_id}/push/taxii"): "analyst",
}


def required_role(method: str, template: str) -> str | None:
    """The minimum role of an operation, `open`, or None when the table has no entry
    (the caller refuses: an operation nobody classified is not open)."""
    return PERMISSIONS.get((method.upper(), template))
