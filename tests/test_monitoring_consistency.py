"""Consistency between the Grafana dashboard, the alert rules and GET /metrics (#945).

The dashboard (`docs/monitoring/ctiparsor.dashboard.json`) and the alert rules
(`docs/monitoring/ctiparsor.rules.yml`) are versioned with the repo, so a metric
renamed in the API would leave them querying a name `/metrics` never exports.
This test reads both files and the REAL output of `/metrics` (a bounded sample)
and fails when:

- a metric cited in the dashboard or in a rule is absent from the sample;
- an alert has no `runbook` annotation, or the annotation points to a section
  of docs/operations.md that does not exist;
- the dashboard is not importable Grafana JSON;
- `/metrics` is unavailable, empty, or larger than the read bound — each is an
  explicit failure, never a skip.

The correction tests rename a metric in a copy of each file and assert the
check catches it: a dashboard that queries a renamed metric must fail.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable, Iterator
from unittest.mock import patch

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = ROOT / "docs" / "monitoring" / "ctiparsor.dashboard.json"
RULES = ROOT / "docs" / "monitoring" / "ctiparsor.rules.yml"
OPERATIONS = ROOT / "docs" / "operations.md"

#: Metric names as Prometheus writes them: `ctiparsor_` then [a-zA-Z0-9_:] — the
#: full name, so a rename to `ctiparsor_Workers` or a recording-rule-style
#: `job:ctiparsor_jobs:rate` is extracted whole and flagged, never matched as a
#: substring of a longer name.
METRIC_RE = re.compile(r"ctiparsor_[a-zA-Z0-9_:]+")
#: Read bound on the `/metrics` sample: 2 MiB is ~100x a full scrape of a busy
#: install; past it the test fails instead of reading without a limit.
MAX_METRICS_BYTES = 2 * 1024 * 1024
_CHUNK = 65536

_SAMPLE_RE = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{.*\})? \S+$")
_TYPE_RE = re.compile(r"^# TYPE ([a-zA-Z_:][a-zA-Z0-9_:]*) ")
_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_HEADING_RE = re.compile(r"^ {0,3}#{1,6}[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$")
_ANCHOR_TAG_RE = re.compile(r"""<a\s[^>]*?\b(?:id|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_LINK_IN_HEADING_RE = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")


def _strings(node: Any) -> Iterator[str]:
    """Every string in a parsed JSON/YAML structure, at any depth."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _strings(key)
            yield from _strings(value)
    elif isinstance(node, (list, tuple)):
        for item in node:
            yield from _strings(item)


def cited_metrics(document: Any) -> set[str]:
    """The metric names a parsed dashboard/rules document cites anywhere."""
    found: set[str] = set()
    for text in _strings(document):
        found.update(METRIC_RE.findall(text))
    return found


def exported_metrics(metrics_text: str) -> set[str]:
    """The family names a `/metrics` exposition carries (TYPE lines + samples)."""
    names: set[str] = set()
    for line in metrics_text.splitlines():
        type_match = _TYPE_RE.match(line)
        if type_match:
            names.add(type_match.group(1))
            continue
        sample = _SAMPLE_RE.match(line)
        if sample and not line.startswith("#"):
            names.add(sample.group(1))
    return names


def slugify(heading: str) -> str:
    """The anchor GitHub gives a heading (same rules as scripts/check_doc_links.py)."""
    text = heading.replace("`", "")
    text = _LINK_IN_HEADING_RE.sub(r"\1", text)
    text = re.sub(r"[^\w\- ]", "", text.strip().lower())
    return text.replace(" ", "-")


def anchors_of(markdown_text: str) -> set[str]:
    """Every anchor a Markdown file offers: headings (with -1, -2 on repeats) and <a id/name>."""
    anchors: set[str] = set()
    seen: dict[str, int] = {}
    fence = ""
    for line in markdown_text.splitlines():
        match = _FENCE_RE.match(line)
        if match:
            marker = match.group(1)
            # a closing fence is at least as long as the opening one and made of the same char
            if fence and marker[0] == fence[0] and len(marker) >= len(fence):
                fence = ""
            elif not fence:
                fence = marker
            continue
        if fence:
            continue
        heading = _HEADING_RE.match(line)
        if heading:
            slug = slugify(heading.group(1))
            count = seen.get(slug, 0)
            seen[slug] = count + 1
            anchors.add(slug if count == 0 else f"{slug}-{count}")
        anchors.update(_ANCHOR_TAG_RE.findall(line))
    return anchors


def _read_bounded(chunks: Iterable[bytes], max_bytes: int) -> bytes:
    """Concatenate chunks up to max_bytes; past the bound, fail explicitly."""
    parts: list[bytes] = []
    total = 0
    for chunk in chunks:
        total += len(chunk)
        if total > max_bytes:
            raise AssertionError(
                f"/metrics output exceeds the read bound of {max_bytes} bytes "
                f"({total} read so far); refusing to read it without a limit"
            )
        parts.append(chunk)
    return b"".join(parts)


def fetch_metrics_sample(client, max_bytes: int = MAX_METRICS_BYTES) -> str:
    """GET /metrics and read the body bounded; any failure is an explicit error, never a skip."""
    resp = client.get("/metrics")
    assert resp.status_code == 200, (
        f"/metrics answered {resp.status_code}, expected 200 — the consistency check cannot run"
    )
    body = _read_bounded(resp.iter_bytes(_CHUNK), max_bytes)
    assert body, "/metrics answered 200 with an empty body — refusing to pass on no data"
    text = body.decode("utf-8")
    exported = exported_metrics(text)
    assert exported, "/metrics carried no metric family at all — refusing to pass on no data"
    return text


def check_consistency(
    dashboard_text: str,
    rules_text: str,
    metrics_text: str,
    operations_text: str,
) -> list[str]:
    """Every problem found between the three versioned files and the metrics sample."""
    problems: list[str] = []
    exported = exported_metrics(metrics_text)
    if not exported:
        problems.append("/metrics sample exports no metric family")

    try:
        dashboard = json.loads(dashboard_text)
    except ValueError as exc:
        problems.append(f"dashboard is not valid JSON: {exc}")
        dashboard = None
    if dashboard is not None:
        version = dashboard.get("schemaVersion")
        if not isinstance(version, int) or not 30 <= version <= 41:
            problems.append(f"dashboard schemaVersion {version!r} is not one Grafana 10-11 imports")
        panels = dashboard.get("panels")
        if not isinstance(panels, list) or not panels:
            problems.append("dashboard has no panels")
        else:
            for index, panel in enumerate(panels):
                if not isinstance(panel, dict) or not panel.get("title"):
                    problems.append(f"panel #{index} has no title")
        cited = cited_metrics(dashboard)
        missing = cited - exported
        for name in sorted(missing):
            problems.append(f"dashboard cites {name}, which /metrics does not export")

    try:
        rules = yaml.safe_load(rules_text)
    except yaml.YAMLError as exc:
        problems.append(f"rules file is not valid YAML: {exc}")
        rules = None
    if rules is not None:
        alerts = [
            rule
            for group in (rules.get("groups") or [])
            for rule in (group.get("rules") or [])
        ]
        if not alerts:
            problems.append("rules file holds no alert")
        anchors = anchors_of(operations_text)
        for rule in alerts:
            name = rule.get("alert", "<unnamed>")
            annotations = rule.get("annotations") or {}
            if not annotations.get("summary"):
                problems.append(f"alert {name} has no summary annotation")
            runbook = annotations.get("runbook")
            if not runbook:
                problems.append(f"alert {name} has no runbook annotation")
            else:
                path, _, anchor = runbook.partition("#")
                if path != "docs/operations.md":
                    problems.append(f"alert {name} runbook points at {path!r}, not docs/operations.md")
                elif anchor not in anchors:
                    problems.append(f"alert {name} runbook points at section #{anchor}, which does not exist")
        cited = cited_metrics(rules)
        for name in sorted(cited - exported):
            problems.append(f"alert rules cite {name}, which /metrics does not export")
    return problems


@pytest.fixture()
def loopback_client(temp_db, monkeypatch, tmp_path):
    """A client whose requests come from 127.0.0.1, with a backup status file present."""
    from fastapi.testclient import TestClient

    import api.main

    status = tmp_path / "status.json"
    status.write_text(
        json.dumps({"last_attempt": "2026-12-14T02:31:00+00:00",
                    "last_success": "2026-12-14T02:30:00+00:00", "ok": True}),
        encoding="utf-8",
    )
    monkeypatch.setenv("BACKUP_STATUS_FILE", str(status))
    monkeypatch.setenv("CTIPARSOR_STATE_DIR", str(tmp_path / "state"))
    with patch("api.main.init_db"), patch("api.queue_loop.start_embedded"):
        with TestClient(api.main.app, client=("127.0.0.1", 50000)) as client:
            yield client


def _real_documents() -> tuple[str, str, str]:
    return (
        DASHBOARD.read_text(encoding="utf-8"),
        RULES.read_text(encoding="utf-8"),
        OPERATIONS.read_text(encoding="utf-8"),
    )


def test_dashboard_and_rules_cite_only_metrics_the_endpoint_exports(loopback_client):
    dashboard_text, rules_text, operations_text = _real_documents()
    sample = fetch_metrics_sample(loopback_client)
    exported = exported_metrics(sample)
    # every family the endpoint can emit is in the sample with the backup status file present
    assert "ctiparsor_backup_last_success_timestamp_seconds" in exported
    assert "ctiparsor_database_up" in exported
    problems = check_consistency(dashboard_text, rules_text, sample, operations_text)
    assert problems == [], "\n".join(problems)


def test_dashboard_is_importable_grafana_json():
    dashboard = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    assert isinstance(dashboard.get("schemaVersion"), int)
    assert 30 <= dashboard["schemaVersion"] <= 41
    assert dashboard.get("title") and dashboard.get("uid")
    panels = dashboard["panels"]
    assert panels, "no panels"
    for panel in panels:
        assert panel.get("type") in {"stat", "timeseries", "text"}, panel.get("title")
        assert panel.get("title") and panel.get("gridPos"), panel.get("type")
        if panel["type"] != "text":
            targets = panel.get("targets") or []
            assert targets, f"panel {panel['title']!r} queries nothing"
            for target in targets:
                assert METRIC_RE.search(target.get("expr", "")), f"panel {panel['title']!r} target has no metric"
            assert panel.get("datasource", {}).get("type") == "prometheus"


def test_every_alert_has_a_runbook_section_that_exists():
    _, rules_text, operations_text = _real_documents()
    rules = yaml.safe_load(rules_text)
    anchors = anchors_of(operations_text)
    alerts = [r for g in rules["groups"] for r in g["rules"]]
    assert alerts, "no alert rules"
    for rule in alerts:
        runbook = rule["annotations"]["runbook"]
        path, _, anchor = runbook.partition("#")
        assert path == "docs/operations.md", rule["alert"]
        assert anchor in anchors, f"{rule['alert']}: no section #{anchor} in docs/operations.md"


def test_a_metric_renamed_in_the_dashboard_is_caught(loopback_client):
    dashboard_text, rules_text, operations_text = _real_documents()
    sample = fetch_metrics_sample(loopback_client)
    assert check_consistency(dashboard_text, rules_text, sample, operations_text) == []
    renamed = dashboard_text.replace("ctiparsor_workers", "ctiparsor_workers_renamed_945")
    assert renamed != dashboard_text
    problems = check_consistency(renamed, rules_text, sample, operations_text)
    assert any("ctiparsor_workers_renamed_945" in p for p in problems), problems


def test_a_metric_renamed_in_the_rules_is_caught(loopback_client):
    dashboard_text, rules_text, operations_text = _real_documents()
    sample = fetch_metrics_sample(loopback_client)
    renamed = rules_text.replace("ctiparsor_database_up", "ctiparsor_database_up_renamed_945")
    assert renamed != rules_text
    problems = check_consistency(dashboard_text, renamed, sample, operations_text)
    assert any("ctiparsor_database_up_renamed_945" in p for p in problems), problems


def test_a_metric_renamed_with_uppercase_or_colon_is_caught(loopback_client):
    """Prometheus names allow [a-zA-Z0-9_:]: a rename to ctiparsor_Workers_945, or a
    recording-rule-style job:ctiparsor_jobs:rate, must be flagged whole, not matched
    as a substring of an exported name."""
    dashboard_text, rules_text, operations_text = _real_documents()
    sample = fetch_metrics_sample(loopback_client)
    upper = dashboard_text.replace("ctiparsor_workers", "ctiparsor_Workers_945")
    assert upper != dashboard_text
    problems = check_consistency(upper, rules_text, sample, operations_text)
    assert any("ctiparsor_Workers_945" in p for p in problems), problems
    recording = rules_text.replace("ctiparsor_failed_jobs", "job:ctiparsor_failed_jobs:rate5m")
    assert recording != rules_text
    problems = check_consistency(dashboard_text, recording, sample, operations_text)
    assert any("ctiparsor_failed_jobs:rate5m" in p for p in problems), problems


def test_metrics_unavailable_fails_explicitly(temp_db_client):
    # temp_db_client's requests come from "testclient", not loopback: /metrics answers 403
    with pytest.raises(AssertionError, match="403"):
        fetch_metrics_sample(temp_db_client)


def test_an_empty_metrics_output_fails_explicitly():
    assert exported_metrics("") == set()
    dashboard_text, rules_text, operations_text = _real_documents()
    problems = check_consistency(dashboard_text, rules_text, "", operations_text)
    assert any("no metric family" in p for p in problems), problems


def test_the_metrics_read_is_bounded():
    with pytest.raises(AssertionError, match="read bound"):
        _read_bounded([b"x" * (MAX_METRICS_BYTES + 1)], MAX_METRICS_BYTES)
    assert _read_bounded([b"ab", b"cd"], MAX_METRICS_BYTES) == b"abcd"
