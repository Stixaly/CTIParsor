"""Feature #937: the weekly OpenCTI qualification (issue #937).

No Docker, no network, no OpenCTI: the workflow's YAML is checked
structurally, the test stack's image pins are parsed, the freshness of the
compatibility table is read from docs/support-policy.md, and the helpers of
scripts/opencti_expectations.py (latest-opencti, table-row, issue-body) run on
synthetic run records.  The network boundary of latest-opencti
(hub_get_json) is the only thing replaced, by a page feeder; the DNS and size
checks it wraps are tested directly.
"""
from __future__ import annotations

import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from scripts import opencti_expectations as x

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github/workflows/opencti-qualification.yml"
COMPOSE = ROOT / "docker/opencti-test/compose.yaml"
SUPPORT = ROOT / "docs/support-policy.md"
README = ROOT / "README.md"
RELEASING = ROOT / "docs/releasing.md"
CHECK_SH = ROOT / "scripts/check_opencti_candidate.sh"

TABLE_HEADER = "| Date (UTC) | Scope | OpenCTI (platform image = digest) | CTIParsor image (commit) | Result | Run |"


def load_workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def triggers(wf: dict) -> dict:
    return wf.get("on", wf.get(True))  # YAML 1.1 reads the key `on` as True


def all_steps(wf: dict) -> list[dict]:
    return [step for job in wf["jobs"].values() for step in job["steps"]]


# --- the test stack's images are pinned by digest ----------------------------


def test_compose_pins_every_image_by_digest():
    compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    images = [service["image"] for service in compose["services"].values()]
    assert images, "no service image in docker/opencti-test/compose.yaml"
    for image in images:
        assert re.fullmatch(r"[^@]+@sha256:[0-9a-f]{64}", image), image
    joined = " ".join(images)
    assert "opencti/platform:" in joined and "opencti/worker:" in joined


def test_the_workflows_pycti_version_matches_the_pinned_platform():
    wf = load_workflow()
    compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    platform = next(s["image"] for s in compose["services"].values() if s["image"].startswith("opencti/platform:"))
    tag = platform.split(":", 1)[1].split("@", 1)[0]
    assert wf["env"]["PYCTI_VERSION"] == tag
    lock = (ROOT / "requirements/requirements-opencti.lock.txt").read_text(encoding="utf-8")
    assert f"pycti=={tag}" in lock


def test_the_worker_runs_at_the_platforms_version():
    compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    images = [s["image"] for s in compose["services"].values() if s["image"].startswith("opencti/")]
    tags = dict(image.split("@", 1)[0].split(":", 1) for image in images)
    assert set(tags) == {"opencti/platform", "opencti/worker"}
    assert tags["opencti/platform"] == tags["opencti/worker"]


# --- the workflow ------------------------------------------------------------


def test_workflow_runs_weekly_and_on_demand_but_never_on_a_pull_request():
    on = triggers(load_workflow())
    assert "schedule" in on and any("cron" in entry for entry in on["schedule"])
    assert "workflow_dispatch" in on
    # a failure of this workflow must never fail a PR
    assert "pull_request" not in on and "pull_request_target" not in on


def test_workflow_scopes_the_token_to_contents_read_and_issues_write():
    wf = load_workflow()
    assert wf["permissions"] == {"contents": "read", "issues": "write"}
    secrets = set(re.findall(r"secrets\.([A-Za-z_]+)", WORKFLOW.read_text(encoding="utf-8")))
    assert secrets == {"GITHUB_TOKEN"}


def test_workflow_actions_are_pinned_by_commit_sha():
    for step in all_steps(load_workflow()):
        uses = step.get("uses")
        if uses:
            assert re.fullmatch(r"[0-9a-f]{40}", uses.split("@", 1)[1]), uses


def test_both_jobs_check_the_published_image_and_upload_the_report():
    wf = load_workflow()
    assert set(wf["jobs"]) == {"qualified", "latest"}
    for name, job in wf["jobs"].items():
        steps = job["steps"]
        runs = "\n".join(step.get("run", "") for step in steps)
        assert "check_opencti_candidate.sh" in runs, name
        assert "sha-${GITHUB_SHA}" in runs, name  # the published image of the commit
        assert any(step.get("uses", "").startswith("actions/upload-artifact@")
                   and step.get("if") == "always()" for step in steps), name
        assert any("table-row" in step.get("run", "") for step in steps), name
    assert wf["jobs"]["qualified"]["env"]["SCOPE"] == "qualified"
    assert wf["jobs"]["latest"]["env"]["EXTRA_ARGS"] == "--opencti-latest"


def test_workflow_refuses_a_runner_without_enough_memory():
    # docker/opencti-test needs about 8 GB; the first step of each job checks it
    for job in load_workflow()["jobs"].values():
        first = job["steps"][0]
        assert "free -m" in first["run"] and "MIN_AVAILABLE_MB" in first["run"]
    assert int(load_workflow()["env"]["MIN_AVAILABLE_MB"]) >= 8000


def test_a_failure_on_the_latest_version_opens_an_interop_issue_with_the_report():
    job = load_workflow()["jobs"]["latest"]
    issue_steps = [s for s in job["steps"] if "gh issue" in s.get("run", "")]
    assert issue_steps, "no issue opened by the latest job"
    step = issue_steps[0]
    assert step["if"] == "steps.check.outputs.code == '1'"  # only when the check ran and failed
    assert "--label interop" in step["run"]
    assert "issue-body" in step["run"]
    assert step["env"]["GH_TOKEN"] == "${{ github.token }}"
    # the version (untrusted platform answer on the latest job) is validated before
    # it goes into a title, a search query or a log line
    assert "opencti-version" in step["run"]
    assert "*[!0-9.]*" in step["run"]
    # a check that could not run (exit 2) opens no issue: not an OpenCTI change
    cannot_run = [s for s in job["steps"] if s.get("if") == "steps.check.outputs.code == '2'"]
    assert all("gh issue" not in s.get("run", "") for s in cannot_run)


# --- the compatibility table and the documents -------------------------------


def compatibility_rows() -> list[list[str]]:
    section = SUPPORT.read_text(encoding="utf-8").split("## OpenCTI compatibility", 1)[1]
    rows = []
    for line in section.splitlines():
        if line.startswith("|") and "---" not in line and line != TABLE_HEADER:
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if len(cells) == 6:
                rows.append(cells)
    return rows


def test_compatibility_table_has_a_row_dated_less_than_30_days():
    rows = compatibility_rows()
    assert rows, "no row in the OpenCTI compatibility table of docs/support-policy.md"
    dates = [datetime.strptime(row[0], "%Y-%m-%d").replace(tzinfo=timezone.utc) for row in rows]
    today = datetime.now(timezone.utc)
    assert any((today - date).days < 30 for date in dates), [row[0] for row in rows]


def test_readme_points_to_the_compatibility_table_not_to_a_single_version():
    text = README.read_text(encoding="utf-8")
    assert "docs/support-policy.md#opencti-compatibility" in text
    assert "qualified for one OpenCTI version" not in text


def test_releasing_states_the_qualification_rule():
    section = RELEASING.read_text(encoding="utf-8").split("## OpenCTI qualification", 1)[1]
    assert "pinned by digest" in section
    assert "becomes qualified" in section
    assert "stops being qualified" in section
    assert "interop" in section


# --- the check script's new options ------------------------------------------


def test_check_script_parses_and_documents_the_new_options():
    subprocess.run(["bash", "-n", str(CHECK_SH)], check=True)
    help_text = subprocess.run(["bash", str(CHECK_SH), "--help"], capture_output=True, text=True, check=True).stdout
    for needle in ("--opencti-latest", "--opencti-image", "OPENCTI_PORT"):
        assert needle in help_text, needle


# --- latest-opencti: selection, DNS verification, bounds ---------------------


def test_select_latest_tag_picks_the_highest_full_version():
    tags = ["latest", "edge", "7.261210.0-ubi9", "7.261210.0-fips", "7.261210.0", "7.261207.0", "7.260930.0", "6.5.2"]
    assert x.select_latest_tag(tags) == "7.261210.0"
    assert x.select_latest_tag(["latest", "7.261210.0-ubi9"]) is None


def test_every_resolved_address_must_be_global():
    for bad in (["127.0.0.1"], ["10.0.0.5"], ["::1"], ["169.254.1.1"], ["93.184.216.34", "192.168.0.1"], []):
        with pytest.raises(ValueError):
            x.verify_resolved_ips("registry.example", bad)
    assert x.verify_resolved_ips("registry.example", ["93.184.216.34", "1.1.1.1"]) == "93.184.216.34"


def test_read_bounded_stops_reading_at_the_cap():
    class FakeResponse:
        def __init__(self, chunks: list[bytes]):
            self.chunks = chunks

        def read(self, _n: int) -> bytes:
            return self.chunks.pop(0) if self.chunks else b""

    with pytest.raises(ValueError, match="larger than"):
        x._read_bounded(FakeResponse([b"x" * 70000, b"y" * 10]), 65536)
    assert x._read_bounded(FakeResponse([b"a" * 100, b"b" * 50]), 1000) == b"a" * 100 + b"b" * 50


def test_read_bounded_stops_at_the_deadline():
    import time as time_module

    class DripFeed:
        def read(self, _n: int) -> bytes:
            return b"x"  # one byte per read, forever: the size cap never trips

    with pytest.raises(ValueError, match="deadline"):
        x._read_bounded(DripFeed(), 10 ** 9, deadline=time_module.monotonic() - 1)


def test_latest_opencti_errors_are_exit_2_not_tracebacks(monkeypatch):
    import http.client

    def bad_status_line(*args, **kwargs):
        raise http.client.BadStatusLine("garbage")

    def hostile_page(*args, **kwargs):
        return {"results": "not-a-list"}  # iterating it yields str, .get raises AttributeError

    monkeypatch.setattr(x, "hub_get_json", bad_status_line)
    assert x.main(["latest-opencti", "--repo", "opencti/platform"]) == 2
    monkeypatch.setattr(x, "hub_get_json", hostile_page)
    assert x.main(["latest-opencti", "--repo", "opencti/platform"]) == 2


def test_opencti_version_validates_the_platform_answer(tmp_path, capsys):
    report = tmp_path / "report.json"
    report.write_text(json.dumps(synthetic_report()), encoding="utf-8")
    assert x.main(["opencti-version", "--report", str(report)]) == 0
    assert capsys.readouterr().out.strip() == "7.260930.0"
    evil = '7.0.0\n::stop-commands:: <img src="https://evil.example/x.png">'
    report.write_text(json.dumps({"check": {"versions": {"opencti": evil}}}), encoding="utf-8")
    assert x.main(["opencti-version", "--report", str(report)]) == 2
    assert "not a plain version number" in capsys.readouterr().err


def test_read_json_bounded_refuses_an_oversized_record(tmp_path):
    path = tmp_path / "run.json"
    path.write_text('{"a": 1}', encoding="utf-8")
    assert x.read_json_bounded(path, 10) == {"a": 1}
    with pytest.raises(ValueError, match="larger than"):
        x.read_json_bounded(path, 5)


def test_read_json_bounded_refuses_a_too_deep_record(tmp_path):
    # A hostile record nesting deeper than the parser's limit must be a
    # refusal (ValueError, exit 2), not a RecursionError traceback (exit 1).
    path = tmp_path / "deep.json"
    path.write_text("[" * 200000 + "]" * 200000, encoding="utf-8")
    with pytest.raises(ValueError, match="too deeply"):
        x.read_json_bounded(path)
    report = tmp_path / "report.json"
    report.write_text(json.dumps(synthetic_report()), encoding="utf-8")
    assert x.main(["table-row", "--run", str(path), "--report", str(report), "--scope", "latest"]) == 2


def test_http_answers_are_depth_bounded_too():
    # tour-3 regression: the Docker Hub answer is size-capped while read, and
    # must be depth-capped at parse time like any other JSON we read.
    with pytest.raises(ValueError, match="too deeply"):
        x.parse_json_bounded(b"[" * 200000 + b"]" * 200000)
    assert x.parse_json_bounded(b'{"a": 1}') == {"a": 1}


def test_md_code_cannot_be_closed_early_by_the_value():
    tricky = "a ` b `` c | d\ne ![x](https://evil.example/p) <img src='https://evil.example/x'>"
    span = x.md_code(tricky)
    assert span.startswith("```") and span.endswith("```")  # longer than the value's longest run (``)
    assert not re.search(r"`{3}", span[4:-4])  # no run as long as the delimiter inside the span
    assert "\\|" in span and "\n" not in span


def test_md_code_pads_so_edge_backticks_cannot_merge_with_the_delimiter():
    # tour-2 regression: a value starting or ending with a backtick must not
    # merge with the delimiter (a run of a different length does not close a
    # code span in CommonMark, but a merged run leaves no span at all)
    for evil in ("`x", "x`", "`x`", "``x``", "![a](https://evil.example/p)`"):
        span = x.md_code(evil)
        ticks = span[: span.index(" ")]
        assert span[len(ticks)] == " " and span[-len(ticks) - 1] == " ", span
        inner = span[len(ticks) + 1: -len(ticks) - 1]
        assert not re.search("`{%d}" % len(ticks), inner), span


def test_plain_strips_markdown_and_html_significant_characters():
    assert x._plain("apt29") == "apt29"  # a plain name is unchanged (pinned WARN-row format)
    stripped = x._plain('![pwn](https://evil.example/p) <img src="x"> `c`')
    assert "!" not in stripped and "[" not in stripped and "<" not in stripped and "`" not in stripped


def test_warn_row_renders_platform_names_as_plain_text():
    evil_name = 'evil![x](https://evil.example/p) <img src="https://evil.example/i.png">`'
    run = synthetic_run()
    check = {"versions": {"opencti": "7.260930.0", "pycti": "7.260930.0"},
             "checks": [{"step": "5", "check": "c", "expected": "0", "observed": "0", "pass": True}],
             "warnings": [{"names": [evil_name],
                           "objects": [{"name": evil_name, "type": "malware", "entity_type": "Malware",
                                        "bundles": ["full"]}]}]}
    markdown = x.summary_markdown(x.build_report(run, check))
    warn_line = next(line for line in markdown.splitlines() if line.startswith("| WARN |"))
    assert "![" not in warn_line and "<img" not in warn_line and "`" not in warn_line


def test_every_subcommand_exits_2_on_malformed_but_valid_json(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("42", encoding="utf-8")  # valid JSON, wrong shape
    good = tmp_path / "good.json"
    good.write_text(json.dumps(synthetic_report()), encoding="utf-8")
    assert x.main(["table-row", "--run", str(bad), "--report", str(good), "--scope", "latest"]) == 2
    assert x.main(["issue-body", "--run", str(bad), "--report", str(good), "--opencti", "7.0.0"]) == 2
    assert x.main(["opencti-version", "--report", str(bad)]) == 2


def test_hub_get_json_hard_deadline_beats_a_slow_drip(monkeypatch):
    # A server sending one byte every 0.3 s never trips the 1 s per-read
    # timeout; only the total deadline (timer shutting the socket) stops the call.
    import http.client
    import socket as socket_module
    import threading
    import time as time_module

    server = socket_module.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def drip():
        try:
            conn, _ = server.accept()
            for _ in range(40):
                try:
                    conn.sendall(b" ")
                except OSError:
                    return
                time_module.sleep(0.3)
            conn.close()
        except OSError:
            pass

    threading.Thread(target=drip, daemon=True).start()

    class FakeContext:
        def wrap_socket(self, sock, server_hostname=None):
            return sock

    monkeypatch.setattr(x.ssl, "create_default_context", lambda: FakeContext())
    monkeypatch.setattr(x, "resolve_verified", lambda host, p=443: "127.0.0.1")
    start = time_module.monotonic()
    with pytest.raises((OSError, http.client.HTTPException)):  # both are exit 2 at the CLI boundary
        x.hub_get_json("example.test", "/x", timeout=1.0, max_bytes=10 ** 6, port=port)
    assert time_module.monotonic() - start < 5  # the 1 s deadline stopped it, not the 12 s drip
    server.close()


def test_report_renders_run_record_values_as_plain_text():
    # tour-3 regression (F-R1): a hostile run.json (--bundles DIR, hostile
    # candidate) must not reach report.md as renderable markdown anywhere.
    evil = 'x![p](https://evil.example/p) <img src="https://evil.example/i.png">`'
    run = synthetic_run()
    run["candidate"]["digest_ref"] = evil
    run["candidate"]["image"] = evil
    run["candidate"]["commit"] = evil
    run["candidate"]["job_git_revs"] = [evil]
    run["profile"] = evil
    run["bundles_from"] = {"dir": evil, "earlier_run": {"digest_ref": evil, "commit": evil, "date": evil}}
    run["checkout"] = {"commit": evil, "dirty": True, "files": {}}
    markdown = x.summary_markdown(x.build_report(run, synthetic_report()))
    # the bullet lines (Candidate, provenance, Consumer, refused) are plain text:
    # no markdown/HTML-significant character may survive there (table cells are
    # code spans, covered by the md_code tests)
    for line in markdown.splitlines():
        if line.startswith("- "):
            # the format backticks stay, but the value inside them is plain:
            # no image/link/HTML syntax may survive
            assert "![" not in line and "<img" not in line, line


def test_dependabot_covers_the_opencti_test_stack():
    cfg = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"))
    dirs = [u["directory"] for u in cfg["updates"] if u.get("package-ecosystem") == "docker-compose"]
    assert "/docker/opencti-test" in dirs  # the digest-pinned images get upgrade PRs


def test_issue_body_and_table_row_wrap_untrusted_values_in_code_spans():
    # BUG regression: the OpenCTI version comes from the platform's own answer,
    # a third-party image on the `latest` job — it must never be rendered as
    # markdown or HTML in the issue or the table row.
    evil = '7.261210.0** ![pwn](https://evil.example/pixel.png) <img src="https://evil.example/x.png">'
    run = synthetic_run()
    report = synthetic_report(passed=False)
    report["check"]["versions"]["opencti"] = evil
    body = x.issue_body(run, report, evil, "https://example.test/run")
    assert x.md_code(evil) in body
    assert f"OpenCTI {evil} breaks" not in body  # never outside a code span
    row = x.compatibility_row(run, report, "latest", "src")
    assert x.md_code(evil) in row
    assert "<img" not in row.replace(x.md_code(evil), "")  # the raw tag appears only inside the span


def test_latest_opencti_follows_https_pages_and_selects_the_highest(monkeypatch):
    pages = [
        {"results": [{"name": "7.260930.0"}, {"name": "latest"}],
         "next": "https://hub.docker.com/v2/repositories/opencti/platform/tags?page=2"},
        {"results": [{"name": "7.261210.0-ubi9"}, {"name": "7.261210.0"}], "next": None},
    ]
    calls: list[tuple[str, str]] = []

    def fake_get(host: str, path: str, timeout: float, max_bytes: int, port: int = 443) -> dict:
        calls.append((host, path))
        return pages[len(calls) - 1]

    monkeypatch.setattr(x, "hub_get_json", fake_get)
    assert x.latest_opencti_tag("opencti/platform", 5) == "7.261210.0"
    assert calls[1] == ("hub.docker.com", "/v2/repositories/opencti/platform/tags?page=2")


def test_latest_opencti_refuses_a_non_https_next_link(monkeypatch):
    monkeypatch.setattr(x, "hub_get_json", lambda *args: {"results": [], "next": "http://evil.example/x"})
    with pytest.raises(ValueError, match="non-https"):
        x.latest_opencti_tag("opencti/platform", 5)


def test_latest_opencti_caps_the_number_of_pages(monkeypatch):
    page = {"results": [{"name": "1.0.0"}], "next": "https://hub.docker.com/v2/repositories/opencti/platform/tags?page=99"}
    monkeypatch.setattr(x, "hub_get_json", lambda *args: page)
    with pytest.raises(ValueError, match="pages"):
        x.latest_opencti_tag("opencti/platform", 5)


# --- table-row and issue-body on synthetic records ---------------------------


def synthetic_run() -> dict:
    commit = "5a7954ac2085bdf5133597c2c56c78b794fa7da9"
    platform = "opencti/platform:7.260930.0@sha256:" + "ef" * 32
    return {"date": "2026-12-14T12:00:00Z",
            "candidate": {"image": "ghcr.io/stixaly/ctiparsor:sha-" + commit[:7],
                          "digest_ref": "ghcr.io/stixaly/ctiparsor@sha256:" + "ab" * 32,
                          "commit": commit, "job_git_revs": [commit]},
            "bundles": {"full": {"sha256": "cd" * 32, "validation": "validated", "objects": 47,
                                 "source": "tests/fixtures/sample_report.txt"}},
            "opencti": {"images": {platform: "opencti/platform@sha256:" + "ef" * 32},
                        "image_ref": "opencti/platform:7.261210.0 (platform opencti/platform@sha256:" + "ef" * 32
                                     + ", worker opencti/worker@sha256:" + "01" * 32 + ")"}}


def synthetic_report(passed: bool = True) -> dict:
    check = {"versions": {"opencti": "7.260930.0", "pycti": "7.260930.0"},
             "bundles": {"full": {"sha256": "cd" * 32}},
             "checks": [{"step": "5", "check": "nothing refused: full as admin", "expected": "0 refused",
                         "observed": "0 refused of 47" if passed else "1 refused of 47", "pass": passed}],
             "imports": [{"label": "full (admin)", "refused": []}],
             "transformations": {"full": {"after_import": [], "later": []}}}
    return x.build_report(synthetic_run(), check)


def test_table_row_matches_the_documented_header(tmp_path, capsys):
    run, report = synthetic_run(), synthetic_report()
    (tmp_path / "run.json").write_text(json.dumps(run), encoding="utf-8")
    (tmp_path / "report.json").write_text(json.dumps(report), encoding="utf-8")
    code = x.main(["table-row", "--run", str(tmp_path / "run.json"), "--report", str(tmp_path / "report.json"),
                   "--scope", "qualified", "--source", "local run 2026-12-14"])
    assert code == 0
    row = capsys.readouterr().out.strip()
    cells = [cell.strip() for cell in row.strip().strip("|").split("|")]
    assert len(cells) == 6, row  # the header of docs/support-policy.md has 6 columns
    assert cells[0] == "2026-12-14" and cells[1] == "` qualified `"  # md_code pads inside the span
    assert "7.260930.0" in cells[2] and "sha256:" in cells[2]
    assert "sha256:" in cells[3] and "5a7954a" in cells[3]
    assert cells[4].startswith("PASS") and " of " in cells[4]
    assert cells[5] == "local run 2026-12-14"


def test_table_row_names_the_latest_tag_from_the_run_record():
    row = x.compatibility_row(synthetic_run(), synthetic_report(), "latest", "src")
    assert row.split("|")[2].strip() == "` latest 7.261210.0 `"


def test_issue_body_carries_the_report_the_row_and_the_version(tmp_path):
    run, report = synthetic_run(), synthetic_report(passed=False)
    (tmp_path / "run.json").write_text(json.dumps(run), encoding="utf-8")
    (tmp_path / "report.json").write_text(json.dumps(report), encoding="utf-8")
    out = tmp_path / "issue.md"
    code = x.main(["issue-body", "--run", str(tmp_path / "run.json"), "--report", str(tmp_path / "report.json"),
                   "--opencti", "7.261210.0", "--scope", "latest", "--source", "https://example.test/run",
                   "--run-url", "https://example.test/run", "--out", str(out)])
    assert code == 0
    body = out.read_text(encoding="utf-8")
    assert "7.261210.0" in body and "FAIL" in body
    assert "https://example.test/run" in body
    # the compatibility row is in the body, ready to paste into support-policy.md
    assert "| 2026-12-14 | ` latest 7.261210.0 ` |" in body
    # the report is embedded inside a fence its own content cannot close
    embed = x.summary_markdown(report)
    fence = x._fence_for(embed)
    assert body.count(fence) == 2
    assert fence not in embed


def test_issue_body_caps_the_embedded_report(monkeypatch):
    monkeypatch.setattr(x, "ISSUE_MAX_EMBED", 200)
    body = x.issue_body(synthetic_run(), synthetic_report(), "7.261210.0", "https://example.test/run")
    assert "truncated" in body
    assert len(body) < 200 + 2000  # the cap applies to the embed, the frame around it stays small


def test_the_fence_is_longer_than_any_backtick_run_in_the_report():
    evil = "text ``` more ```` end"
    fence = x._fence_for(evil)
    assert len(fence) == 5 and fence not in evil
