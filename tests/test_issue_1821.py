"""The pytest shards of CI and the local GATE v2 (#1821): plan, verification, timings, workflow, check-pr."""
from __future__ import annotations

import argparse
import json
import multiprocessing
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "ci"))
sys.path.insert(0, str(ROOT / "scripts" / "gate"))
import local_gate  # noqa: E402
import shard_plan  # noqa: E402

from scripts import check_release_dossier  # noqa: E402

SHA_F = "f" * 40
SHA_BASE = "0" * 40


def make_repo(tmp_path: Path, files: dict[str, int]) -> None:
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\ntestpaths = tests\npython_files = test_*.py *_test.py eval_pipeline.py\n",
        encoding="utf-8",
    )
    for name, size in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((b"#" + b"x" * max(size - 1, 0))[:size])


def make_report(plan: dict, shard: int, collected: list[str], ran: list[str] | None = None, **changes) -> dict:
    report = {
        "shard": shard,
        "plan_sha256": plan["sha256"],
        "collect_only": False,
        "finished": True,
        "exitstatus": 0,
        "duration": 1.5,
        "stats": {"passed": 2},
        "collected": collected,
        "ran": collected if ran is None else ran,
    }
    report.update(changes)
    return report


def make_inventory(plan: dict, collected: list[str]) -> dict:
    return make_report(plan, 0, collected, ran=[], collect_only=True, stats={})


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def two_shard_repo(tmp_path: Path) -> tuple[dict, Path, list[str]]:
    make_repo(tmp_path, {"tests/test_a.py": 1000, "tests/test_b.py": 1000})
    plan = shard_plan.make_plan(tmp_path, 2, None)
    reports = tmp_path / "reports"
    reports.mkdir()
    nodeids = [f"{group[0]}::t1" for group in plan["groups"]]
    for index, nodeid in enumerate(nodeids):
        write_json(reports / f"shard-{index}.json", make_report(plan, index, [nodeid], stats={"passed": 1}))
    return plan, reports, nodeids


def write_pair(tmp_path: Path, plan: dict, nodeids: list[str]) -> Path:
    reports = tmp_path / "reports"
    reports.mkdir(exist_ok=True)
    for index, nodeid in enumerate(nodeids):
        write_json(reports / f"shard-{index}.json", make_report(plan, index, [nodeid], stats={"passed": 1}))
    return reports


# A. Plan


def test_discovery_keeps_pytest_files_and_ignores_excluded_directories(tmp_path):
    make_repo(tmp_path, {
        "tests/test_a.py": 10,
        "tests/sub/test_b.py": 10,
        "tests/eval_pipeline.py": 10,
        "tests/x_test.py": 10,
        "tests/.hidden/test_x.py": 10,
        "tests/node_modules/test_y.py": 10,
        "tests/venv2/test_z.py": 10,
        "tests/__pycache__/test_c.py": 10,
        "tests/helper.py": 10,
    })
    (tmp_path / "tests/venv2/pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
    assert shard_plan.test_files(tmp_path) == [
        "tests/eval_pipeline.py",
        "tests/sub/test_b.py",
        "tests/test_a.py",
        "tests/x_test.py",
    ]


def test_test_files_requires_a_pytest_section(tmp_path):
    (tmp_path / "pytest.ini").write_text("[other]\ntestpaths = tests\n", encoding="utf-8")
    with pytest.raises(shard_plan.PlanError):
        shard_plan.test_files(tmp_path)


def test_test_files_rejects_a_missing_testpath(tmp_path):
    (tmp_path / "pytest.ini").write_text("[pytest]\ntestpaths = missing\n", encoding="utf-8")
    with pytest.raises(shard_plan.PlanError):
        shard_plan.test_files(tmp_path)


def test_same_inputs_produce_the_same_plan(tmp_path):
    make_repo(tmp_path, {"tests/test_a.py": 1000, "tests/test_b.py": 500, "tests/test_c.py": 250})
    first = shard_plan.make_plan(tmp_path, 2, None)
    second = shard_plan.make_plan(tmp_path, 2, None)
    assert first["sha256"] == second["sha256"]
    assert first["groups"] == second["groups"]


def test_plan_partitions_every_test_file_exactly_once(tmp_path):
    files = {"tests/test_a.py": 1000, "tests/test_b.py": 500, "tests/sub/test_c.py": 250}
    make_repo(tmp_path, files)
    plan = shard_plan.make_plan(tmp_path, 2, None)
    flattened = [name for group in plan["groups"] for name in group]
    assert sorted(flattened) == sorted(files)
    assert len(flattened) == len(set(flattened))


def test_without_history_cost_is_file_size_and_the_largest_file_is_alone(tmp_path):
    make_repo(tmp_path, {
        "tests/test_a.py": 9000,
        "tests/test_b.py": 5000,
        "tests/test_c.py": 4000,
        "tests/test_d.py": 1000,
    })
    plan = shard_plan.make_plan(tmp_path, 3, None)
    assert ["tests/test_a.py"] in plan["groups"]
    assert plan["timed_files"] == 0
    assert plan["timings_sha256"] is None


@pytest.mark.parametrize("kind", ["missing", "empty", "bad_lines", "random_bytes"])
def test_missing_empty_or_corrupt_history_is_ignored(tmp_path, kind):
    make_repo(tmp_path, {"tests/test_a.py": 1000, "tests/test_b.py": 500})
    history = tmp_path / "history.tsv"
    if kind == "empty":
        history.write_text("", encoding="utf-8")
    elif kind == "bad_lines":
        history.write_text(
            "abc\tx\n-1\ttests/test_a.py\ninf\ttests/test_b.py\nnan\ttests/test_b.py\nno tab\n",
            encoding="utf-8",
        )
    elif kind == "random_bytes":
        history.write_bytes(b"\xff\xfe\x00\x80not utf8")
    plan = shard_plan.make_plan(tmp_path, 1, history)
    assert plan["files"] == 2
    assert plan["timed_files"] == 0
    assert shard_plan.read_timings(history) == {}


def test_untimed_file_cost_uses_seconds_per_byte_of_timed_files(tmp_path):
    make_repo(tmp_path, {"tests/test_a.py": 1000, "tests/test_b.py": 3000})
    history = tmp_path / "history.tsv"
    history.write_text("10.0\ttests/test_a.py\n", encoding="utf-8")
    plan = shard_plan.make_plan(tmp_path, 1, history)
    assert plan["expected_cost"] == [40.0]


def test_history_rebalances_shards(tmp_path):
    make_repo(tmp_path, {
        "tests/test_a.py": 1000,
        "tests/test_b.py": 1000,
        "tests/test_c.py": 1,
        "tests/test_d.py": 1,
        "tests/test_e.py": 1,
        "tests/test_f.py": 1,
    })
    history = tmp_path / "history.tsv"
    history.write_text("100.0\ttests/test_a.py\n1.0\ttests/test_b.py\n", encoding="utf-8")
    plan = shard_plan.make_plan(tmp_path, 2, history)
    assert ["tests/test_a.py"] in plan["groups"]


@pytest.mark.parametrize("shards", [0, 65])
def test_invalid_shard_counts_raise_plan_error(tmp_path, shards):
    make_repo(tmp_path, {"tests/test_a.py": 10})
    with pytest.raises(shard_plan.PlanError):
        shard_plan.make_plan(tmp_path, shards, None)


def test_more_shards_than_files_raise_plan_error(tmp_path):
    make_repo(tmp_path, {"tests/test_a.py": 10, "tests/test_b.py": 10})
    with pytest.raises(shard_plan.PlanError):
        shard_plan.make_plan(tmp_path, 3, None)


def test_load_plan_rejects_edited_groups(tmp_path):
    make_repo(tmp_path, {"tests/test_a.py": 10, "tests/test_b.py": 10})
    plan = shard_plan.make_plan(tmp_path, 2, None)
    plan["groups"][0].append("tests/test_b.py")
    path = tmp_path / "plan.json"
    write_json(path, plan)
    with pytest.raises(shard_plan.PlanError):
        shard_plan.load_plan(path)


def test_load_plan_rejects_a_file_in_two_groups_even_with_a_new_sha(tmp_path):
    make_repo(tmp_path, {"tests/test_a.py": 10, "tests/test_b.py": 10})
    plan = shard_plan.make_plan(tmp_path, 2, None)
    plan["groups"][1].append(plan["groups"][0][0])
    plan["sha256"] = shard_plan.plan_sha(plan["groups"])
    path = tmp_path / "plan.json"
    write_json(path, plan)
    with pytest.raises(shard_plan.PlanError):
        shard_plan.load_plan(path)


def test_load_plan_rejects_unreadable_json(tmp_path):
    path = tmp_path / "plan.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(shard_plan.PlanError):
        shard_plan.load_plan(path)


def test_load_plan_rejects_a_shard_count_different_from_groups(tmp_path):
    make_repo(tmp_path, {"tests/test_a.py": 10, "tests/test_b.py": 10})
    plan = shard_plan.make_plan(tmp_path, 2, None)
    plan["shards"] = 3
    path = tmp_path / "plan.json"
    write_json(path, plan)
    with pytest.raises(shard_plan.PlanError):
        shard_plan.load_plan(path)


def test_files_cli_rejects_an_out_of_range_shard(tmp_path):
    make_repo(tmp_path, {"tests/test_a.py": 10, "tests/test_b.py": 10})
    plan = shard_plan.make_plan(tmp_path, 2, None)
    path = tmp_path / "plan.json"
    write_json(path, plan)
    assert shard_plan.main(["files", "--plan", str(path), "--shard", "9"]) == 2


def test_plan_cli_writes_the_plan_and_returns_zero(tmp_path):
    make_repo(tmp_path, {"tests/test_a.py": 10, "tests/test_b.py": 10})
    path = tmp_path / "plan.json"
    assert shard_plan.main([
        "plan", "--root", str(tmp_path), "--shards", "2", "--out", str(path),
    ]) == 0
    assert shard_plan.load_plan(path)["sha256"]

# B. Verification


def test_verify_accepts_two_complete_passing_shards(tmp_path):
    plan, reports, _ = two_shard_repo(tmp_path)
    code, problems, line = shard_plan.verify(plan, reports, None)
    assert code == 0
    assert problems == []
    assert "passed" in line


def test_verify_rejects_a_missing_report(tmp_path):
    plan, reports, _ = two_shard_repo(tmp_path)
    (reports / "shard-1.json").unlink()
    code, problems, _ = shard_plan.verify(plan, reports, None)
    assert code == 2
    assert any("no report" in problem for problem in problems)


def test_verify_rejects_a_shard_index_outside_the_plan(tmp_path):
    plan, reports, _ = two_shard_repo(tmp_path)
    report = make_report(plan, 7, [], stats={})
    write_json(reports / "shard-7.json", report)
    code, problems, _ = shard_plan.verify(plan, reports, None)
    assert code == 2
    assert any("not in the plan" in problem for problem in problems)


def test_verify_rejects_two_files_reporting_the_same_shard(tmp_path):
    plan, reports, _ = two_shard_repo(tmp_path)
    write_json(reports / "shard-9.json", make_report(plan, 0, [], stats={}))
    code, problems, _ = shard_plan.verify(plan, reports, None)
    assert code == 2
    assert any("reported twice" in problem for problem in problems)


def test_verify_rejects_a_report_for_another_plan(tmp_path):
    plan, reports, _ = two_shard_repo(tmp_path)
    report = make_report(plan, 0, ["tests/test_a.py::t1"], stats={"passed": 1})
    report["plan_sha256"] = "0" * 64
    write_json(reports / "shard-0.json", report)
    code, problems, _ = shard_plan.verify(plan, reports, None)
    assert code == 2
    assert any("another plan" in problem for problem in problems)


def test_verify_rejects_an_unfinished_shard(tmp_path):
    plan, reports, nodeids = two_shard_repo(tmp_path)
    report = make_report(plan, 0, [nodeids[0]], stats={"passed": 1}, finished=False)
    write_json(reports / "shard-0.json", report)
    code, problems, _ = shard_plan.verify(plan, reports, None)
    assert code == 2
    assert any("did not run to its end" in problem for problem in problems)


def test_verify_rejects_a_collect_only_shard(tmp_path):
    plan, reports, nodeids = two_shard_repo(tmp_path)
    report = make_report(plan, 0, [nodeids[0]], stats={"passed": 1}, collect_only=True)
    write_json(reports / "shard-0.json", report)
    code, problems, _ = shard_plan.verify(plan, reports, None)
    assert code == 2
    assert any("did not run to its end" in problem for problem in problems)


def test_verify_rejects_a_test_collected_outside_its_group(tmp_path):
    plan, reports, nodeids = two_shard_repo(tmp_path)
    other = plan["groups"][1][0]
    report = make_report(plan, 0, [f"{other}::t1"], stats={"passed": 1})
    write_json(reports / "shard-0.json", report)
    code, problems, _ = shard_plan.verify(plan, reports, None)
    assert code == 2
    assert any("outside its files" in problem for problem in problems)


def test_verify_rejects_a_test_collected_twice_in_one_shard(tmp_path):
    plan, reports, nodeids = two_shard_repo(tmp_path)
    report = make_report(plan, 0, [nodeids[0], nodeids[0]], stats={"passed": 1})
    write_json(reports / "shard-0.json", report)
    code, problems, _ = shard_plan.verify(plan, reports, None)
    assert code == 2
    assert any("collected twice" in problem for problem in problems)


def test_verify_rejects_a_test_collected_by_both_shards(tmp_path):
    plan, reports, nodeids = two_shard_repo(tmp_path)
    write_json(reports / "shard-1.json", make_report(plan, 1, [nodeids[0]], stats={"passed": 1}))
    code, problems, _ = shard_plan.verify(plan, reports, None)
    assert code == 2
    assert any("collected by shards" in problem for problem in problems)


def test_verify_rejects_a_collected_test_that_did_not_run(tmp_path):
    plan, reports, nodeids = two_shard_repo(tmp_path)
    write_json(reports / "shard-0.json", make_report(plan, 0, [nodeids[0]], ran=[], stats={}))
    code, problems, _ = shard_plan.verify(plan, reports, None)
    assert code == 2
    assert any("never ran" in problem for problem in problems)


def test_verify_rejects_an_inventory_with_a_failing_exitstatus(tmp_path):
    plan, reports, nodeids = two_shard_repo(tmp_path)
    inventory = tmp_path / "inventory.json"
    write_json(inventory, make_inventory(plan, nodeids) | {"exitstatus": 2})
    code, problems, _ = shard_plan.verify(plan, reports, inventory)
    assert code == 2
    assert any("not a complete collect-only report" in problem for problem in problems)


def test_verify_rejects_an_inventory_test_no_shard_ran(tmp_path):
    plan, reports, nodeids = two_shard_repo(tmp_path)
    inventory = tmp_path / "inventory.json"
    write_json(inventory, make_inventory(plan, nodeids + ["tests/test_a.py::ghost"]))
    code, problems, _ = shard_plan.verify(plan, reports, inventory)
    assert code == 2
    assert any("ran in no shard" in problem for problem in problems)


def test_verify_rejects_a_shard_test_absent_from_the_inventory(tmp_path):
    plan, reports, nodeids = two_shard_repo(tmp_path)
    inventory = tmp_path / "inventory.json"
    write_json(inventory, make_inventory(plan, nodeids[:1]))
    code, problems, _ = shard_plan.verify(plan, reports, inventory)
    assert code == 2
    assert any("inventory does not list" in problem for problem in problems)


def test_verify_rejects_an_unreadable_report(tmp_path):
    plan, reports, _ = two_shard_repo(tmp_path)
    (reports / "shard-0.json").write_text("{", encoding="utf-8")
    code, problems, _ = shard_plan.verify(plan, reports, None)
    assert code == 2
    assert any("unreadable" in problem for problem in problems)


def test_verify_returns_one_for_a_failing_test(tmp_path):
    plan, reports, nodeids = two_shard_repo(tmp_path)
    report = make_report(
        plan, 0, [nodeids[0]], stats={"passed": 1, "failed": 1}, exitstatus=1,
    )
    write_json(reports / "shard-0.json", report)
    code, _, _ = shard_plan.verify(plan, reports, None)
    assert code == 1


def test_verify_returns_two_for_a_failure_plus_a_missing_report(tmp_path):
    plan, reports, nodeids = two_shard_repo(tmp_path)
    report = make_report(
        plan, 0, [nodeids[0]], stats={"passed": 1, "failed": 1}, exitstatus=1,
    )
    write_json(reports / "shard-0.json", report)
    (reports / "shard-1.json").unlink()
    code, _, _ = shard_plan.verify(plan, reports, None)
    assert code == 2


def test_summary_line_matches_the_release_dossier_regex(tmp_path):
    plan, reports, _ = two_shard_repo(tmp_path)
    _, _, line = shard_plan.verify(plan, reports, None)
    pattern = re.compile(
        r"=+ [^\n]*\b[0-9]+ passed\b[^\n]* in [0-9]+(?:\.[0-9]+)?s\b[^\n]*=+\r?$",
        re.M,
    )
    assert pattern.search(line)
    assert check_release_dossier._PYTEST_SUMMARY.search(line)


def test_summary_line_singular_plural_and_empty_counts():
    line = shard_plan.summary_line(Counter(passed=3, error=1), 2.5, 2)
    assert "1 error" in line
    assert "2 errors" in shard_plan.summary_line(Counter(error=2), 2.5, 2)
    assert "no tests ran" in shard_plan.summary_line(Counter(), 2.5, 2)

# C. Plugin end to end


def plugin_repo(tmp_path: Path) -> tuple[dict, Path, dict]:
    (tmp_path / "pytest.ini").write_text("[pytest]\ntestpaths = tests\n", encoding="utf-8")
    test_file = tmp_path / "tests/test_m.py"
    test_file.parent.mkdir(parents=True)
    test_file.write_text(
        "import pytest\n\n"
        "def test_pass():\n    assert True\n\n"
        "def test_skip():\n    pytest.skip('skip me')\n\n"
        "@pytest.mark.parametrize('value', [1, 2])\n"
        "def test_param(value):\n    assert value in (1, 2)\n",
        encoding="utf-8",
    )
    plan = shard_plan.make_plan(tmp_path, 1, None)
    plan_path = tmp_path / "plan.json"
    write_json(plan_path, plan)
    reports = tmp_path / "reports"
    reports.mkdir()
    env = dict(
        os.environ,
        PYTHONPATH=str(ROOT / "scripts" / "ci"),
        CTIPARSOR_SHARD_REPORT=str(reports / "shard-0.json"),
        CTIPARSOR_SHARD_INDEX="0",
        CTIPARSOR_SHARD_PLAN=plan["sha256"],
    )
    env.pop("PYTEST_ADDOPTS", None)
    return plan, reports, env


def run_plugin(tmp_path: Path, plan: dict, env: dict, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable, "-m", "pytest", "-q", "-p", "pytest_shard_report",
            "-p", "no:cacheprovider", *extra, *plan["groups"][0],
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
    )


def test_plugin_writes_a_complete_report_and_verifies(tmp_path):
    plan, reports, env = plugin_repo(tmp_path)
    result = run_plugin(tmp_path, plan, env)
    assert result.returncode == 0, result.stderr
    report = json.loads((reports / "shard-0.json").read_text(encoding="utf-8"))
    assert len(report["collected"]) == 4
    assert sorted(report["ran"]) == sorted(report["collected"])
    assert report["stats"]["passed"] == 3
    assert report["stats"]["skipped"] == 1
    assert report["finished"] is True
    assert report["collect_only"] is False
    assert report["exitstatus"] == 0
    assert report["shard"] == 0
    assert shard_plan.verify(plan, reports, None)[0] == 0


def test_plugin_collect_only_inventory_and_ghost_test(tmp_path):
    plan, reports, env = plugin_repo(tmp_path)
    assert run_plugin(tmp_path, plan, env).returncode == 0
    inventory = tmp_path / "inventory.json"
    inventory_env = dict(env, CTIPARSOR_SHARD_REPORT=str(inventory))
    result = run_plugin(tmp_path, plan, inventory_env, "--collect-only")
    assert result.returncode == 0, result.stderr
    assert shard_plan.verify(plan, reports, inventory)[0] == 0
    data = json.loads(inventory.read_text(encoding="utf-8"))
    data["collected"].append("tests/test_m.py::test_ghost")
    write_json(inventory, data)
    assert shard_plan.verify(plan, reports, inventory)[0] == 2


def test_plugin_dead_test_leaves_no_report(tmp_path):
    plan, reports, env = plugin_repo(tmp_path)
    (tmp_path / "tests/test_m.py").write_text(
        "import os\n\ndef test_die():\n    os._exit(3)\n", encoding="utf-8",
    )
    plan = shard_plan.make_plan(tmp_path, 1, None)
    result = run_plugin(tmp_path, plan, env)
    assert result.returncode != 0
    assert not (reports / "shard-0.json").exists()
    code, problems, _ = shard_plan.verify(plan, reports, None)
    assert code == 2
    assert any("no report" in problem for problem in problems)


def test_plugin_without_report_variable_writes_nothing(tmp_path):
    plan, reports, env = plugin_repo(tmp_path)
    env.pop("CTIPARSOR_SHARD_REPORT")
    result = run_plugin(tmp_path, plan, env)
    assert result.returncode == 0, result.stderr
    assert list(reports.iterdir()) == []

# D. Timings


def test_merge_timings_blends_old_values_and_adds_new_files(tmp_path):
    history = tmp_path / "history.tsv"
    history.write_text("2.0\ta\n5.0\tb\n", encoding="utf-8")
    merged = shard_plan.merge_timings(history, {"a": 10.0, "c": 3.0}, 0.5)
    assert merged == {"a": 6.0, "b": 5.0, "c": 3.0}


@pytest.mark.parametrize("weight", [0, 1.5])
def test_merge_timings_rejects_invalid_weights(tmp_path, weight):
    with pytest.raises(shard_plan.PlanError):
        shard_plan.merge_timings(tmp_path / "history.tsv", {"a": 1.0}, weight)


def test_write_timings_leaves_only_history_and_lock(tmp_path):
    history = tmp_path / "history.tsv"
    shard_plan.write_timings(history, {"a": 1.0})
    assert sorted(path.name for path in tmp_path.iterdir()) == ["history.tsv"]


def merge_worker(history: str, index: int) -> None:
    for _ in range(20):
        shard_plan.merge_timings(Path(history), {f"f{index}": float(index)}, 0.5)


def test_merge_timings_concurrent_processes_keep_valid_history(tmp_path):
    history = tmp_path / "history.tsv"
    context = multiprocessing.get_context("fork")
    processes = [context.Process(target=merge_worker, args=(str(history), i)) for i in range(4)]
    for process in processes:
        process.start()
    for process in processes:
        process.join(30)
        assert process.exitcode == 0
    assert len(shard_plan.read_timings(history)) == 4
    lines = history.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    for line in lines:
        seconds, name = line.split("\t")
        assert float(seconds) >= 0
        assert name in {f"f{i}" for i in range(4)}


def test_junit_timings_maps_classnames_to_plan_files(tmp_path):
    junit = tmp_path / "junit.xml"
    junit.write_text(
        "<testsuite>"
        "<testcase classname='tests.test_a' time='1.5'/>"
        "<testcase classname='tests.test_a.TestX' time='2.0'/>"
        "<testcase classname='tests.sub.test_b' time='0.5'/>"
        "<testcase classname='other.mod' time='9'/>"
        "</testsuite>",
        encoding="utf-8",
    )
    plan = {"groups": [["tests/test_a.py"], ["tests/sub/test_b.py"]]}
    assert shard_plan.junit_timings(plan, [junit]) == {
        "tests/test_a.py": 3.5,
        "tests/sub/test_b.py": 0.5,
    }

# E. Workflow


@pytest.fixture(scope="module")
def workflow():
    return yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))


def test_fast_tests_job_identity_needs_if_and_final_step(workflow):
    job = workflow["jobs"]["fast-tests"]
    assert job["name"] == "Fast tests (lint + type check + unit tests)"
    assert set(job["needs"]) == {"lint-and-types", "pytest-plan", "pytest", "migrations"}
    assert job["if"] == "always()"  # a skipped required check counts as passed
    last = job["steps"][-1]
    assert last["if"] == "always()"
    assert "toJSON(needs)" in last["env"]["NEEDS"]


def test_pytest_matrix_matches_plan_shards_and_upload_is_hidden(workflow):
    job = workflow["jobs"]["pytest"]
    assert job["strategy"]["fail-fast"] is False
    plan_step = next(
        step for step in workflow["jobs"]["pytest-plan"]["steps"]
        if "shard_plan.py" in step.get("run", "") and "plan" in step.get("run", "")
    )
    match = re.search(r"--shards\s+(\d+)", plan_step["run"])
    assert match is not None
    assert len(job["strategy"]["matrix"]["shard"]) == int(match.group(1))
    upload = next(
        step for step in job["steps"]
        if step.get("uses", "").startswith("actions/upload-artifact")
    )
    assert upload["with"]["include-hidden-files"] is True
    assert "!cancelled()" in upload["if"]


def test_publish_image_needs_fast_tests(workflow):
    assert "fast-tests" in workflow["jobs"]["publish-image"]["needs"]


def test_job_timeouts_and_checkout_credentials(workflow):
    for job in workflow["jobs"].values():
        assert 0 < job["timeout-minutes"] <= 90
        for step in job["steps"]:
            if step.get("uses", "").startswith("actions/checkout"):
                assert step["with"]["persist-credentials"] is False


def test_fast_tests_verify_passes_inventory(workflow):
    step = next(
        step for step in workflow["jobs"]["fast-tests"]["steps"]
        if "shard_plan.py verify" in step.get("run", "")
    )
    assert "--inventory" in step["run"]

# F. local_gate


def test_lineage_of_short_shas_and_plain_names():
    assert local_gate.lineage_of("f1400-82c3ce72") == "f1400"
    assert local_gate.lineage_of("main-53075dc4") == "main"
    assert local_gate.lineage_of("essai") == "essai"
    assert local_gate.lineage_of("fix12-abc") == "fix12-abc"


def test_legacy_lock_state_for_missing_and_unlocked_files(tmp_path):
    path = tmp_path / "legacy.lock"
    assert local_gate.legacy_lock_state(path) is None
    path.write_text("", encoding="utf-8")
    assert local_gate.legacy_lock_state(path) is None


def test_legacy_lock_state_reports_an_exclusive_holder(tmp_path):
    path = tmp_path / "legacy.lock"
    path.write_text("", encoding="utf-8")
    code = (
        "import fcntl, sys, time\n"
        f"fh = open({str(path)!r}, 'a+')\n"
        "fcntl.flock(fh, fcntl.LOCK_EX)\n"
        "print('locked', flush=True)\n"
        "time.sleep(30)\n"
    )
    process = subprocess.Popen(
        [sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        assert process.stdout.readline().strip() == "locked"
        state = local_gate.legacy_lock_state(path)
        assert state is not None
        assert "held exclusively" in state
    finally:
        process.kill()
        process.wait()


def test_write_nonpass_aggregates_skips_and_handles_missing_log(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "pytest.log").write_text(
        "tests/a.py::t1 FAILED                                       [ 10%]\n"
        "FAILED tests/a.py::t1 - AssertionError\n"
        "ERROR tests/b.py::t2 - RuntimeError\n"
        "SKIPPED [2] tests/c.py:3: no x\n"
        "SKIPPED [1] tests/c.py:3: no x\n"
        "tests/a.py::t3 PASSED                                       [ 20%]\n",
        encoding="utf-8",
    )
    local_gate.write_nonpass(out)
    lines = {line.rstrip() for line in (out / "nonpass.txt").read_text(encoding="utf-8").splitlines()}
    assert lines == {
        "tests/a.py::t1 FAILED",
        "FAILED tests/a.py::t1 - AssertionError",
        "ERROR tests/b.py::t2 - RuntimeError",
        "SKIPPED [3] tests/c.py:3: no x",
    }
    missing = tmp_path / "missing"
    missing.mkdir()
    local_gate.write_nonpass(missing)
    assert (missing / "nonpass.txt").read_text(encoding="utf-8") == ""


def gate_settings(tmp_path: Path) -> local_gate.Settings:
    return local_gate.Settings(
        repo=tmp_path,
        out_root=tmp_path / "gate",
        state=tmp_path / "state",
        history=tmp_path / "h.tsv",
        legacy_lock=tmp_path / "l.lock",
        pg_container="x",
        pg_url="postgresql://u:p@h:1",
        python="python3",
    )


def result(
    settings: local_gate.Settings,
    name: str,
    sha: str,
    mode: str = "full",
    ko: tuple[str, ...] = (),
    nonpass: tuple[str, ...] = (),
    state: dict | None = None,
    drop: str | None = None,
) -> None:
    out = settings.out_root / name
    out.mkdir(parents=True, exist_ok=True)
    labels = local_gate.STEPS_FULL if mode == "full" else local_gate.STEPS_QUICK
    lines = [
        f"{label}\t{'KO(1)' if label in ko else 'OK'}\t3s\n" for label in labels
    ]
    (out / "summary.tsv").write_text("".join(lines), encoding="utf-8")
    (out / "sha.txt").write_text(sha + "\n", encoding="utf-8")
    (out / "nonpass.txt").write_text("".join(line + "\n" for line in nonpass), encoding="utf-8")
    if state is not None:
        write_json(out / "state.json", state)
    if drop is not None:
        (out / drop).unlink()


def check_pr(settings: local_gate.Settings, base_sha: str | None = None) -> int:
    args = argparse.Namespace(base="base", branch="branch", sha=SHA_F, base_sha=base_sha)
    return local_gate.cmd_check_pr(settings, args)


def test_check_pr_accepts_identical_full_results(tmp_path):
    settings = gate_settings(tmp_path)
    result(settings, "base", SHA_BASE)
    result(settings, "branch", SHA_F)
    assert check_pr(settings) == 0


def test_check_pr_refuses_a_branch_sha_mismatch(tmp_path):
    settings = gate_settings(tmp_path)
    result(settings, "base", SHA_BASE)
    result(settings, "branch", "1" * 40)
    assert check_pr(settings) == 1


def test_check_pr_refuses_a_quick_branch(tmp_path):
    settings = gate_settings(tmp_path)
    result(settings, "base", SHA_BASE)
    result(settings, "branch", SHA_F, mode="quick")
    assert check_pr(settings) == 1


def test_check_pr_refuses_a_quick_base(tmp_path):
    settings = gate_settings(tmp_path)
    result(settings, "base", SHA_BASE, mode="quick")
    result(settings, "branch", SHA_F)
    assert check_pr(settings) == 1


def test_check_pr_refuses_a_branch_only_failure(tmp_path):
    settings = gate_settings(tmp_path)
    result(settings, "base", SHA_BASE)
    result(settings, "branch", SHA_F, ko=("pytest",))
    assert check_pr(settings) == 1


def test_check_pr_accepts_the_same_failure_on_base_and_branch(tmp_path):
    settings = gate_settings(tmp_path)
    result(settings, "base", SHA_BASE, ko=("pytest",))
    result(settings, "branch", SHA_F, ko=("pytest",))
    assert check_pr(settings) == 0


def test_check_pr_refuses_a_new_nonpass_line(tmp_path):
    settings = gate_settings(tmp_path)
    result(settings, "base", SHA_BASE, nonpass=("old failure",))
    result(settings, "branch", SHA_F, nonpass=("old failure", "new failure"))
    assert check_pr(settings) == 1


def test_check_pr_accepts_a_nonpass_subset(tmp_path):
    settings = gate_settings(tmp_path)
    result(settings, "base", SHA_BASE, nonpass=("old failure", "other failure"))
    result(settings, "branch", SHA_F, nonpass=("old failure",))
    assert check_pr(settings) == 0


@pytest.mark.parametrize("missing", ["summary.tsv", "sha.txt", "nonpass.txt"])
def test_check_pr_refuses_each_missing_branch_file(tmp_path, missing):
    settings = gate_settings(tmp_path)
    result(settings, "base", SHA_BASE)
    result(settings, "branch", SHA_F, drop=missing)
    assert check_pr(settings) == 1


@pytest.mark.parametrize("status", ["broken", "interrupted"])
def test_check_pr_refuses_unfinished_branch_state(tmp_path, status):
    settings = gate_settings(tmp_path)
    result(settings, "base", SHA_BASE)
    result(settings, "branch", SHA_F, state={"status": status, "sha": SHA_F, "mode": "full"})
    assert check_pr(settings) == 1


def test_check_pr_accepts_a_done_v2_state(tmp_path):
    settings = gate_settings(tmp_path)
    result(settings, "base", SHA_BASE)
    result(settings, "branch", SHA_F, state={"status": "done", "sha": SHA_F, "mode": "full"})
    assert check_pr(settings) == 0


def test_check_pr_refuses_a_missing_required_step(tmp_path):
    settings = gate_settings(tmp_path)
    result(settings, "base", SHA_BASE)
    result(settings, "branch", SHA_F)
    summary = settings.out_root / "branch" / "summary.tsv"
    lines = summary.read_text(encoding="utf-8").splitlines(keepends=True)
    summary.write_text("".join(line for line in lines if not line.startswith("pytest\t")), encoding="utf-8")
    assert check_pr(settings) == 1


def test_check_pr_refuses_a_different_base_sha(tmp_path):
    settings = gate_settings(tmp_path)
    result(settings, "base", SHA_BASE)
    result(settings, "branch", SHA_F)
    assert check_pr(settings, base_sha="1" * 40) == 1


@pytest.mark.parametrize(
    ("alone", "avail", "expected"),
    [
        (True, 16000, 8),   # alone, plenty of memory: the whole budget
        (False, 16000, 4),  # beside another GATE: half
        (True, 6000, 5),    # alone, memory caps it: (6000 - 2500) // 700
        (True, 2000, 3),    # memory below the reserve: still the minimum, the guard waits elsewhere
        (False, 3000, 3),
    ],
)
def test_pytest_want_caps_workers_by_budget_share_and_memory(alone, avail, expected):
    assert local_gate.pytest_want(8, 3, alone, avail, 2500, 700) == expected


def _settings_for(tmp_path, monkeypatch):
    for key, value in {"GATE2_REPO": tmp_path, "GATE2_OUT": tmp_path / "out", "GATE2_STATE": tmp_path / "state",
                       "GATE2_HISTORY": tmp_path / "h.tsv", "GATE2_LEGACY_LOCK": tmp_path / "legacy.lock",
                       "GATE2_PG_CONTAINER": "none", "GATE2_PG_URL": "postgresql://x@127.0.0.1:1",
                       "GATE2_PYTHON": sys.executable}.items():
        monkeypatch.setenv(key, str(value))
    return local_gate.Settings.from_env()


def _full_result(root, name, sha):
    d = root / name
    d.mkdir(parents=True)
    rows = "".join(f"{label}\tOK\t1s\n" for label in local_gate.STEPS_FULL)
    (d / "summary.tsv").write_text(rows, encoding="utf-8")
    (d / "sha.txt").write_text(sha + "\n", encoding="utf-8")
    (d / "nonpass.txt").write_text("", encoding="utf-8")
    return d


def test_check_pr_refuses_an_unreadable_state(tmp_path, monkeypatch, capsys):
    s = _settings_for(tmp_path, monkeypatch)
    sha = "a" * 40
    _full_result(s.out_root, "main-x", sha)
    branch = _full_result(s.out_root, "f1-x", sha)
    args = argparse.Namespace(base="main-x", branch="f1-x", sha=sha, base_sha=None)
    assert local_gate.cmd_check_pr(s, args) == 0  # complete v1-style results: accepted
    (branch / "state.json").write_text("{truncated", encoding="utf-8")
    assert local_gate.cmd_check_pr(s, args) != 0
    assert "state.json is unreadable" in capsys.readouterr().out


def test_cleanup_skips_a_live_name_and_cleans_a_dead_run_once(tmp_path, monkeypatch, capsys):
    s = _settings_for(tmp_path, monkeypatch)
    for d in ("requests", "alive", "work"):
        (s.state / d).mkdir(parents=True)
    calls = []
    monkeypatch.setattr(local_gate.subprocess, "run",
                        lambda *a, **k: (calls.append(a), subprocess.CompletedProcess(a, 0))[1])
    local_gate.write_json(s.requests / "dead-1.json", {"name": "dead-1", "status": "running", "sha": "b" * 40,
                                                       "work": str(s.state / "work" / "dead-1.x")})
    holder = local_gate.try_lock(s.state / "alive" / "dead-1.lock")  # a new run of that name
    assert holder is not None
    local_gate.cmd_cleanup(s, argparse.Namespace())
    assert calls == [] and "0 interrupted" in capsys.readouterr().out
    holder.close()
    local_gate.cmd_cleanup(s, argparse.Namespace())
    assert calls and "1 interrupted" in capsys.readouterr().out
    calls.clear()
    local_gate.cmd_cleanup(s, argparse.Namespace())
    assert calls == [] and "0 interrupted" in capsys.readouterr().out


def test_zero_timings_still_spread_files_over_every_shard(tmp_path):
    (tmp_path / "pytest.ini").write_text("[pytest]\ntestpaths = tests\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    names = [f"tests/test_{c}.py" for c in "abcd"]
    for n in names:
        (tmp_path / n).write_text("def test_x():\n    pass\n", encoding="utf-8")
    timings = tmp_path / "t.tsv"
    timings.write_text("".join(f"0.0\t{n}\n" for n in names), encoding="utf-8")
    plan = shard_plan.make_plan(tmp_path, 4, timings)
    assert sorted(len(g) for g in plan["groups"]) == [1, 1, 1, 1]
    assert plan == shard_plan.make_plan(tmp_path, 4, timings)  # still deterministic


def test_settings_refuse_a_budget_that_cannot_run(tmp_path, monkeypatch):
    _settings_for(tmp_path, monkeypatch)
    monkeypatch.setenv("GATE2_PYTEST_BUDGET", "0")
    with pytest.raises(SystemExit):
        local_gate.Settings.from_env()
    monkeypatch.setenv("GATE2_PYTEST_BUDGET", "2")
    monkeypatch.setenv("GATE2_PYTEST_MIN", "3")
    with pytest.raises(SystemExit):
        local_gate.Settings.from_env()


def test_check_pr_needs_the_reference_commit():
    with pytest.raises(SystemExit):
        local_gate.main(["check-pr", "--base", "a", "--branch", "b", "--sha", "c" * 40])


def test_a_shard_with_no_file_fails_instead_of_running_the_whole_suite(workflow):
    run = next(s for s in workflow["jobs"]["pytest"]["steps"] if s.get("name") == "Run this shard's tests")["run"]
    assert "< <(" not in run and "shard-files.txt" in run and '"${#files[@]}" -eq 0' in run


def _wait_for(predicate, seconds=10.0):
    import time
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.1)
    return predicate()


def test_legacy_lock_state_sees_a_waiting_exclusive_flock(tmp_path):
    import fcntl
    path = tmp_path / "gate.lock"
    path.touch()
    shared = local_gate.try_lock(path, fcntl.LOCK_SH)   # a version 2 GATE holding it shared
    assert shared is not None
    waiter = subprocess.Popen(["flock", str(path), "true"])  # a version 1 GATE waiting for it
    try:
        assert _wait_for(lambda: local_gate.legacy_lock_state(path) is not None)
        assert "waiting" in local_gate.legacy_lock_state(path)
    finally:
        shared.close()
        waiter.wait(timeout=10)
    assert local_gate.legacy_lock_state(path) is None


def test_wait_lock_exclusive_waits_for_shared_holders(tmp_path):
    import fcntl
    import time
    path = tmp_path / "quiet.lock"
    shared = local_gate.try_lock(path, fcntl.LOCK_SH)    # a GATE running pytest
    start = time.monotonic()
    got = local_gate.wait_lock(path, fcntl.LOCK_EX, lambda: time.monotonic() - start > 1.5)
    assert got is None                                   # vitest waited, then was stopped
    shared.close()
    got = local_gate.wait_lock(path, fcntl.LOCK_EX, lambda: False)
    assert got is not None
    got.close()


@pytest.mark.skipif(not local_gate.DEATHSIG, reason="setpriv is not installed")
def test_a_child_dies_with_the_gate_process_even_on_sigkill(tmp_path):
    import signal
    pidfile = tmp_path / "child.pid"
    code = (
        "import subprocess, sys, time\n"
        f"sys.path.insert(0, {str(ROOT / 'scripts' / 'gate')!r})\n"
        f"sys.path.insert(0, {str(ROOT / 'scripts' / 'ci')!r})\n"
        "import local_gate\n"
        "p = subprocess.Popen([*local_gate.DEATHSIG, 'sleep', '60'], start_new_session=True)\n"
        f"open({str(pidfile)!r}, 'w').write(str(p.pid))\n"
        "time.sleep(60)\n")
    parent = subprocess.Popen([sys.executable, "-c", code])
    assert _wait_for(lambda: pidfile.is_file() and pidfile.read_text().strip())
    child = int(pidfile.read_text())
    assert Path(f"/proc/{child}").exists()
    parent.send_signal(signal.SIGKILL)
    parent.wait(timeout=10)
    def gone() -> bool:  # no process, or a zombie; it may vanish between two reads
        try:
            return Path(f"/proc/{child}/stat").read_text().split()[2] == "Z"
        except OSError:
            return True

    assert _wait_for(gone)


def test_cleanup_stops_the_processes_left_in_a_dead_runs_directory(tmp_path, monkeypatch, capsys):
    s = _settings_for(tmp_path, monkeypatch)
    for d in ("requests", "alive", "work"):
        (s.state / d).mkdir(parents=True)
    work = s.state / "work" / "dead-2.abc"
    work.mkdir()
    leftover = subprocess.Popen(["sleep", "60"], cwd=work)    # a worker that outlived its GATE
    bystander = subprocess.Popen(["sleep", "60"], cwd=tmp_path)
    try:
        monkeypatch.setattr(local_gate.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0))
        local_gate.write_json(s.requests / "dead-2.json",
                              {"name": "dead-2", "status": "running", "sha": "c" * 40, "work": str(work)})
        local_gate.cmd_cleanup(s, argparse.Namespace())
        assert "1 interrupted" in capsys.readouterr().out
        assert leftover.wait(timeout=20) is not None
        assert not work.exists()
        assert bystander.poll() is None                        # another task's process: untouched
    finally:
        for p in (leftover, bystander):
            if p.poll() is None:
                p.kill()
            p.wait()


def test_timing_sensitive_steps_never_run_beside_pytest_and_pytest_has_its_own_clone():
    src = (ROOT / "scripts/gate/local_gate.py").read_text(encoding="utf-8")
    assert 'with self.quiet_cpu("vitest")' in src and 'with self.quiet_cpu("e2e")' in src
    assert 'quiet.lock", fcntl.LOCK_SH' in src                  # pytest holds it shared
    assert "make_plan(self.tsrc" in src and 'self.clone(mirror, self.work / "tests")' in src


def test_pytest_is_one_gate_at_a_time_on_the_machine():
    src = (ROOT / "scripts/gate/local_gate.py").read_text(encoding="utf-8")
    body = src.split("    def pytest_slots(self)", 1)[1].split("\n    def ", 1)[0]
    assert "elif busy:" in body and "one GATE at a time" in body
    assert "(held and not busy)" not in body


def test_own_leftovers_ignores_a_process_that_only_names_the_directory(tmp_path):
    work = tmp_path / "work" / "dead-3.x"
    work.mkdir(parents=True)
    inside = subprocess.Popen(["sleep", "60"], cwd=work)
    naming = subprocess.Popen(["sleep", "60", str(work / "artifact")], cwd=tmp_path)
    try:
        found = local_gate.own_leftovers(work)
        assert inside.pid in found and naming.pid not in found
    finally:
        for p in (inside, naming):
            p.kill()
            p.wait()


def test_check_pr_refuses_a_version_2_result_without_its_state(tmp_path, monkeypatch, capsys):
    s = _settings_for(tmp_path, monkeypatch)
    sha = "d" * 40
    _full_result(s.out_root, "main-y", sha)
    _full_result(s.out_root, "f2-y", sha)
    s.requests.mkdir(parents=True)
    local_gate.write_json(s.requests / "f2-y.json", {"name": "f2-y", "gate_version": 2, "status": "running"})
    args = argparse.Namespace(base="main-y", branch="f2-y", sha=sha, base_sha=sha)
    assert local_gate.cmd_check_pr(s, args) != 0
    assert "without its state.json" in capsys.readouterr().out


def test_cleanup_keeps_trying_until_postgresql_drops_the_databases(tmp_path, monkeypatch, capsys):
    s = _settings_for(tmp_path, monkeypatch)
    for d in ("requests", "alive", "work"):
        (s.state / d).mkdir(parents=True)
    rc = {"value": 1}
    monkeypatch.setattr(local_gate, "pg_exec", lambda settings, sql: rc["value"])
    for name, status in (("dead-4", "interrupted"), ("dead-5", "running")):
        local_gate.write_json(s.requests / f"{name}.json",
                              {"name": name, "status": status, "sha": "e" * 40,
                               "work": str(s.state / "work" / f"{name}.x")})
    assert local_gate.cmd_cleanup(s, argparse.Namespace()) != 0       # PostgreSQL refused: not cleaned
    assert "2 not completely" in capsys.readouterr().out
    assert not (local_gate.read_json(s.requests / "dead-4.json") or {}).get("cleaned_at")
    assert local_gate.read_json(s.requests / "dead-4.json")["status"] == "interrupted"   # kept
    assert local_gate.read_json(s.requests / "dead-5.json")["status"] == "crashed"
    rc["value"] = 0
    assert local_gate.cmd_cleanup(s, argparse.Namespace()) == 0       # tried again, done
    assert "2 interrupted runs cleaned" in capsys.readouterr().out
    assert local_gate.read_json(s.requests / "dead-4.json").get("cleaned_at")
    assert local_gate.cmd_cleanup(s, argparse.Namespace()) == 0
    assert "0 interrupted" in capsys.readouterr().out


@pytest.mark.parametrize(("key", "value"), [("GATE2_PYTEST_BUDGET", "3.9"), ("GATE2_POLL", "nan"),
                                            ("GATE2_POLL", "inf"), ("GATE2_MAX_WAIT", "-5"),
                                            ("GATE2_MEM_PER_WORKER_MB", "0"), ("GATE2_LIGHT_SLOTS", "two")])
def test_settings_refuse_values_that_are_not_what_they_must_be(tmp_path, monkeypatch, key, value):
    _settings_for(tmp_path, monkeypatch)
    monkeypatch.setenv(key, value)
    with pytest.raises(SystemExit):
        local_gate.Settings.from_env()


def test_ci_clears_pytest_addopts_for_the_inventory_and_the_shards(workflow):
    inventory = next(s for s in workflow["jobs"]["lint-and-types"]["steps"]
                     if s.get("name", "").startswith("Test inventory"))
    shard = next(s for s in workflow["jobs"]["pytest"]["steps"] if s.get("name") == "Run this shard's tests")
    assert inventory["env"]["PYTEST_ADDOPTS"] == "" and shard["env"]["PYTEST_ADDOPTS"] == ""
