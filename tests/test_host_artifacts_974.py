"""Report text through Stage 2, reviewable spans, and the real STIX stages."""
from __future__ import annotations

import uuid

import pytest

from api.run_config import captured_env
from models.schemas import EntityType
from pipeline.extraction_scope import offered_types, parse_types
from pipeline.orchestrator import Document, RunOptions, run_document
from pipeline.stage2_extraction import discarded_counts, extract_entities
from pipeline.stage3_llm import LLMEnrichmentResult
from pipeline.stage4_stix_mapping import build_stix_bundle, verify_ioc_coverage
from pipeline.stage5_validation import INVALID, VALIDATED, validate_and_export, validate_bundle


@pytest.fixture(autouse=True)
def host_artifacts_on(monkeypatch):
    monkeypatch.setenv("EXTRACT_HOST_ARTIFACTS", "true")


def _host(text):
    return [e for e in extract_entities(text) if e.entity_type.value in {"mutex", "command_line"}]


def _bundle(text):
    return build_stix_bundle(extract_entities(text), LLMEnrichmentResult(), "Host evidence",
                             report_text=text, graph_completion=False)


def test_triggered_mutexes_and_lists_keep_exact_values_and_spans():
    text = (
        "The sample created mutexes: {7D28E457-8B4F-45BC-BF44-A5B37032B46A}, "
        'Global\\UpdateLock, Local\\SessionLock and "Sample Lock".\n'
        "A mutant named 'Sample Lock' was also observed.\n"
        "Mutexes:\n"
        '  - "Another Lock"\n'
        "  - Local\\ListLock\n"
        "\n"
        '  - "An unrelated list"'
    )
    found = _host(text)
    assert [e.value for e in found] == [
        "{7D28E457-8B4F-45BC-BF44-A5B37032B46A}", r"Global\UpdateLock",
        r"Local\SessionLock", "Sample Lock", "Another Lock", r"Local\ListLock",
    ]
    for entity in found:
        assert entity.entity_type == EntityType.MUTEX
        assert all(text[m.start:m.end] == entity.value and entity.value in m.sentence for m in entity.mentions)
    assert len(found[3].mentions) == 2


def test_mutex_prose_functions_and_substrings_do_not_supply_names():
    text = (
        "The mutex is created early and the program uses a mutex to avoid duplicates.\n"
        "The software has a mutex name. The API CreateMutexA is used.\n"
        'CreateMutexA("Global\\OnlyAnApiCall"), antimutex: "False", émutex: "False".\n'
        'The program created mutex "OnlyThisOne".'
    )
    assert [e.value for e in _host(text)] == ["OnlyThisOne"]


@pytest.mark.parametrize("command", [
    'powershell.exe -NoProfile -Command "Write-Output \'Report ready\'"',
    'cmd.exe /c "echo Ready"',
    r"rundll32.exe C:\Lab\sample.dll,DisplayVersion",
    r"reg query HKCU\Software\Example",
    'schtasks.exe /Query /TN "Daily Task"',
    r"certutil -hashfile C:\Lab\sample.txt SHA256",
    "wmic os get Caption",
    """bash -c 'curl -I "https://example.test/health"'""",
    "curl -I https://example.test/",
])
def test_allowlisted_commands_are_literal(command):
    text = f"The report recorded `{command}` before the next step."
    [candidate] = _host(text)
    [mention] = candidate.mentions
    assert candidate.entity_type.value == "command_line" and candidate.value == command
    assert text[mention.start:mention.end] == command and mention.sentence == text


def test_command_prose_and_longer_tokens_are_excluded():
    text = (
        "PowerShell is used to inspect the system.\n"
        "cmd.exe was launched by the user.\n"
        "fakepowershell.exe -NoProfile\n"
        "PowerShell.exe.backup -NoProfile\n"
        "The sample launched cmd.exe /c echo Ready. The command ended normally.\n"
        "cmd.exe /c echo Hello was launched by the user.\n"
    )
    assert [e.value for e in _host(text)] == ["cmd.exe /c echo Ready"]
    assert discarded_counts()["host_artifact_ambiguous"] == 1


def test_only_explicit_wrap_is_joined():
    text = (
        "curl -I \\\n"
        "  --url https://example.test/\n"
        "curl -I\n"
        "  --url https://other.example.test/\n"
        "certutil\n"
        "  -help\n"
    )
    [kept] = _host(text)
    [where] = kept.mentions
    assert kept.value == "curl -I   --url https://example.test/"
    assert text[where.start:where.end] == "curl -I \\\n  --url https://example.test/"
    assert discarded_counts()["host_artifact_ambiguous"] == 2


def test_caps_controls_and_unclosed_quotes_are_reported():
    start = ('mutex: "' + 'x' * 2049 + '"\n'
             'mutex: "Test\u202eName"\n'
             '`powershell -Command "unterminated\n'
             '`cmd /c echo Bad\x00Input`\n')
    small = start + 'mutex: "Sample0"\n'
    assert [e.value for e in _host(small)] == ["Sample0"]
    expected = {"host_artifact_value_cap": 1, "host_artifact_ambiguous": 1,
                "host_artifact_invalid_value": 2}
    assert expected.items() <= discarded_counts().items()
    large = start + "".join(f'mutex: "Sample{n}"\n' for n in range(600))
    found = _host(large)
    assert len(found) == 256 and found[-1].value == "Sample255"
    assert discarded_counts()["host_artifact_report_cap"] == 344


def test_escaped_unicode_patterns_and_case_distinct_stable_ids(tmp_path):
    command = r"""powershell.exe -Command "Write-Output 'C:\Équipe\Notes'" """
    command = command.rstrip()
    text = (
        f"Observed `{command}` twice: `{command}`.\n"
        f"Also observed `{command.replace('Notes', 'notes')}`.\n"
        """The mutexes: "Global\\Café'sLock", "Global\\Café'slock"."""
    )
    bundle = _bundle(text)
    other_run = _bundle(text)
    objects = [o for o in bundle.objects if o.type in {"mutex", "process"}]
    assert len(objects) == len({o.id for o in objects}) == 4
    for observable in objects:
        value = observable.get("command_line") or observable.name
        assert all(text[m["start"]:m["end"]] == value for m in observable["x_ctiparsor_mentions"])
    process = next(o for o in objects if o.get("command_line") == command)
    assert len(process.x_ctiparsor_mentions) == 2
    assert {o.id for o in objects} == {o.id for o in other_run.objects if o.type in {"mutex", "process"}}
    expected_id = uuid.uuid5(uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7"),
                             r"""{"command_line":"powershell.exe -Command \"Write-Output 'C:\\Équipe\\Notes'\""}""")
    assert process.id == f"process--{expected_id}"
    patterns = {o.pattern for o in bundle.objects if o.type == "indicator"}
    assert r"[mutex:name = 'Global\\Café\'sLock']" in patterns
    assert r"""[process:command_line = 'powershell.exe -Command "Write-Output \'C:\\Équipe\\Notes\'"']""" in patterns
    coverage = verify_ioc_coverage(extract_entities(text), bundle, report_text=text)
    assert not coverage["missing_sco"] and not coverage["missing_indicator"]
    validation = validate_and_export(bundle, str(tmp_path / "host.json"))
    assert validation.status == VALIDATED, validation.errors
    assert any("must use UUIDv4" in w and "OpenCTI standard ID" in w for w in validation.warnings)
    foreign_id = "process--" + str(uuid.uuid5(uuid.NAMESPACE_URL, command))
    invalid = validate_bundle(bundle.serialize().replace(process.id, foreign_id), quiet=True)
    assert invalid.status == INVALID and any(foreign_id in error for error in invalid.errors)


def test_off_and_unset_match_and_keep_command_inner_iocs(monkeypatch):
    command = "powershell.exe -Command 'Write-Output hxxps://example[.]test/health'"
    text = f"Observed `{command}` and mutex Global\\Lock."

    def facts() -> set[tuple[str, str]]:
        return {(e.entity_type.value, e.value) for e in extract_entities(text)}

    on = facts()
    assert {("command_line", command), ("mutex", r"Global\Lock")} <= on
    monkeypatch.setenv("EXTRACT_HOST_ARTIFACTS", "false")
    off = facts()
    assert ("file", "powershell.exe") in off and ("url", "https://example.test/health") in off
    assert off == {(kind, value) for kind, value in on if kind not in {"mutex", "command_line"}}
    monkeypatch.delenv("EXTRACT_HOST_ARTIFACTS")
    assert facts() == off
    assert captured_env()["EXTRACT_HOST_ARTIFACTS"] == "false"


def test_scope_and_stage_report_use_document_spans(monkeypatch):
    assert {"mutex", "process"} <= set(offered_types())
    assert captured_env()["EXTRACT_HOST_ARTIFACTS"] == "true"
    text = ('Natural report text about an incident. ' * 135 +
            '\n`cmd /c echo Ready` and mutex "ReportLock".\n' +
            'curl -I\n  --url https://example.test/')
    scope = parse_types(["process"])
    result = run_document(Document(text=text, original_filename="r.txt", extraction_types=scope),
                          RunOptions(disabled=frozenset({"2f"})))
    assert [e.value for e in result.entities] == ["cmd /c echo Ready"]
    [m] = result.entities[0].mentions
    assert m.start == text.index("cmd /c") and text[m.start:m.end] == "cmd /c echo Ready"
    assert not any(o.type in {"mutex", "indicator"} for o in result.bundle.objects)
    stage_2 = next(s for s in result.stage_report() if s["stage"] == "2")
    assert stage_2["host_artifacts"]["discarded"] == {"host_artifact_ambiguous": 1}
    small = run_document(Document(text="A report with no host artifacts.", extraction_types=scope),
                         RunOptions(disabled=frozenset({"2f"})))
    small_2 = next(s for s in small.stage_report() if s["stage"] == "2")
    assert small_2["host_artifacts"] == {"status": "ran", "entities": 0, "discarded": {}}
    capped = run_document(Document(text="`cmd /c echo Ready`\n" * 257, extraction_types=scope),
                          RunOptions(disabled=frozenset({"2f"})))
    capped_2 = next(s for s in capped.stage_report() if s["stage"] == "2")
    assert capped_2["status"] == "degraded"
    assert capped_2["host_artifacts"]["discarded"] == {"host_artifact_report_cap": 1}
    assert len(capped.entities[0].mentions) == 256
    monkeypatch.setenv("EXTRACT_HOST_ARTIFACTS", "false")
    assert not {"mutex", "process"} & set(offered_types())
    assert parse_types(["process"]) == scope
