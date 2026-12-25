"""Unit and CLI tests for the #956 few-shot example selector and leakage guard."""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from pipeline.fewshot_selector import (
    ALLOWED_SOURCE_SPLITS,
    ARMS,
    DEFAULT_K_GRID,
    DEFAULT_ORDERING,
    ORDERINGS,
    FewShotExample,
    SelectionRequest,
    default_synthetic_fewshot_fixture,
    estimate_tokens,
    select_fewshot_examples,
    validate_example_bank_leakage,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_SCRIPT = REPO_ROOT / "scripts" / "eval_fewshot_selection.py"


def _make_example(
    example_id: str,
    report_id: str,
    digest: str,
    passage: str,
    *,
    source_split: str = "annoctr_train",
    expected_output: str = '{"entities": []}',
    entity_types: tuple[str, ...] = ("malware",),
    is_negative: bool = False,
    negative_kind: str | None = None,
) -> FewShotExample:
    return FewShotExample(
        example_id=example_id,
        report_id=report_id,
        document_sha256=digest,
        source_split=source_split,
        passage=passage,
        expected_output=expected_output,
        entity_types=entity_types,
        is_negative=is_negative,
        negative_kind=negative_kind,
    )


def test_module_constants_match_issue_956_update() -> None:
    assert DEFAULT_K_GRID == (1, 2, 4)
    assert DEFAULT_ORDERING == "ascending_proximity"
    assert ORDERINGS == ("ascending_proximity", "descending_proximity")
    assert ARMS == (
        "proximity",
        "random_control",
        "type_overlap_control",
        "explicit_guidelines",
        "proximity_plus_guidelines",
    )
    assert ALLOWED_SOURCE_SPLITS == frozenset({"annoctr_train"})


def test_no_top_level_error_or_exception_classes() -> None:
    src = (REPO_ROOT / "pipeline" / "fewshot_selector.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    bad = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name.endswith(("Error", "Exception"))
    ]
    assert bad == []


def test_negative_example_validation_and_preservation() -> None:
    with pytest.raises(ValueError, match="is_negative is False"):
        _make_example("bad-1", "r1", "a" * 64, "text", is_negative=False, negative_kind="comparison_only")
    with pytest.raises(ValueError, match="non-empty negative_kind"):
        _make_example("bad-2", "r1", "a" * 64, "text", is_negative=True, negative_kind="  ")

    fixture = default_synthetic_fewshot_fixture()
    neg_kinds = {ex.negative_kind for ex in fixture["examples"] if ex.is_negative}
    assert {"comparison_only", "empty_extraction"} <= neg_kinds


@pytest.mark.parametrize("bad_split", ["annoctr_dev", "annoctr_test", "inhouse_eval", "unknown"])
def test_leakage_guard_rejects_disallowed_source_split(bad_split: str) -> None:
    ex = _make_example("ex-bad", "r1", "a" * 64, "passage", source_split=bad_split)
    with pytest.raises(ValueError, match="source_split"):
        validate_example_bank_leakage([ex], forbidden_document_sha256s=set())


def test_leakage_guard_rejects_empty_and_forbidden_sha256_case_insensitively() -> None:
    empty_hash = _make_example("ex-empty", "r1", "   ", "passage")
    with pytest.raises(ValueError, match="empty"):
        validate_example_bank_leakage([empty_hash], forbidden_document_sha256s=set())

    fixture = default_synthetic_fewshot_fixture()
    forbidden = next(iter(fixture["forbidden_document_sha256s"]))
    leaked_upper = _make_example(
        "ex-upper",
        "dev-rpt-99",
        f"  {forbidden.upper()}  ",
        "disguised dev text",
        source_split="annoctr_train",
    )
    with pytest.raises(ValueError, match="ADR-0060 leakage guard"):
        validate_example_bank_leakage([leaked_upper], forbidden_document_sha256s={forbidden})

    # Fail-closed even for zero-example explicit_guidelines arm.
    with pytest.raises(ValueError, match="ADR-0060 leakage guard"):
        select_fewshot_examples(
            [leaked_upper],
            SelectionRequest(
                target_passage="PowerShell beacon.",
                target_entity_types=("tool",),
                arm="explicit_guidelines",
                k=0,
            ),
            forbidden_document_sha256s={forbidden},
            explicit_guidelines="Rule 1: stay grounded.",
        )


def test_proximity_arm_and_ordering_closest_last_vs_first() -> None:
    bank = [
        _make_example("far", "r1", "1" * 64, "quantum gardening recipe orchard apples"),
        _make_example("mid", "r2", "2" * 64, "malware beacon network server log"),
        _make_example("near", "r3", "3" * 64, "encoded powershell beacon https command control server"),
    ]
    target = "encoded powershell beacon https command control server alert"

    asc = select_fewshot_examples(
        bank,
        SelectionRequest(
            target_passage=target,
            target_entity_types=("tool",),
            arm="proximity",
            k=2,
            ordering="ascending_proximity",
        ),
        forbidden_document_sha256s=set(),
    )
    desc = select_fewshot_examples(
        bank,
        SelectionRequest(
            target_passage=target,
            target_entity_types=("tool",),
            arm="proximity",
            k=2,
            ordering="descending_proximity",
        ),
        forbidden_document_sha256s=set(),
    )

    assert [ex.example_id for ex in asc.selected_examples] == ["mid", "near"]
    assert [ex.example_id for ex in desc.selected_examples] == ["near", "mid"]
    assert asc.ordering == "ascending_proximity"
    assert desc.ordering == "descending_proximity"
    assert asc.leakage_checked is True
    assert asc.guidelines_text == ""


def test_type_overlap_control_isolates_entity_types_from_lexical_proximity() -> None:
    bank = [
        _make_example(
            "lexical-only",
            "r1",
            "1" * 64,
            "encoded powershell beacon https command control server",
            entity_types=("indicator",),
        ),
        _make_example(
            "type-match",
            "r2",
            "2" * 64,
            "unrelated orchard weather forecast rainfall",
            entity_types=("threat-actor", "malware", "tool"),
        ),
    ]
    res = select_fewshot_examples(
        bank,
        SelectionRequest(
            target_passage="encoded powershell beacon https command control server",
            target_entity_types=("threat-actor", "malware", "tool"),
            arm="type_overlap_control",
            k=1,
        ),
        forbidden_document_sha256s=set(),
    )
    assert [ex.example_id for ex in res.selected_examples] == ["type-match"]


def test_random_control_is_deterministic_and_permutation_invariant() -> None:
    fixture = default_synthetic_fewshot_fixture()
    bank = fixture["examples"]
    forbidden = fixture["forbidden_document_sha256s"]
    req = SelectionRequest(
        target_passage=fixture["target_passage"],
        target_entity_types=fixture["target_entity_types"],
        arm="random_control",
        k=4,
        seed=956,
    )
    r1 = select_fewshot_examples(bank, req, forbidden_document_sha256s=forbidden)
    r2 = select_fewshot_examples(tuple(reversed(bank)), req, forbidden_document_sha256s=forbidden)
    assert [ex.example_id for ex in r1.selected_examples] == [ex.example_id for ex in r2.selected_examples]

    req_other_seed = SelectionRequest(
        target_passage=fixture["target_passage"],
        target_entity_types=fixture["target_entity_types"],
        arm="random_control",
        k=4,
        seed=2026,
    )
    r3 = select_fewshot_examples(bank, req_other_seed, forbidden_document_sha256s=forbidden)
    assert {ex.example_id for ex in r1.selected_examples} != {ex.example_id for ex in r3.selected_examples}


def test_explicit_guidelines_and_hybrid_arms() -> None:
    fixture = default_synthetic_fewshot_fixture()
    bank = fixture["examples"]
    forbidden = fixture["forbidden_document_sha256s"]
    rules = fixture["explicit_guidelines"]

    guide_only = select_fewshot_examples(
        bank,
        SelectionRequest(
            target_passage=fixture["target_passage"],
            target_entity_types=fixture["target_entity_types"],
            arm="explicit_guidelines",
            k=2,
        ),
        forbidden_document_sha256s=forbidden,
        explicit_guidelines=rules,
    )
    assert guide_only.selected_examples == ()
    assert guide_only.guidelines_text == rules
    assert guide_only.budget.examples_tokens == 0
    assert guide_only.budget.guidelines_tokens == estimate_tokens(rules)
    assert any("selects 0 examples" in w for w in guide_only.warnings)

    hybrid = select_fewshot_examples(
        bank,
        SelectionRequest(
            target_passage=fixture["target_passage"],
            target_entity_types=fixture["target_entity_types"],
            arm="proximity_plus_guidelines",
            k=2,
        ),
        forbidden_document_sha256s=forbidden,
        explicit_guidelines=rules,
    )
    prox = select_fewshot_examples(
        bank,
        SelectionRequest(
            target_passage=fixture["target_passage"],
            target_entity_types=fixture["target_entity_types"],
            arm="proximity",
            k=2,
        ),
        forbidden_document_sha256s=forbidden,
    )
    assert [ex.example_id for ex in hybrid.selected_examples] == [ex.example_id for ex in prox.selected_examples]
    assert hybrid.guidelines_text == rules
    assert hybrid.budget.guidelines_tokens > 0
    assert hybrid.budget.examples_tokens == prox.budget.examples_tokens


def test_multi_report_diversity_cap() -> None:
    bank = [
        _make_example("same-a", "dup-rpt", "1" * 64, "powershell beacon https loader staging"),
        _make_example("same-b", "dup-rpt", "1" * 64, "powershell beacon https loader c2"),
        _make_example("other", "other-rpt", "2" * 64, "unrelated network alert"),
    ]
    capped = select_fewshot_examples(
        bank,
        SelectionRequest(
            target_passage="powershell beacon https loader staging",
            target_entity_types=("tool",),
            arm="proximity",
            k=2,
            max_per_report=1,
        ),
        forbidden_document_sha256s=set(),
    )
    assert len({ex.report_id for ex in capped.selected_examples}) == 2

    uncapped = select_fewshot_examples(
        bank,
        SelectionRequest(
            target_passage="powershell beacon https loader staging",
            target_entity_types=("tool",),
            arm="proximity",
            k=2,
            max_per_report=2,
        ),
        forbidden_document_sha256s=set(),
    )
    assert {ex.example_id for ex in uncapped.selected_examples} == {"same-a", "same-b"}


def test_token_budget_displacement_and_instruction_protection() -> None:
    assert estimate_tokens("") == 0
    assert estimate_tokens("   ") == 0
    assert estimate_tokens("T1059.001") == 3
    assert estimate_tokens("alpha beta") < estimate_tokens("alpha beta gamma")

    # Instructions + reserved output exceeding max_prompt_tokens must fail.
    with pytest.raises(ValueError, match="never truncated"):
        select_fewshot_examples(
            [],
            SelectionRequest(
                target_passage="text",
                target_entity_types=(),
                arm="explicit_guidelines",
                k=0,
                max_prompt_tokens=100,
                instruction_tokens=60,
                reserved_output_tokens=50,
            ),
            forbidden_document_sha256s=set(),
            explicit_guidelines="rule",
        )

    # Exact displacement calculation when extras reduce available passage space.
    target = " ".join(f"word{i}" for i in range(40))
    ex = _make_example("ex-1", "r1", "1" * 64, "sample example text", expected_output="ok")
    res = select_fewshot_examples(
        [ex],
        SelectionRequest(
            target_passage=target,
            target_entity_types=("malware",),
            arm="proximity_plus_guidelines",
            k=1,
            max_prompt_tokens=100,
            instruction_tokens=30,
            reserved_output_tokens=20,
        ),
        forbidden_document_sha256s=set(),
        explicit_guidelines="Keep grounded entities only.",
    )
    b = res.budget
    base_available = 100 - 30 - 20
    assert b.instruction_tokens == 30
    assert b.reserved_output_tokens == 20
    assert b.passage_tokens_full == 40
    assert b.remaining_passage_tokens == max(0, base_available - b.guidelines_tokens - b.examples_tokens)
    assert b.displaced_passage_tokens == (
        min(b.passage_tokens_full, base_available) - min(b.passage_tokens_full, b.remaining_passage_tokens)
    )
    assert b.passage_truncated is True

    # JSON round-trip of SelectionResult.to_dict().
    encoded = json.dumps(res.to_dict())
    decoded = json.loads(encoded)
    assert decoded["budget"]["displaced_passage_tokens"] == b.displaced_passage_tokens
    assert decoded["selected_examples"][0]["example_id"] == "ex-1"


def test_request_validation_rejects_invalid_inputs() -> None:
    fixture = default_synthetic_fewshot_fixture()
    bank = fixture["examples"]
    forbidden = fixture["forbidden_document_sha256s"]
    invalid_requests = (
        SelectionRequest(target_passage="text", target_entity_types=(), arm="bad_arm", k=1),
        SelectionRequest(target_passage="text", target_entity_types=(), arm="proximity", k=1, ordering="random"),
        SelectionRequest(target_passage="text", target_entity_types=(), arm="proximity", k=-1),
        SelectionRequest(target_passage="text", target_entity_types=(), arm="proximity", k=1, max_per_report=0),
        SelectionRequest(target_passage="text", target_entity_types=(), arm="proximity", k=1, max_prompt_tokens=-1),
        SelectionRequest(target_passage="text", target_entity_types=(), arm="proximity", k=1, instruction_tokens=-1),
        SelectionRequest(
            target_passage="text",
            target_entity_types=(),
            arm="proximity",
            k=1,
            reserved_output_tokens=-1,
        ),
    )
    for req in invalid_requests:
        with pytest.raises(ValueError):
            select_fewshot_examples(bank, req, forbidden_document_sha256s=forbidden)


def test_cli_help_json_and_output_files(tmp_path: Path) -> None:
    help_proc = subprocess.run(
        [sys.executable, str(CLI_SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--out-json" in help_proc.stdout
    assert "--out-md" in help_proc.stdout
    assert "--seed" in help_proc.stdout

    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(CLI_SCRIPT),
            "--json",
            "--seed",
            "1234",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["issue"] == 956
    assert payload["real_llm_executed"] is False
    assert payload["stage3_llm_unchanged"] is True
    assert payload["runtime_default_changed"] is False
    assert payload["seed"] == 1234
    assert payload["k_grid"] == [1, 2, 4]
    assert payload["leakage_probe"]["caught"] is True
    # 4 example arms * 3 k values * 2 orderings + 1 explicit_guidelines arm * 1 k * 2 orderings = 26 rows
    assert len(payload["rows"]) == 26
    assert out_json.exists()
    assert json.loads(out_json.read_text(encoding="utf-8")) == payload
    md_text = out_md.read_text(encoding="utf-8")
    assert md_text.startswith("# Few-shot selection offline evaluation (#956)")
    assert "real_llm_executed" in md_text
