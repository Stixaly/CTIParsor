"""evaluation/verifier_bench.py: the secondary-extraction prompt template and the bench's failure modes.

`_SECONDARY_TEMPLATE` carries a literal JSON example; before the fix its braces
were read by `str.format` as fields and `fit_report` raised `KeyError: '"source"'`,
so `--llm auto` crashed mid-bench with no report written.  These tests pin the
escaped template, `_extraction_secondaire` with a fake llm_fn, the pre-fix
KeyError (proof the test fails without the fix), an off-mode bench that writes
its report on a tiny synthetic gold, and the named BenchError (no report file)
when the measurement crashes.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from evaluation import verifier_bench as vb
from pipeline.llm_parse import fit_report

TEXTE = "APT29 uses SUNBURST in 2024."
ANSWER = '[{"source": "APT29", "type": "uses", "target": "SUNBURST"}]'


def test_secondary_template_formats_without_keyerror() -> None:
    prompt, rule = fit_report(vb._SECONDARY_TEMPLATE, TEXTE, 4000)
    assert TEXTE in prompt                                   # the report text is in the prompt
    assert '[{"source": "APT29", "type": "uses", "target": "SUNBURST"}, ...]' in prompt  # literal, single braces
    assert "variant-of" in prompt                            # the vocabulary of the types
    assert "{text}" not in prompt and "{{" not in prompt     # no placeholder/escape left over
    assert rule                                             # the spotlight rule sentence


def test_extraction_secondaire_calls_llm_fn_with_a_prompt_containing_the_text() -> None:
    appels: list[tuple[str, str]] = []

    def fake_llm(system: str, user: str) -> str:
        appels.append((system, user))
        return ANSWER

    out = vb._extraction_secondaire(TEXTE, fake_llm)
    assert len(appels) == 1
    _system, user = appels[0]
    assert TEXTE in user                                     # the prompt carries the report text
    assert '[{"source": "APT29"' in user                     # the JSON example survived formatting
    assert len(out) == 1
    r = out[0]
    assert (r.source_value, r.relationship_type, r.target_value) == ("APT29", "uses", "SUNBURST")


def test_unescaped_literal_braces_raise_keyerror_before_the_fix() -> None:
    """The pre-fix template (literal braces unescaped) is what crashed `--llm auto`."""
    broken = (
        "Text excerpt:\n---\n{text}\n---\n\n"
        "Return ONLY a JSON array:\n"
        '[{"source": "APT29", "type": "uses", "target": "SUNBURST"}, ...]'
    )
    with pytest.raises(KeyError) as excinfo:
        fit_report(broken, TEXTE, 4000)
    assert excinfo.value.args[0] == '"source"'


def _tiny_gold(root: Path) -> Path:
    gold_root = root / "inhouse"
    doc = gold_root / "benchdoc"
    doc.mkdir(parents=True)
    (doc / "source.txt").write_text(TEXTE, encoding="utf-8")
    (doc / "gold.json").write_text(json.dumps({
        "doc_id": "benchdoc", "status": "gold", "layers": ["relations"],
        "entities": [{"type": "threat_actor", "value": "APT29", "aliases": []},
                     {"type": "malware", "value": "SUNBURST", "aliases": []}],
        "relations": [{"source": "APT29", "type": "uses", "target": "SUNBURST",
                       "quote": "APT29 uses SUNBURST."}],
    }), encoding="utf-8")
    return gold_root


def test_run_bench_off_mode_writes_the_report(tmp_path: Path) -> None:
    gold_root = _tiny_gold(tmp_path)
    out = tmp_path / "bench.md"
    report = vb.run_bench(gold_root=gold_root, llm_mode="off", limit=1, out_path=out,
                          runs_root=tmp_path / "no-runs")
    assert out.is_file() and out.with_suffix(".json").is_file()
    assert report["llm"] == {"mode": "off", "appels": 0}    # llm_fn never called in off mode
    assert report["barrieres"]["3b"]["state"] == vb.MESUREE
    assert report["barrieres"]["3d"]["state"] == vb.NON_MESUREE
    assert report["gold"]["items"] >= 1


def test_run_bench_crash_is_a_named_bencherror_and_writes_no_report(tmp_path: Path) -> None:
    """A crash mid-measurement (here: the injected llm_fn raises) must surface as a
    named BenchError — the CLI exits non-zero — and no report file may appear."""
    gold_root = _tiny_gold(tmp_path)
    out = tmp_path / "bench.md"

    def boom(system: str, user: str) -> str:
        raise RuntimeError("llm indisponible")

    with pytest.raises(vb.BenchError, match="banc interrompu avant l'écriture du rapport"):
        vb.run_bench(gold_root=gold_root, llm_mode="auto", limit=1, out_path=out,
                     llm_fn=boom, runs_root=tmp_path / "no-runs")
    assert not out.exists() and not out.with_suffix(".json").exists()
