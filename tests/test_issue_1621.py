"""Issue #1621 — the regexes of gazetteer_context_rules.json go through the regex guard."""
import pytest

from pipeline import gazetteer_context, regex_safety


def test_the_arguments_are_compiled_by_the_guard(monkeypatch):
    seen = []
    real = regex_safety.compile_pattern
    monkeypatch.setattr(gazetteer_context, "compile_pattern",
                        lambda source, flags=0: seen.append(source) or real(source, flags))
    gazetteer_context._args_re.cache_clear()
    try:
        assert gazetteer_context._command("ping -t host", 0, 4, r"-[a-z]\b")
        assert seen == [r"[ \t]+-[a-z]\b"]
    finally:
        gazetteer_context._args_re.cache_clear()


@pytest.mark.parametrize(("text", "expected"), [
    ("ping -T host", True), ("ping -tx host", False), ("ping the host", False),
    ("ping -cé", True),        # \b is ASCII with re2 as with re: the answer is the same with both
])
def test_a_word_boundary_reads_the_same_with_both_engines(text, expected):
    assert gazetteer_context._command(text, 0, 4, r"-[a-z]\b") is expected
