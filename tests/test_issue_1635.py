"""scripts/check_unescape_equivalence.py (#1635): a YARA rule that fails to parse is
not a literal that matches; the check must not print OK over nothing compared."""
from __future__ import annotations

from scripts import check_unescape_equivalence as cue


class _Conn:
    def __init__(self, yara_rows):
        self._yara_rows = yara_rows

    def execute(self, sql, *args):
        rows = self._yara_rows if "yara" in sql else []
        return type("Result", (), {"fetchall": lambda self: rows})()


def _stub(monkeypatch, yara_rows, split):
    monkeypatch.setattr(cue, "init_db", lambda: None)
    monkeypatch.setattr(cue, "get_conn", lambda: _Conn(yara_rows))
    monkeypatch.setattr(cue, "split_rules", split)


def test_a_rule_that_does_not_parse_fails_the_check(monkeypatch, capsys):
    def broken(raw):
        raise ValueError("parser regression")

    _stub(monkeypatch, [("rule-1", "rule X { strings: $a = \"a\" condition: $a }")], broken)

    assert cue.main() == 1
    assert "1 rules not parsed" in capsys.readouterr().out


def test_nothing_checked_fails_the_check(monkeypatch, capsys):
    _stub(monkeypatch, [], lambda raw: [])

    assert cue.main() == 1
    assert "nothing was checked" in capsys.readouterr().out
