"""scripts/rebuild_bundle_provenance.py (#1690): the exit status reports the verdict
the script prints, an edge without its evidence label or a cap exceeded."""
from __future__ import annotations

from types import SimpleNamespace

from scripts import rebuild_bundle_provenance as rbp


def _relationship(label=None, rule=None):
    return SimpleNamespace(type="relationship", x_evidence_label=label, x_policy_rule=rule)


def _stub(monkeypatch, argv, objects):
    monkeypatch.setattr(rbp.sys, "argv", ["rebuild_bundle_provenance.py", "--job", "job-1", *argv])
    monkeypatch.setattr(rbp, "_check_schema_ready", lambda conn: None)
    monkeypatch.setattr(rbp, "get_conn", lambda: None)
    monkeypatch.setattr(rbp, "_load_job", lambda conn, job: ([], None, "report", "report.txt"))
    monkeypatch.setattr(rbp, "_build_bundle", lambda *a: SimpleNamespace(objects=objects))


def test_an_edge_without_its_evidence_label_fails(monkeypatch, capsys):
    _stub(monkeypatch, [], [_relationship("direct"), _relationship()])

    assert rbp.main() == 1
    assert "1 edge(s) still carry no x_evidence_label" in capsys.readouterr().out


def test_pinned_edges_over_the_cap_fail(monkeypatch, capsys):
    _stub(monkeypatch, ["--max-pinned", "1"],
          [_relationship("direct", rule="r1"), _relationship("direct", rule="r2")])

    assert rbp.main() == 1
    assert "cap respected                : NO" in capsys.readouterr().out


def test_a_labelled_bundle_within_the_cap_passes(monkeypatch, capsys):
    _stub(monkeypatch, [], [_relationship("direct"), _relationship("behavioural", rule="r1")])

    assert rbp.main() == 0
    assert "Every shipped edge carries provenance." in capsys.readouterr().out
