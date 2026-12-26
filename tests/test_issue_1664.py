"""scripts/lock_pypi_hashes.py (#1664): a pin the rewrite cannot read is refused, not
left in the lock without its hashes, and the lock is replaced in one piece."""
from __future__ import annotations

import pytest

from scripts import lock_pypi_hashes as lock


@pytest.mark.parametrize("pin", [
    "foo[bar]==1.0 \\\n    --hash=sha256:" + "aa" * 32 + "\n",     # extras: not matched by PIN
    "baz==2.0\n    --hash=sha256:" + "bb" * 32 + "\n",              # no continuation backslash
])
def test_a_pin_that_cannot_be_rewritten_is_refused(tmp_path, pin):
    path = tmp_path / "requirements.lock.txt"
    path.write_text(pin, encoding="utf-8")

    with pytest.raises(SystemExit, match="cannot rewrite"):
        lock.rewrite(str(path))

    assert path.read_text(encoding="utf-8") == pin


def test_the_lock_is_replaced_through_a_temporary_file(tmp_path, monkeypatch):
    path = tmp_path / "requirements.lock.txt"
    path.write_text("foo==1.0 \\\n    --hash=sha256:" + "aa" * 32 + "\n", encoding="utf-8")
    monkeypatch.setattr(lock, "pypi_hashes", lambda name, version: ["cc" * 32])
    replaced = []
    real_replace = lock.os.replace

    def recording_replace(src, dst):
        replaced.append((src, dst))
        real_replace(src, dst)
    monkeypatch.setattr(lock.os, "replace", recording_replace)

    assert lock.rewrite(str(path)) == (1, 1)

    assert [dst for _, dst in replaced] == [str(path)]
    assert path.read_text(encoding="utf-8") == "foo==1.0 \\\n    --hash=sha256:" + "cc" * 32 + "\n"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["requirements.lock.txt"]
