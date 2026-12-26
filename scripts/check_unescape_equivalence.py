"""A/B the unescape refactor on real corpus data.

The stored `rule_atoms` answer the wrong question — they reflect whenever
`build_rule_atoms.py` last ran, not the commit under test. This compares the
OLD `_unescape_content` / `_unescape_literal` bodies (pasted verbatim below,
straight from git) against the shared `textutil.unescape` the modules now call,
over every string literal the real corpus actually contains.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from api.db import get_conn, init_db
from pipeline.detection.suricata_atoms import _SURICATA_ESCAPES, _unescape_content, parse_options
from pipeline.detection.yara_atoms import _YARA_ESCAPES, _unescape_literal, split_rules


def old_unescape(value: str, table: dict[str, str]) -> str:
    """The pre-refactor body, identical in both modules bar the table name."""
    if not isinstance(value, str):
        return ""
    parts: list[str] = []
    i = 0
    n = len(value)
    while i < n:
        if value[i] == "\\" and i + 1 < n:
            nxt = value[i + 1]
            if nxt in table:
                parts.append(table[nxt])
            else:
                parts.append("\\")
                parts.append(nxt)
            i += 2
        else:
            parts.append(value[i])
            i += 1
    return "".join(parts)


def main() -> int:
    init_db()
    conn = get_conn()

    checked = 0
    unparsed: list[str] = []
    mismatches: list[tuple[str, str, str, str]] = []

    # --- Suricata: every content: option value in the corpus -------------
    rows = conn.execute(
        "SELECT id, raw FROM detection_rules WHERE format='suricata' AND raw != ''"
    ).fetchall()
    for rule_id, raw in rows:
        if not isinstance(raw, str):
            continue
        o, c = raw.find("("), raw.rfind(")")
        if o == -1 or c <= o:
            continue
        for _key, value in parse_options(raw[o + 1:c]):
            if not isinstance(value, str) or not value:
                continue
            checked += 1
            new = _unescape_content(value)
            old = old_unescape(value, _SURICATA_ESCAPES)
            if new != old:
                mismatches.append((rule_id, value, old, new))
    print(f"suricata: {len(rows)} rules, {checked} option values checked")

    # --- YARA: every text string literal in the corpus -------------------
    before = checked
    rows = conn.execute(
        "SELECT id, raw FROM detection_rules WHERE format='yara' AND raw != ''"
    ).fetchall()
    for rule_id, raw in rows:
        if not isinstance(raw, str):
            continue
        try:
            rules = split_rules(raw)
        except Exception:
            # A rule the parser rejects is literals never compared: not a pass (#1635).
            unparsed.append(rule_id)
            continue
        for r in rules:
            for _ident, kind, value in r.strings:
                if kind != "text" or not isinstance(value, str) or not value:
                    continue
                checked += 1
                new = _unescape_literal(value)
                old = old_unescape(value, _YARA_ESCAPES)
                if new != old:
                    mismatches.append((rule_id, value, old, new))
    print(f"yara:     {len(rows)} rules, {checked - before} string literals checked")

    print(f"\nTOTAL: {checked} real literals, {len(mismatches)} mismatches")
    for rule_id, value, old, new in mismatches[:10]:
        print(f"  {rule_id}\n    in : {value!r}\n    old: {old!r}\n    new: {new!r}")
    if unparsed:
        print(f"{len(unparsed)} rules not parsed, their literals unchecked: {', '.join(unparsed[:10])}")
    if checked == 0:
        print("FAIL - nothing was checked.")
        return 1
    if mismatches or unparsed:
        return 1
    print("OK - the refactor is a no-op on every literal the corpus contains.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
