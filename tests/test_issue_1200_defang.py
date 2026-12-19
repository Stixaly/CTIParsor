"""Issue #1200, point 2 — the frontend defang keeps the `s` of `https://`.

`defangDisplay` (frontend/src/components/TriageTable.tsx) rewrote `https://x` as
`hxxp://x` — `'hxxp' + v.slice(v.indexOf(':'))` drops the scheme's `s`.  Every
other defang in the repo keeps it: the Python twins `pipeline.markdown_text.defang`
(`https://` → `hxxps://`) and `pipeline.object_mentions.defanged_variants`, the
frontend's own `generateDefangedVariants` (`v.replace(/^http/i, 'hxxp')` →
`hxxps://…`) and the EntityPopover refang `/^hxxp(s?)/i → http$1`.  The fix is
`v.replace(/^http(s?):/i, 'hxxp$1:')`, and TriageTable.test.tsx:70 is corrected
to expect `hxxps://evil[.]com` (the vitest suite covers the function itself).

This Python test pins the parity from the Python side: the Python twins keep
the `s`, and the frontend source implements the capture-group form.
"""
import re
from pathlib import Path

from pipeline.markdown_text import defang
from pipeline.object_mentions import defanged_variants

FRONTEND = Path(__file__).resolve().parent.parent / "frontend" / "src" / "components" / "TriageTable.tsx"


def test_the_python_defang_twins_keep_the_s_of_https():
    assert defang("see https://evil.com/x now") == "see hxxps://evil.com/x now"
    assert defang("see http://evil.com/x now") == "see hxxp://evil.com/x now"
    assert defang("see HTTPS://EVIL.COM now") == "see HXXPS://EVIL.COM now"
    variants = defanged_variants("https://evil.com/x")
    assert "hxxps://evil[.]com/x" in variants
    assert "hxxps://evil.com/x" in variants
    assert "hxxp://evil[.]com/x" in defanged_variants("http://evil.com/x")
    assert not any(v.startswith("hxxp://") for v in variants)   # https never loses its s


def test_the_frontend_defangdisplay_uses_the_capture_group():
    src = FRONTEND.read_text(encoding="utf-8")
    # the fixed form: the scheme's optional `s` is captured and re-emitted
    assert "hxxp$1:" in src
    assert re.search(r"replace\(/\^http\(s\?\):/i,\s*'hxxp\$1:'\)", src)
    # the buggy form is gone
    assert "'hxxp' + v.slice(v.indexOf(':'))" not in src


def test_the_capture_group_regex_has_the_expected_semantics():
    # the same semantics in Python, as the vitest suite checks them in TS
    for value, expected in [
        ("http://evil.com/x", "hxxp://evil.com/x"),
        ("https://evil.com/x", "hxxps://evil.com/x"),
        ("HTTP://evil.com", "hxxp://evil.com"),       # captured group keeps its case,
        ("HTTPS://evil.com", "hxxpS://evil.com"),      # exactly as the TS replace does
        ("evil.com", "evil.com"),          # no scheme: untouched by the scheme rule
    ]:
        assert re.sub(r"^http(s?):", r"hxxp\1:", value, flags=re.I) == expected
