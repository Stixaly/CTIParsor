import pytest

from pipeline import stage1_ingestion as s1


def test_html_supported_encodings_and_publication_anchor(tmp_path):
    samples = [
        ("windows-1252", '<meta charset="windows-1252">', "Publié — 10 €"),
        ("iso-8859-1", '<meta http-equiv="Content-Type" content="text/html; charset=ISO-8859-1">', "Été"),
        ("utf-8", '<meta charset="UTF-8">', "Publié — 10 €"),
        ("utf-8", "", "Publié — 10 €"),
        ("utf-16", '<meta charset="utf-16">', "Publié — 10 €"),
    ]
    for i, (encoding, meta, phrase) in enumerate(samples):
        path = tmp_path / f"report-{i}.html"
        path.write_bytes((
            '<html><head>' + meta
            + '<meta property="article:published_time" content="2024-07-14T08:30:00Z">'
            + f"</head><body><p>{phrase}</p></body></html>"
        ).encode(encoding))
        with s1.ingestion_record():
            text = s1.ingest(str(path))
            anchor = s1.extract_anchor(str(path), text)
            assert text.strip() == phrase
            assert anchor is not None and anchor.value == "2024-07-14"
            assert s1.ingestion_notes() == []


@pytest.mark.parametrize(("html", "visible", "expected"), [
    (b'<meta charset="utf-7"><p>+ADw-script+AD4-</p>', "+ADw-script+AD4-", "unsupported declared encoding"),
    (b'<meta charset="bogus"><p>caf\xc3\xa9</p>', "café", "unsupported declared encoding"),
    (b'<meta charset="utf-8"><p>caf\xe9</p>', "café", "bytes do not match declared encoding"),
    (b'\xef\xbb\xbf<meta charset="ascii"><p>caf\xc3\xa9</p>', "café", "does not match byte order mark"),
    (b'<!-- <meta charset=ascii> --><script>"<meta charset=ascii>"</script><p>caf\xe9</p>',
     "café", "fell back to Windows-1252"),
])
def test_html_rejected_or_false_declarations_are_visible(tmp_path, html, visible, expected):
    path = tmp_path / "report.html"
    path.write_bytes(html)
    with s1.ingestion_record():
        text = s1.ingest(str(path))
        s1.extract_anchor(str(path), text)
        assert text.strip() == visible
        assert any(expected in note for note in s1.ingestion_notes())
        assert len(set(s1.ingestion_notes())) == len(s1.ingestion_notes())


def test_html_keeps_empty_input_but_rejects_invalid_bytes(tmp_path):
    path = tmp_path / "report.html"
    path.write_bytes(b"")
    assert s1.ingest(str(path)) == ""
    path.write_bytes(b"\xef\xbb\xbf<p>\xff</p>")
    with pytest.raises(ValueError, match="invalid HTML"):
        s1.ingest(str(path))


@pytest.mark.parametrize("volume", [1, 20_000])
def test_html_prescan_bound_is_independent_of_document_volume(tmp_path, volume):
    path = tmp_path / "report.html"
    line = b"<p>caf\xe9</p>"
    tag = b"<meta charset=windows-1252>"
    for padding, expected in ((1024 - len(tag), []), (1024, ["HTML encoding: fell back to Windows-1252"])):
        comment = b"<!--" + b"x" * (padding - 7) + b"-->"
        path.write_bytes(comment + tag + line * volume)
        with s1.ingestion_record():
            assert s1.ingest(str(path)).count("café") == volume
            assert s1.ingestion_notes() == expected


def test_html_simple_rows_preserve_spans_and_leave_layout_tables_alone(tmp_path):
    digest = "d41d8cd98f00b204e9800998ecf8427e"
    path = tmp_path / "report.htm"
    path.write_bytes(f"""
        <table><caption>Advisory</caption>
          <tr><th colspan="2">Indicators</th></tr>
          <tr><td rowspan="2"><p>drop<span>per</span>.exe</p></td><td>{digest}</td></tr>
          <tr><td>Other value</td></tr>
        </table>
        <table><tr><td><p>Layout first</p><p>Layout second</p></td><td>Layout third</td></tr></table>
        <table><tr><td><table><tr><td>Nested one</td><td>Nested two</td></tr></table></td></tr></table>
        """.encode())
    lines = [line.strip() for line in s1.ingest(str(path)).splitlines() if line.strip()]
    assert lines == [
        "Advisory", "Indicators", f"dropper.exe | {digest}", "Other value",
        "Layout first", "Layout second", "Layout third", "Nested one", "Nested two",
    ]
