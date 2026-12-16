import pytest

from pipeline import stage1_ingestion as s1

IP = "185.220.101.45"
HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _write(tmp_path, data: bytes, name="report.html"):
    path = tmp_path / name
    path.write_bytes(data)
    return path


def _lines(tmp_path, html: bytes | str, name="report.html") -> list[str]:
    raw = html if isinstance(html, bytes) else html.encode("utf-8")
    return [line.strip() for line in s1.ingest(str(_write(tmp_path, raw, name))).splitlines() if line.strip()]


def _html(tmp_path, html: str, name="report.html"):
    return _write(tmp_path, html.encode("utf-8"), name)


def _tbl(cells_per_row: list[str]) -> str:
    """A table whose rows are given as their cell markup."""
    return "<table>" + "".join(f"<tr>{row}</tr>" for row in cells_per_row) + "</table>"


def _td(inner: str, attrs: str = "") -> str:
    return f"<td{attrs}>{inner}</td>"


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


def test_html_empty_input_is_empty_and_invalid_bytes_are_read_not_refused(tmp_path):
    path = tmp_path / "report.html"
    path.write_bytes(b"")
    assert s1.ingest(str(path)) == ""
    # A UTF-8 byte order mark over a byte that is no UTF-8: read as Windows-1252, and said so.
    path.write_bytes(b"\xef\xbb\xbf<p>\xff</p>")
    with s1.ingestion_record():
        assert s1.ingest(str(path)).strip() == "ÿ"
        assert any("fell back to Windows-1252" in note for note in s1.ingestion_notes())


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
        "Advisory", "Indicators", f"dropper.exe | {digest}", "dropper.exe | Other value",
        "Layout first", "Layout second", "Layout third", "Nested one", "Nested two",
    ]


# ── Encodings (#983, decisions A1 to A5) ────────────────────────────────────

@pytest.mark.parametrize("label", ["iso-8859-1", "us-ascii", "windows-1252"])
def test_latin1_and_ascii_labels_are_read_as_windows_1252(tmp_path, label):
    # WHATWG: iso-8859-1 and ascii are windows-1252, so 0x80-0x9F are the euro sign and the quotes.
    phrase = "“APT29” cost 10 €, Été"
    path = _write(tmp_path, f'<meta charset="{label}"><p>{phrase}</p>'.encode("cp1252"))
    with s1.ingestion_record():
        assert s1.ingest(str(path)).strip() == phrase
        assert s1.ingestion_notes() == []


@pytest.mark.parametrize(("label", "codec", "phrase"), [
    ("windows-1251", "cp1251", "Вредоносная программа APT29, C2 185.220.101.45"),
    ("windows-1250", "cp1250", "Złośliwe oprogramowanie, C2 185.220.101.45"),
    ("windows-1258", "cp1258", "Đà phát, C2 185.220.101.45"),
    ("iso-8859-2", "iso8859-2", "Ľudia zo Žiliny: 185.220.101.45"),
    ("iso-8859-16", "iso8859-16", "Żółw: 185.220.101.45"),
    ("koi8-r", "koi8-r", "Вредонос C2 185.220.101.45"),
    ("koi8-u", "koi8-u", "Зловмисне ПЗ, C2 185.220.101.45"),
    ("shift_jis", "shift_jis", f"マルウェア、C2: {IP} sha256 {HASH}"),
    ("euc-jp", "euc_jp", f"マルウェア、C2: {IP}"),
    ("gb2312", "gb2312", "恶意软件，C2：185.220.101.45"),
    ("gbk", "gbk", "恶意软件，C2：185.220.101.45"),
    ("big5", "big5", "惡意程式，C2：185.220.101.45"),
    ("euc-kr", "euc_kr", "악성코드 C2 185.220.101.45"),
])
def test_allow_listed_declared_encodings_are_read_exactly(tmp_path, label, codec, phrase):
    # Japanese with ASCII IoCs is the trap: the IoCs must come through untouched.
    path = _write(tmp_path, f'<meta charset="{label}"><p>{phrase}</p>'.encode(codec))
    with s1.ingestion_record():
        assert s1.ingest(str(path)).strip() == phrase
        assert s1.ingestion_notes() == []


@pytest.mark.parametrize(("label", "codec"), [("iso-2022-jp", "iso2022_jp"), ("hz", "hz")])
def test_refused_declared_encodings_are_noted_and_ascii_iocs_survive(tmp_path, label, codec):
    path = _write(tmp_path, f'<meta charset="{label}"><p>マルウェア C2 {IP}</p>'.encode(codec))
    with s1.ingestion_record():
        assert IP in s1.ingest(str(path))
        assert any("unsupported declared encoding" in note for note in s1.ingestion_notes())


@pytest.mark.parametrize(("label", "phrase"), [
    ("iso-8859-1", "Café de l’évasion"),
    ("us-ascii", "Café de l’évasion"),
    ("windows-1251", "Привет, C2 — café"),
    ("shift_jis", "マルウェア、C2: café"),
    ("gb18030", "恶意软件，C2：café"),
])
def test_utf8_bytes_under_an_8bit_or_multibyte_declaration_are_utf8(tmp_path, label, phrase):
    path = _write(tmp_path, f'<meta charset="{label}"><p>{phrase}</p>'.encode("utf-8"))
    with s1.ingestion_record():
        assert s1.ingest(str(path)).strip() == phrase
        assert s1.ingestion_notes() == ["HTML encoding: declaration does not match the bytes, read as UTF-8"]


def test_ascii_only_page_under_an_8bit_declaration_has_no_note(tmp_path):
    path = _write(tmp_path, f'<meta charset="iso-8859-1"><p>APT29 C2 {IP}</p>'.encode("ascii"))
    with s1.ingestion_record():
        assert s1.ingest(str(path)).strip() == f"APT29 C2 {IP}"
        assert s1.ingestion_notes() == []


def test_utf8_declared_page_with_windows_1252_bytes_is_read_as_windows_1252(tmp_path):
    phrase = "Publié — 10 €"
    path = _write(tmp_path, f'<meta charset="utf-8"><p>{phrase}</p>'.encode("cp1252"))
    with s1.ingestion_record():
        assert s1.ingest(str(path)).strip() == phrase
        notes = s1.ingestion_notes()
    assert any("bytes do not match declared encoding" in note for note in notes), notes
    assert any("fell back to Windows-1252" in note for note in notes), notes


@pytest.mark.parametrize("declared", [True, False])
def test_utf8_page_with_one_broken_byte_loses_only_that_character(tmp_path, declared):
    # Accents on every line: one stray byte must cost one character, not the accents.
    text = "Café déjà vu, à côté, élève, naïve. " * 40
    broken = text.encode("utf-8").replace("é".encode("utf-8"), b"\xe9", 1)
    meta = b'<meta charset="utf-8">' if declared else b""
    path = _write(tmp_path, meta + b"<p>" + broken + b"</p>")
    with s1.ingestion_record():
        assert s1.ingest(str(path)).strip() == text.replace("é", "�", 1).strip()
        assert any("UTF-8 bytes damaged" in note for note in s1.ingestion_notes())


def test_utf8_bom_page_with_one_broken_byte_keeps_the_rest(tmp_path):
    text = "Publié à Paris, déjà vu. " * 20
    broken = text.encode("utf-8").replace("é".encode("utf-8"), b"\xe9", 1)
    path = _write(tmp_path, b"\xef\xbb\xbf<p>" + broken + b"</p>")
    with s1.ingestion_record():
        assert s1.ingest(str(path)).strip() == text.replace("é", "�", 1).strip()
        assert any("UTF-8 bytes damaged" in note for note in s1.ingestion_notes())


def test_utf8_bom_page_that_is_not_utf8_is_read_as_windows_1252(tmp_path):
    phrase = "Publié — 10 €"
    path = _write(tmp_path, b"\xef\xbb\xbf<p>" + phrase.encode("cp1252") + b"</p>")
    with s1.ingestion_record():
        assert s1.ingest(str(path)).strip() == phrase
        assert any("fell back to Windows-1252" in note for note in s1.ingestion_notes())


def test_utf16_bom_page_with_damaged_units_is_read_with_replacement(tmp_path):
    raw = (b"\xff\xfe" + "Café 185.220.101.45".encode("utf-16-le") + b"\x00\xd8"   # a lone high surrogate
           + "fin".encode("utf-16-le") + b"\x41")                                    # an odd trailing byte
    path = _write(tmp_path, raw)
    with s1.ingestion_record():
        assert s1.ingest(str(path)).strip() == "Café 185.220.101.45�fin�"
        assert any("UTF-16 bytes damaged" in note for note in s1.ingestion_notes())


def test_utf32_byte_order_mark_stays_an_error(tmp_path):
    path = _write(tmp_path, b"\xff\xfe\x00\x00" + "<p>x</p>".encode("utf-32-le"))
    with pytest.raises(ValueError, match="byte order mark"):
        s1.ingest(str(path))


def test_declared_encoding_with_an_undefined_byte_loses_only_that_byte(tmp_path):
    # 0x98 is undefined in windows-1251: one replacement character, the rest of the page as declared.
    raw = ('<meta charset="windows-1251"><p>Привет'.encode("cp1251") + b"\x98"
           + " мир</p>".encode("cp1251"))
    path = _write(tmp_path, raw)
    with s1.ingestion_record():
        assert s1.ingest(str(path)).strip() == "Привет� мир"
        assert any("bytes do not match declared encoding" in note for note in s1.ingestion_notes())


# ── Tables (#983, decision B) ───────────────────────────────────────────────

def test_line_break_in_a_cell_is_a_space_and_other_rows_stay_rows(tmp_path):
    html = (f'<table><tr><td>C2</td><td>{IP}<br>185.220.101.46</td></tr>'
            f'<tr><td>dropper.exe</td><td>{HASH}</td></tr></table>')
    assert _lines(tmp_path, html) == [f"C2 | {IP} 185.220.101.46", f"dropper.exe | {HASH}"]


def test_comments_and_empty_blocks_in_a_cell_or_row_are_ignored(tmp_path):
    html = (f'<table><tr><!-- row note --><td><!-- cell --><p></p>C2</td>'
            f'<td><div></div>{IP}</td></tr>'
            f'<tr><td>dropper.exe</td><td>{HASH}</td></tr></table>')
    assert _lines(tmp_path, html) == [f"C2 | {IP}", f"dropper.exe | {HASH}"]


def test_rowspan_repeats_the_cell_at_its_column_and_colspan_is_kept_once(tmp_path):
    html = ('<table><tr><td>A</td><td rowspan="2">B</td><td>C</td></tr>'
            '<tr><td>D</td><td>E</td></tr></table>')
    assert _lines(tmp_path, html) == ["A | B | C", "D | B | E"]


def test_huge_spans_are_bounded_by_the_rows_present(tmp_path):
    html = ('<table><tr><td rowspan="999999999">X</td><td colspan="999999999">Y</td></tr>'
            '<tr><td>Z</td></tr></table>')
    assert _lines(tmp_path, html) == ["X | Y", "X | Z"]


def test_span_grid_larger_than_the_cells_present_leaves_the_table_alone(tmp_path):
    # 1,000 cells spanning 1,000 rows, the rows given empty: the grid would hold a million values.
    html = ("<table><tr>" + "<td rowspan=\"1000\">c</td>" * 1000 + "</tr>"
            + "<tr></tr>" * 999 + "</table>")
    with s1.ingestion_record():
        text = s1.ingest(str(_write(tmp_path, html.encode())))
        assert any("too large to render row by row" in note for note in s1.ingestion_notes())
    assert text.split().count("c") == 1000


def test_cells_with_several_blocks_keep_their_line_breaks(tmp_path):
    html = f'<table><tr><td><div><p>one</p><p>two</p></div></td><td>{HASH}</td></tr></table>'
    assert _lines(tmp_path, html) == ["one", "two", HASH]


def test_text_beside_a_block_in_a_cell_is_layout(tmp_path):
    html = f'<table><tr><td>a<p>{IP}</p></td><td>b</td></tr></table>'
    assert _lines(tmp_path, html) == ["a", IP, "b"]


def test_a_single_block_wrapper_is_a_data_cell(tmp_path):
    html = f'<table><tr><td><div><p>{HASH}</p></div></td><td>dropper.exe</td></tr></table>'
    assert _lines(tmp_path, html) == [f"{HASH} | dropper.exe"]

# ── Second review (#983, round 2): CDATA, spans, empty blocks, the block limit ──

def test_cdata_in_a_cell_is_read_as_it_is_outside_a_table(tmp_path):
    html = f'<table><tr><td>A<![CDATA[SECRET_CDATA]]></td><td>{HASH}</td></tr></table>'
    assert _lines(tmp_path, html) == [f"ASECRET_CDATA | {HASH}"]
    assert "ASECRET_CDATA" in s1.html_to_text("<p>A<![CDATA[SECRET_CDATA]]></p>")


def test_cdata_outside_the_cells_is_text_and_leaves_the_table_alone(tmp_path):
    html = f'<table><tr><![CDATA[SECRET_CDATA]]><td>{HASH}</td></tr></table>'
    assert "SECRET_CDATA" in s1.html_to_text(html) and HASH in s1.html_to_text(html)
    assert _lines(tmp_path, html) == ["SECRET_CDATA", HASH]


@pytest.mark.parametrize("attribute", ['rowspan="-1"', 'rowspan="+2"', 'rowspan="1_0"', 'rowspan="\u0662"',
                                       'colspan="+2"', 'colspan="1e2"'],
                         ids=["negative", "plus_sign", "underscore", "arabic_digit", "colspan_plus", "exponent"])
def test_an_invalid_span_counts_as_one(tmp_path, attribute):
    html = f'<table><tr><td {attribute}>A1</td><td>B1</td></tr><tr><td>B2</td><td>B3</td></tr></table>'
    assert _lines(tmp_path, html) == ["A1 | B1", "B2 | B3"]


def test_leading_spaces_are_allowed_in_a_span_and_an_explicit_zero_runs_to_the_end(tmp_path):
    html = '<table><tr><td rowspan=" 2">A1</td><td>B1</td></tr><tr><td>B2</td></tr></table>'
    assert _lines(tmp_path, html) == ["A1 | B1", "A1 | B2"]
    html = '<table><tr><td rowspan="0">A1</td><td>B1</td></tr><tr><td>B2</td></tr><tr><td>B3</td></tr></table>'
    assert _lines(tmp_path, html) == ["A1 | B1", "A1 | B2", "A1 | B3"]


def test_empty_blocks_do_not_keep_a_row_split(tmp_path):
    """The 64-block count used to include empty blocks: 70 empty <p> and one file name made
    the cell layout, and its row stayed split."""
    html = _tbl([_td("<p></p>" * 70 + "<p>FILE.exe</p>") + _td("HASH_X")])
    assert s1.html_to_text(html).count("FILE.exe | HASH_X") == 1


def test_empty_blocks_do_not_count_toward_the_block_limit_in_bulk(tmp_path):
    html = _tbl([_td("<div></div>" * 500 + "<p>FILE.exe</p>") + _td("HASH_X")])
    assert _lines(tmp_path, html) == ["FILE.exe | HASH_X"]


def test_a_cell_over_the_block_cap_is_noted_once_per_document(tmp_path):
    big = _td("".join(f"<p>line{i}</p>" for i in range(65)))
    path = _html(tmp_path, _tbl([big + _td("HASH_X"), big]))
    with s1.ingestion_record():
        text = s1.ingest(str(path))
        notes = s1.ingestion_notes()
    assert all(f"line{i}" in text for i in range(65)) and "HASH_X" in text
    assert len(notes) == 1 and "64 blocks" in notes[0], notes


def test_huge_span_values_are_read_as_their_digits_do_not_crash(tmp_path):
    text = s1.html_to_text(_tbl([_td("A1", f' rowspan="{"9" * 5000}"') + _td("B1"), _td("B2")]))
    assert "A1" in text and "B2" in text
