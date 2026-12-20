r"""`stated_in` folded neither ligatures nor Unicode normalisation (#1252).

`words()` extracted words with `[^\W_]+` over the lower-cased text only: a
ligature ("ﬁ" U+FB01) is a letter, so it stayed inside the word, and a
decomposed accent (NFD "cafe" + U+0301) is not a word character, so it split
the word and the accent vanished.  `locate` unfolds the same characters through
`_LIGATURES`/`_normalise`, but `words()` did not: an LLM quote written in plain
letters never matched a PDF word containing "ﬁ", and an NFC quote never
matched NFD text — the citation was judged "not found" (stage 3d "quote not
found", stage 3f reject, stage 4c drop).  `words()` now applies the same fold
(NFKC) on both sides; it is a comparison form, no offsets come out of it.
"""
import unicodedata

from pipeline.evidence_span import QUOTE_JOIN, stated_in, words

# Written as escapes on purpose: as literal characters these are
# indistinguishable in a diff (same lesson as _CHAR_MAP in evidence_span.py).
FI = "ﬁ"    # U+FB01 LATIN SMALL LIGATURE FI
FF = "ﬀ"    # U+FB00
FL = "ﬂ"    # U+FB02
FFI = "ﬃ"   # U+FB03
FFL = "ﬄ"   # U+FB04


def test_a_plain_letter_quote_matches_a_ligature_word_in_the_pdf_text():
    text = f"The loader reads its con{FI}guration from the registry before it runs."
    assert FI in text
    assert stated_in("reads its configuration from the registry", words(text))


def test_a_ligature_quote_matches_a_plain_text():
    text = "The loader reads its configuration from the registry before it runs."
    assert stated_in(f"reads its con{FI}guration from the registry", words(text))


def test_words_of_ligature_text_equals_words_of_plain_text():
    assert words(f"con{FI}guration") == words("configuration") == " configuration "


def test_words_folds_each_ligature_like_its_plain_letters():
    for lig, word, plain in [
        (FF, f"di{FF}erent", "different"),
        (FI, f"{FI}le", "file"),
        (FL, f"{FL}ow", "flow"),
        (FFI, f"tra{FFI}c", "traffic"),
        (FFL, f"a{FFL}uent", "affluent"),
    ]:
        text = f"The report mentions the {word} daily."
        assert words(text) == words(f"The report mentions the {plain} daily."), lig
        assert stated_in(f"mentions the {plain} daily", words(text)), lig


def test_an_nfc_quote_matches_nfd_text_and_the_reverse():
    nfc = unicodedata.normalize("NFC", "The actor used Café Loader against the bank.")
    nfd = unicodedata.normalize("NFD", "The actor used Café Loader against the bank.")
    assert nfc != nfd
    assert words(nfd) == words(nfc)
    assert stated_in("used Café Loader against", words(nfd))                            # NFC quote, NFD text
    assert stated_in(unicodedata.normalize("NFD", "used Café Loader against"), words(nfc))  # NFD quote, NFC text


def test_a_ligature_and_a_decomposed_accent_in_the_same_sentence():
    text = unicodedata.normalize("NFD", f"The {FI}le was served by the Café server in the report.")
    assert stated_in("file was served by the Café server", words(text))


def test_case_folding_still_applies_on_top_of_the_fold():
    text = f"The loader reads its con{FI}guration from the registry before it runs."
    assert stated_in("READS ITS CONFIGURATION FROM THE REGISTRY", words(text))


def test_a_two_part_quote_with_a_ligature_in_one_part_only():
    text = f"First the {FI}le was copied to the share. Later the con{FI}g was pushed."
    quote = f"the {FI}le was copied to the share {QUOTE_JOIN} the config was pushed"
    assert stated_in(quote, words(text))


def test_a_markdown_link_around_a_ligature_word_is_still_stripped():
    text = f"It distributed [{FI}le](/payloads/fi-le) daily to all hosts."
    assert stated_in("distributed file daily to all hosts", words(text))


# ── Guards: the fold must not loosen the comparison ──────────────────────────

def test_a_paraphrase_is_still_not_stated():
    text = f"The loader reads its con{FI}guration from the registry before it runs."
    assert not stated_in("reads its settings from the registry", words(text))


def test_words_stay_whole_words_after_the_fold():
    text = f"The loader reads its con{FI}guration from the registry before it runs."
    assert not stated_in("reads its config from the registry", words(text))


def test_a_word_or_two_is_still_no_quote():
    text = f"The {FI}le is on the server."
    assert not stated_in("the file", words(text))
    assert not stated_in(FI + "le", words(text))
