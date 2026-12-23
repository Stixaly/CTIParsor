"""#1144: the row or the title that links an observable to a threat, read without a model."""
from __future__ import annotations

import time

import pytest

from pipeline.ioc_layout import (
    CONFLICTING_ROWS,
    NAME_IN_VALUE,
    NO_THREAT,
    NOT_FOUND,
    ROW,
    SENTENCE,
    SEVERAL_THREATS,
    TITLE,
    Abstention,
    IocLayout,
    Support,
)

MD5, MD5_B = "0c245b2700e9417c0e1cbfd0f8d1aa70", "9ec8468dd4a81b0b35c499b31e67375e"
SHA256 = "43d07f28b7b699f43abd4f695596c15a90d772bfbd6029c8ee7bc5859c2b0861"
THREATS = {"WellMess": [], "NearMiss": ["NEARMISS.A"], "APT29": ["Cozy Bear"], "CaddyWiper": []}


def _layout(text: str, *values: str, threats=None) -> IocLayout:
    return IocLayout(text, values, THREATS if threats is None else threats)


def _reason(answer) -> str:
    assert isinstance(answer, Abstention), answer
    return answer.reason


# ── A row ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("row", [
    f"{MD5} WellMess", f"WellMess {MD5}", f"| {MD5} | WellMess | first seen in March 2020 on a server |",
    f"- {MD5}: WellMess", f"{MD5}\tWellMess\tloader", f"* evil[.]com - WELLMESS C2, {MD5}",
])
def test_a_row_that_names_one_threat_gives_it_with_the_row_as_evidence(row):
    text = f"Some prose about the campaign.\n\n{row}\nEnd of the list.\n"
    answer = _layout(text, MD5).deduce(MD5)
    assert isinstance(answer, Support)
    assert (answer.threat, answer.basis, answer.text) == ("WellMess", ROW, row.strip())
    assert text[answer.start:].startswith(row[:10])


def test_a_defanged_value_and_an_alias_are_found():
    answer = _layout("evil[.]com | Cozy Bear |\n", "evil.com").deduce("evil.com")
    assert isinstance(answer, Support) and answer.threat == "APT29"


def test_an_entry_on_several_lines_is_closed_by_the_name_in_parentheses():
    text = f"Files:\n{MD5}\n{SHA256} sc.sh\n(WellMess)\n{MD5_B}\nvatt.exe (CaddyWiper)\n"
    layout = _layout(text, MD5, SHA256, "sc.sh", MD5_B, "vatt.exe")
    found = {v: layout.deduce(v) for v in (MD5, SHA256, "sc.sh", MD5_B, "vatt.exe")}
    assert {v: a.threat for v, a in found.items()} == {
        MD5: "WellMess", SHA256: "WellMess", "sc.sh": "WellMess", MD5_B: "CaddyWiper", "vatt.exe": "CaddyWiper"}
    assert found[MD5].text == "(WellMess)" and found[MD5].basis == ROW


def test_a_second_hash_of_the_same_length_starts_another_entry():
    text = f"Files:\n{MD5}\n{MD5_B} vatt.exe (CaddyWiper)\n"
    assert _reason(_layout(text, MD5, MD5_B).deduce(MD5)) == NO_THREAT


# ── A title ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("title", ["## WellMess indicators", "WellMess samples:", "WELLMESS HASHES",
                                   "TABLE 2 Analyzed WellMess sample"])
def test_the_rows_under_a_short_title_that_names_one_threat_belong_to_it(title):
    text = f"{title}\n\nSHA256 Filename\n{SHA256}\n{MD5}\n"
    for value in (SHA256, MD5):
        answer = _layout(text, SHA256, MD5).deduce(value)
        assert isinstance(answer, Support)
        assert (answer.threat, answer.basis, answer.text) == ("WellMess", TITLE, title)


@pytest.mark.parametrize("between", [
    "The operators then moved to another host and used a second set of tools there.",
    "## Indicators of compromise",
])
def test_prose_or_another_title_ends_the_reach_of_a_title(between):
    assert _reason(_layout(f"## WellMess\n{between}\n{MD5}\n", MD5).deduce(MD5)) == NO_THREAT


def test_a_long_title_gives_nothing():
    title = "## How the operators of WellMess moved from one server to the next in a single night"
    assert _reason(_layout(f"{title}\n{MD5}\n", MD5).deduce(MD5)) == NO_THREAT


def test_the_name_on_the_row_wins_over_the_title():
    answer = _layout(f"## WellMess indicators\n{MD5} CaddyWiper\n", MD5).deduce(MD5)
    assert isinstance(answer, Support) and (answer.threat, answer.basis) == ("CaddyWiper", ROW)


# ── Abstentions ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("text", [f"{MD5} WellMess (APT29)\n", f"## WellMess and CaddyWiper\n{MD5}\n",
                                  f"{MD5} WellMess caddywiper.exe\n"])
def test_several_threats_give_nothing(text):
    answer = _layout(text, MD5).deduce(MD5)
    assert _reason(answer) == SEVERAL_THREATS and len(answer.threats) == 2 and answer.text


@pytest.mark.parametrize("value", ["caddywiper.exe", r"C:\Temp\CaddyWiper\run.bat", "https://host.example/caddywiper",
                                   "caddywiper.example.com", "/home/caddywiper/x"])
def test_a_name_that_only_stands_in_a_value_gives_nothing(value):
    answer = _layout(f"{MD5} {value}\n", MD5).deduce(MD5)
    assert _reason(answer) == NAME_IN_VALUE and answer.threats == ("CaddyWiper",)


def test_two_rows_that_name_two_threats_give_nothing():
    answer = _layout(f"{MD5} WellMess\n\n{MD5} CaddyWiper\n", MD5).deduce(MD5)
    assert _reason(answer) == CONFLICTING_ROWS and set(answer.threats) == {"WellMess", "CaddyWiper"}


def test_a_sentence_and_code_are_not_rows():
    prose = f"The operators of WellMess later replaced the first sample, whose hash was {MD5}, by a newer build.\n"
    assert _reason(_layout(prose, MD5).deduce(MD5)) == NO_THREAT
    assert _reason(_layout(f'$a1 = "{MD5}" WellMess\n', MD5).deduce(MD5)) == NO_THREAT


def test_a_value_the_report_does_not_hold_is_said_so():
    assert _reason(_layout("nothing here\n", MD5).deduce(MD5)) == NOT_FOUND


def test_an_ambiguous_alias_counts_as_several_threats():
    layout = _layout(f"{MD5} Bear\n", MD5, threats={"APT28": ["Bear"], "APT29": ["Bear"]})
    assert _reason(layout.deduce(MD5)) == SEVERAL_THREATS


def test_a_name_that_holds_a_hash_is_not_a_threat():
    assert _reason(_layout(f"x.exe {MD5}\n", "x.exe", MD5, threats={f"x.exe {MD5}": []}).deduce(MD5)) == NO_THREAT


def test_the_order_of_the_rows_does_not_change_the_answers():
    rows = [f"{MD5} WellMess", f"{MD5_B} CaddyWiper", f"{SHA256} WellMess and APT29", "evil[.]com NEARMISS"]
    values = (MD5, MD5_B, SHA256, "evil.com")

    def answers(lines):
        layout = _layout("Indicators:\n" + "\n".join(lines) + "\n", *values)
        return {v: getattr(a, "threat", None) or a.reason for v, a in ((v, layout.deduce(v)) for v in values)}

    assert answers(rows) == answers(rows[::-1]) == {
        MD5: "WellMess", MD5_B: "CaddyWiper", SHA256: SEVERAL_THREATS, "evil.com": "NearMiss"}


# ── The support of a link made elsewhere ─────────────────────────────────────

def test_a_link_is_supported_by_a_sentence_a_row_or_a_title():
    text = (f"The operators of WellMess later replaced the first sample, whose hash was {MD5}, by a newer build.\n\n"
            f"{SHA256} WellMess and APT29\n\n## CaddyWiper\n{MD5_B}\n")
    layout = _layout(text, MD5, SHA256, MD5_B)
    assert layout.support(MD5, "WellMess").basis == SENTENCE
    assert layout.support(SHA256, "APT29").basis == ROW          # several threats: somebody chose, the row shows it
    assert layout.support(MD5_B, "CaddyWiper").basis == TITLE
    assert layout.support(MD5, "CaddyWiper") is None
    assert layout.support(MD5, "Unknown") is None


def test_a_name_in_a_file_name_does_not_support_a_link():
    assert _layout(f"{MD5} caddywiper.exe\n", MD5).support(MD5, "CaddyWiper") is None


def test_nothing_is_said_without_a_threat_or_a_value():
    assert _reason(_layout(f"{MD5} WellMess\n", MD5, threats={}).deduce(MD5)) == NO_THREAT
    assert _reason(_layout("", threats={}).deduce("x")) == NOT_FOUND


def test_a_long_appendix_is_read_in_linear_time():
    def seconds(n: int) -> float:
        values = [f"{i:032x}" for i in range(n)]
        text = "## WellMess\n" + "\n".join(values) + "\n"
        start = time.perf_counter()
        layout = _layout(text, *values)
        assert all(v is not None for v in map(layout.deduce, values))
        return time.perf_counter() - start

    seconds(200)
    small, large = min(seconds(1_000) for _ in range(2)), min(seconds(8_000) for _ in range(2))
    assert large < max(small, 0.02) * 24


# ── Prose, denials, hostile text ─────────────────────────────────────────────

def test_a_short_sentence_is_not_a_row():
    layout = _layout(f"The sample {MD5} was dropped by WellMess.\n", MD5)
    assert _reason(layout.deduce(MD5)) == NO_THREAT
    assert layout.support(MD5, "WellMess").basis == SENTENCE


@pytest.mark.parametrize("text", [
    f"The hash {MD5} is not linked to WellMess, which is a separate family.\n",
    f"We found no evidence that {MD5} belongs to the group behind the WellMess malware.\n",
    f"Le fichier {MD5} n'est pas une variante du logiciel malveillant WellMess observé en mai.\n",
    f"{MD5} | not WellMess | 2020\n", f"## Files unrelated to WellMess\n{MD5}\n"])
def test_words_that_deny_the_link_are_no_evidence(text):
    layout = _layout(text, MD5)
    assert layout.support(MD5, "WellMess") is None and not isinstance(layout.deduce(MD5), Support)


def test_only_the_sentence_of_the_value_counts():
    text = f"The file {MD5} was sent in May to all the servers. WellMess came one year after that in another country.\n"
    assert _layout(text, MD5).support(MD5, "WellMess") is None


def test_a_block_of_lines_without_a_full_stop_is_not_a_sentence():
    block = "\n".join(["These are the files that were seen on the servers of the victim", f"with the value {MD5} and",
                       "many other things that nobody could explain at the time", "in the first months of the year",
                       "and then a long list of names such as WellMess"])
    assert _layout(block + "\n", MD5).support(MD5, "WellMess") is None


def test_a_very_long_word_does_not_take_quadratic_time():
    start = time.perf_counter()
    layout = _layout("WellMess/" * 20_000 + f"\n{MD5} WellMess\n", MD5)
    assert layout.deduce(MD5).threat == "WellMess"
    assert time.perf_counter() - start < 10


def test_the_evidence_of_an_entry_closed_by_a_name_is_bounded():
    layout = _layout(f"{MD5}\n{'- ' * 1200}(WellMess)\n", MD5)
    assert not isinstance(layout.deduce(MD5), Support)
