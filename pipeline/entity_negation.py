"""Names the report says were NOT found.

"We did not observe Mimikatz, and we found no evidence that Emotet was deployed"
names two malware families the intrusion did not involve.  The extractors read
names, not sentences, so both were stored like any other, accepted automatically
and exported.  ADR-0119 records the polarity of a RELATIONSHIP; this module does
the same reading for an entity on its own.

`denied_presence` answers only when EVERY mention of the name is denied: one
plain mention is enough to say the report talks about it.  The caller holds the
row for an analyst with the sentence (ADR-0082); nothing is deleted.

The rules are narrow on purpose, because a held row leaves the bundle:

* the denial must reach the name directly.  Between "did not observe" and the
  name only other names, articles and words such as "any use of" may stand, so
  "we did not observe lateral movement in the Emotet intrusion" denies no Emotet;
* a verb of observation counts only for the report's own authors ("the antivirus
  did not detect Emotet" says it was there);
* a bound in time or place ("not observed since 2021", "had not been seen
  before", "outside Ukraine") says the name exists elsewhere, and is no denial.
"""
from __future__ import annotations

import re
from collections.abc import Sequence

from models.schemas import Mention

#: The entity types a denial is read for: names an analyst would act on.  An
#: observable listed in a report is there on purpose, whatever its sentence says.
NAMED_TYPES: frozenset[str] = frozenset({"malware", "tool", "threat_actor", "campaign"})

_OBSERVE = r"(?:observ|identif|f[io]u?nd|se(?:e|en)|detect|uncover|discover|recover)\w*"
_PRESENT = (r"(?:observed|identified|found|seen|detected|used|deployed|installed|dropped|delivered|executed"
            r"|involved|present|recovered)")
_NOT = r"(?:did\s+not|didn['’]t|do\s+not|don['’]t|have\s+not|haven['’]t|has\s+not|could\s+not|were\s+not\s+able\s+to)"
_AUTHORS = r"(?:we|our\s+\w+|researchers?|analysts?|investigators?|(?:the|this)\s+(?:investigation|analysis))"
_ACTORS = r"(?:attackers?|actors?|operators?|adversar(?:y|ies)|group|intruders?|they)"

# What may stand between a denial and the name it reaches.
_FILLER = (r"(?:any|the|a|an|of|use|usage|presence|deployment|execution|sign|signs|trace|traces|evidence"
           r"|either|both|or|and|nor|malware|ransomware|backdoor|tool|loader)")
_NAME = r"(?:[A-Z0-9][\w.-]*)"
_GAP = rf"(?:[\s,\"“”'‘’(]+(?:{_FILLER}|{_NAME}))*[\s,\"“”'‘’(]+$"

_BEFORE = [re.compile(p) for p in (
    rf"(?i:\b{_AUTHORS}\s+(?:also\s+)?{_NOT}\s+{_OBSERVE})" + _GAP,
    rf"(?i:\b{_ACTORS}\s+(?:did\s+not|didn['’]t|never)\s+(?:use|deploy|install|drop|execute|deliver)d?)" + _GAP,
    r"(?i:\b(?:no|without\s+any)\s+(?:evidence|signs?|traces?|indications?)\s+(?:of|for))" + _GAP,
)]
# "no evidence that Emotet was deployed": the verb after the name decides, since
# "no evidence that Emotet is linked to TrickBot" denies the link, not Emotet.
_BEFORE_THAT = re.compile(r"(?i:\bno\s+(?:evidence|signs?|indications?)\s+that)" + _GAP)
_AFTER_THAT = re.compile(
    rf"^[\"”'’)]*(?:\s+(?:or|and|nor|{_NAME}))*\s+(?i:was|were|is|has\s+been|had\s+been|have\s+been)\s+"
    rf"(?i:ever\s+|actually\s+)?(?i:{_PRESENT})\b")
_AFTER = re.compile(
    rf"^[\"”'’)]*(?i:\s+(?:malware|ransomware|backdoor|tool|loader|itself))?\s+"
    rf"(?i:(?:was|were|has\s+been|have\s+been)\s+(?:not|never)(?:\s+been)?|(?:wasn|weren)['’]t)\s+(?i:{_PRESENT})\b")

# What may follow the name itself: "did not see Emotet drop TrickBot" denies the
# drop, not Emotet, while "did not see Emotet on any host" denies Emotet.
_ENDS = re.compile(
    r"^[\"”'’)]*(?:\s*$|\s*[,.!?)]|\s+(?i:and|or|nor|on|in|at|within|during|among|anywhere|itself|activity"
    r"|infections?|malware|ransomware|backdoor|tool|loader|being)\b)")

_BOUNDED = re.compile(
    r"(?i)\b(?:until|since|before|prior|previous(?:ly)?|earlier|again|any\s?more|any\s+longer|outside|beyond"
    r"|except|other\s+than|only|initially|at\s+first|yet|related|linked|connect\w*|variants?|samples?|versions?)\b")
_CLAUSE = re.compile(
    r"(?i);|:\s|\s[–—-]\s|,?\s+\b(?:but|however|although|though|while|whereas|instead|which|who|because)\b")


def _clause(sentence: str, start: int, end: int) -> tuple[str, str]:
    """The text of the clause around `sentence[start:end]`, before and after it."""
    left, right = 0, len(sentence)
    for m in _CLAUSE.finditer(sentence):
        if m.end() <= start:
            left = m.end()
        elif m.start() >= end:
            right = m.start()
            break
    return sentence[left:start], sentence[end:right]


def _denied_at(sentence: str, start: int, end: int) -> bool:
    before, after = _clause(sentence, start, end)
    if _BOUNDED.search(before) or _BOUNDED.search(after):
        return False
    before, after = " ".join(before.split()) + " ", " " + " ".join(after.split())
    if _AFTER.search(after) or (_ENDS.search(after) and any(p.search(before) for p in _BEFORE)):
        return True
    return bool(_BEFORE_THAT.search(before) and _AFTER_THAT.search(after))


def denied_presence(value: str, mentions: Sequence[Mention]) -> Mention | None:
    """The first mention of `value` when the report denies every one of them, else None.

    A mention whose sentence is unknown or does not hold the name (a paraphrase
    located by its quote) proves nothing, so the name is not denied.
    """
    if not value or not mentions:
        return None
    for mention in mentions:
        sentence = mention.sentence or ""
        found = [m.span() for m in re.finditer(rf"(?i)(?<!\w){re.escape(value)}(?!\w)", sentence)]
        if not found or not all(_denied_at(sentence, s, e) for s, e in found):
            return None
    return mentions[0]
