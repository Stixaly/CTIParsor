"""Names the report says were NOT found.

"We did not observe Mimikatz, and we found no evidence that Emotet was deployed"
names two malware families the intrusion did not involve.  The extractors read
names, not sentences, so both were stored like any other, accepted automatically
and exported.  ADR-0119 records the polarity of a RELATIONSHIP; this module does
the same reading for an entity on its own.

`denied_presence` answers only when EVERY mention of the name is denied: one
plain mention is enough to say the report talks about it.  `hold_denied_names`
holds such a name for an analyst with the sentence (ADR-0082); nothing is deleted.

The rules are narrow on purpose, because a held row leaves the bundle:

* the denial must reach the name directly.  Between "did not observe" and the
  name only other names, articles and words such as "any use of" may stand, so
  "we did not observe lateral movement in the Emotet intrusion" denies no Emotet;
* a verb of observation counts only for the report's own authors ("the antivirus
  did not detect Emotet" says it was there);
* a bound in time or place ("not observed since 2021", "had not been seen
  before", "outside Ukraine") says the name exists elsewhere, and is no denial;
* neither is an inability ("logging gaps: we could not observe Mimikatz").
"""
from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING, Any

from models.schemas import AssertionPolarity, Mention

if TYPE_CHECKING:
    from pipeline.object_mentions import MentionIndex

#: The entity types a denial is read for: names an analyst would act on.  An
#: observable listed in a report is there on purpose, whatever its sentence says.
NAMED_TYPES: frozenset[str] = frozenset({"malware", "tool", "threat_actor", "campaign"})

_OBSERVE = r"(?:observ|identif|f[io]u?nd|se(?:e|en)|detect|uncover|discover|recover)\w*"
_PRESENT = (r"(?:observed|identified|found|seen|detected|used|deployed|installed|dropped|delivered|executed"
            r"|involved|present|recovered)")
_NOT = r"(?:did\s+not|didn['’]t|do\s+not|don['’]t|have\s+not|haven['’]t|has\s+not)"
_AUTHORS = r"(?:we|our\s+\w+|researchers?|analysts?|investigators?|(?:the|this)\s+(?:investigation|analysis))"
_ACTORS = r"(?:attackers?|actors?|operators?|adversar(?:y|ies)|group|intruders?|they)"

# French verbs, authors, and actors (matched alongside English rules without translating text).
_FR_OBSERVE = r"(?:observé|identifié|trouvé|vu|détecté|constaté|relevé|découvert)"
_FR_PRESENT = (r"(?:observée?s?|identifiée?s?|trouvée?s?|vue?s?|détectée?s?|utilisée?s?|déployée?s?"
               r"|installée?s?|déposée?s?|exécutée?s?|livrée?s?|impliquée?s?|présente?s?)")
_FR_ACTORS = r"(?:(?:les?\s+)?(?:attaquants?|acteurs?|opérateurs?|adversaires?|intrus|groupe)|ils|elles)"
_FR_EVIDENCE = r"(?:preuves?|traces?|indices?|signes?|indications?)"

# What may stand between a denial and the name it reaches.
_FILLER = (r"(?:any|the|a|an|of|use|usage|presence|deployment|execution|sign|signs|trace|traces|evidence"
           r"|either|both|or|and|nor|malware|ransomware|backdoor|tool|loader"
           r"|aucun|aucune|aucuns|de|du|des|la|le|les|un|une|d['’]|l['’]"
           r"|utilisation|présence|déploiement|exécution|signe|signes|trace|traces|preuve|preuves"
           r"|indice|indices|indication|indications|ni|soit|ou|et|maliciel|logiciel|rançongiciel"
           r"|porte|dérobée|chargeur|outil|groupe)")
_NAME = r"(?:[A-ZÀ-ÖØ-Þ0-9][\wÀ-ÖØ-öø-ÿ.-]*)"
_GAP = rf"(?:[\s,\"“”'‘’(]+(?:{_FILLER}|{_NAME}))*[\s,\"“”'‘’(]+$"
_FR_FILLER = (r"(?:aucun|aucune|aucuns|de|du|des|la|le|les|un|une|utilisation|usage|présence"
              r"|déploiement|exécution|signe|signes|trace|traces|preuve|preuves|indice|indices"
              r"|indication|indications|ni|soit|ou|et|maliciel|logiciel|rançongiciel|porte|dérobée"
              r"|chargeur|outil|groupe)")
# French gap allows elisions (`d'Orage`, `l'outil Brume`) attached directly before a filler or name.
_FR_GAP = (rf"(?:[\s,\"“”'‘’(]+(?:[dl]['’])?(?:{_FR_FILLER}|{_NAME}))*"
           rf"[\s,\"“”'‘’(]+(?:[dl]['’]\s*)?$")

_BEFORE = [re.compile(p) for p in (
    rf"(?i:\b{_AUTHORS}\s+(?:also\s+)?{_NOT}\s+{_OBSERVE})" + _GAP,
    rf"(?i:\b{_ACTORS}\s+(?:did\s+not|didn['’]t|never)\s+(?:use|deploy|install|drop|execute|deliver)d?)" + _GAP,
    r"(?i:\b(?:no|without\s+any)\s+(?:evidence|signs?|traces?|indications?)\s+(?:of|for))" + _GAP,
    # French author observations (straight `'` and typographic `’`).
    rf"(?i:\bnous\s+n['’]avons\s+(?:pas|jamais)(?:\s+non\s+plus)?\s+{_FR_OBSERVE})" + _FR_GAP,
    rf"(?i:(?:\bl['’](?:analyse|enquête|équipe|investigation)|\bnotre\s+(?:analyse|enquête|équipe|investigation))"
    rf"\s+n['’]a\s+(?:pas|jamais)(?:\s+non\s+plus)?\s+{_FR_OBSERVE})" + _FR_GAP,
    rf"(?i:\bles\s+(?:chercheurs|analystes|enquêteurs)\s+n['’]ont\s+(?:pas|jamais)(?:\s+non\s+plus)?\s+{_FR_OBSERVE})"
    + _FR_GAP,
    rf"(?i:\bnous\s+ne\s+(?:disposons|possédons)(?:\s+pas)?\s+d['’]aucune?\s+{_FR_EVIDENCE}"
    rf"\s+(?:(?:de|du|de\s+la|des)|d['’]\s*))" + _FR_GAP,
    # French actor denials.
    rf"(?i:\b{_FR_ACTORS}\s+n['’](?:ont|a)\s+(?:pas|jamais)(?:\s+non\s+plus)?\s+"
    r"(?:utilisé|déployé|installé|déposé|exécuté|livré))" + _FR_GAP,
    # French no-evidence constructions.
    rf"(?i:\b(?:aucune?|sans\s+aucune?|pas\s+de)\s+{_FR_EVIDENCE}"
    rf"\s+(?:(?:de|du|de\s+la|des)(?=[\s,\"“”'‘’(])|d['’]))"
    rf"(?:(?:[\s,\"“”'‘’(]+(?:[dl]['’])?(?:{_FR_FILLER}|{_NAME}))*[\s,\"“”'‘’(]+(?:[dl]['’]\s*)?|\s+)$",
)]
# "Mimikatz was not used to dump LSASS" denies the purpose, "was not found by the
# scanner" the scanner's success: neither denies Mimikatz.
_NOT_QUALIFIED = (r"(?!\s+(?i:by|to|for|as|with|via|through|from|against"
                  r"|contre|pour|par|vers|sur|comme|avec|auprès\s+de|afin\s+de|afin\s+d['’]|en\s+tant\s+que)\b)")
# "no evidence that Emotet was deployed": the verb after the name decides, since
# "no evidence that Emotet is linked to TrickBot" denies the link, not Emotet.
_BEFORE_THAT = re.compile(
    r"(?i:\bno\s+(?:evidence|signs?|indications?)\s+that)" + _GAP
    + rf"|(?i:\baucune?\s+{_FR_EVIDENCE}\s+(?:que(?=[\s,\"“”'‘’(])|qu['’]\s*))"
    rf"(?:(?:[\s,\"“”'‘’(]+(?:[dl]['’])?(?:{_FR_FILLER}|{_NAME}))*[\s,\"“”'‘’(]+(?:[dl]['’]\s*)?|\s+)$")
_AFTER_THAT = re.compile(
    rf"^[\"”'’)]*(?:\s+(?:or|and|nor|ou|et|ni|{_NAME}))*\s+"
    rf"(?:(?i:was|were|is|has\s+been|had\s+been|have\s+been)\s+(?i:ever\s+|actually\s+)?(?i:{_PRESENT})"
    rf"|(?i:ait\s+été|aient\s+été|a\s+été|ont\s+été|soit|soient|était|étaient|fut|furent)\s+"
    rf"(?i:réellement\s+|jamais\s+)?(?i:{_FR_PRESENT}))\b" + _NOT_QUALIFIED)
# Not `detected`: "Emotet was not detected" often says it went unnoticed.
_AFTER = re.compile(
    rf"^[\"”'’)]*(?i:\s+(?:malware|ransomware|backdoor|tool|loader|itself"
    rf"|maliciel|logiciel|rançongiciel|outil|lui-même|elle-même))?\s+"
    rf"(?:(?i:(?:was|were|has\s+been|have\s+been)\s+(?:not|never)(?:\s+been)?|(?:wasn|weren)['’]t)"
    rf"\s+(?!(?i:detected))(?i:{_PRESENT})"
    rf"|(?:\b(?i:et|ou|ni)\s+{_NAME}\s+)*"
    rf"(?i:n['’](?:a|ont)\s+(?:pas|jamais)\s+été)"
    rf"\s+(?!(?i:détectée?s?))(?i:{_FR_PRESENT}))\b" + _NOT_QUALIFIED)

# What may follow the name itself: "did not see Emotet drop TrickBot" denies the
# drop, not Emotet, while "did not see Emotet on any host" denies Emotet.
_ENDS = re.compile(
    r"^[\"”'’)]*(?:\s*$|\s*[,.!?)]|\s+(?i:and|or|nor|on|in|at|within|during|among|anywhere|itself|activity"
    r"|infections?|malware|ransomware|backdoor|tool|loader"
    r"|et|ou|ni|sur|dans|en|chez|parmi|lors|pendant|lui-même|elle-même|partout|activité"
    r"|maliciel|logiciel|rançongiciel|outil)\b)")

# After "and", the name must close the list: "no evidence of Emotet and TrickBot
# activity continued" may start a new statement with TrickBot.
_LIST_END = re.compile(r"^[\"”'’)]*\s*(?:$|[,.!?)])")
_AND = re.compile(r"(?i)\b(?:and|et)\b")

_BOUNDED = re.compile(
    r"(?i)\b(?:until|since|before|prior|previous(?:ly)?|earlier|again|any\s?more|any\s+longer|outside|beyond"
    r"|except|other\s+than|only|initially|at\s+first|yet|related|linked|connect\w*|variants?|samples?|versions?|first|initial|early|stages?|phases?"
    r"|during(?!\s+(?:the|this|our)\s+(?:investigation|intrusion|incident|analysis|engagement)\b)"
    r"|depuis|avant|auparavant|jusqu['’]à|hors\s+de|en\s+dehors\s+de|sauf|seulement|uniquement|encore"
    r"|n['’](?:y\s+a|avons|a|ont|est|sont|avait|avaient|était|étaient)\s+plus"
    r"|(?<!non\s)plus\s+(?:aucune?|tard|récemment|jamais|observé\w*|identifié\w*|trouvé\w*|vue?s?|détecté\w*"
    r"|constaté\w*|relevé\w*|utilisé\w*|déployé\w*|installé\w*|exécuté\w*|présente?s?|actifs?|actives?)"
    r"|liée?s?|reliée?s?|variantes?|échantillons?|premi(?:er|ère)s?|initial(?:e|es|aux)?|étapes?"
    r"|pendant(?!\s+(?:l['’]|cette\s+|notre\s+)(?:analyse|enquête|intrusion|incident|investigation)\b))\b")
_CLAUSE = re.compile(
    r"(?i);|:\s|\s[–—-]\s|,\s+(?:and|et)\b|,?\s+\b(?:but|however|although|though|while|whereas|instead|which|who|because"
    r"|mais|cependant|toutefois|pourtant|tandis\s+que|alors\s+que|bien\s+que|quoique|plutôt\s+que|parce\s+que|car)\b"
    r"|,?\s+\b(?:tandis|alors|bien|plutôt|parce)\s+qu['’]|,?\s+\bquoiqu['’]")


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
    if _AFTER.search(after):
        return True
    reach = next((m for p in _BEFORE if (m := p.search(before))), None)
    if reach is not None and _ENDS.search(after) and (_LIST_END.match(after) or not _AND.search(reach.group())):
        return True
    return bool(_BEFORE_THAT.search(before) and _AFTER_THAT.search(after))


def denied_presence(value: str, mentions: Sequence[Mention],
                    index: MentionIndex | None = None) -> Mention | None:
    """The first mention of `value` when the report denies every one of them, else None.

    A mention whose sentence is unknown or does not hold the name (a paraphrase
    located by its quote) proves nothing, so the name is not denied.  With the
    `index` of the report, each sentence is read whole: a quote is an excerpt, and
    the words it leaves out ("until 2021") can undo the denial (#1393).
    """
    if not value or not mentions:
        return None
    for mention in mentions:
        sentence = (mention.sentence or "" if index is None or mention.start is None
                    else index.whole_sentence(mention.start))
        found = [m.span() for m in re.finditer(rf"(?i)(?<!\w){re.escape(value)}(?!\w)", sentence)]
        if not found or not all(_denied_at(sentence, s, e) for s, e in found):
            return None
    return mentions[0]


def _all_seen(name: str, text: str, seen: int) -> bool:
    """Whether `seen` mentions are all the occurrences of `name` in `text`.  The
    mention index reads the name as it is spelled, so "Cobalt\\nStrike", split by a
    PDF line, is not among them — and it may be the one that affirms the name."""
    parts = [re.escape(p) for p in re.split(r"[\s-]+", name.strip()) if p]
    return len(re.findall(r"(?i)(?<!\w)" + r"[\s-]*".join(parts) + r"(?!\w)", text)) <= seen


def hold_denied_names(entities: list, llm_result: Any, text: str, reason: str, *,
                      keep: Callable[[str, str], bool] = lambda name, etype: False,
                      lowered: float = 0.5) -> None:
    """Move every name the report only denies out of `entities` and of the LLM's
    lists, into `llm_result.entity_review`, IN PLACE.

    Before Stage 4 and before the rows are stored, so that both read the same
    thing: the run's bundle and ledger hold the name as they hold a Stage 3t one,
    and its row waits for an analyst (ADR-0082).

    `keep(name, type)` exempts a name, such as one the analyst already
    decided.  The end of an explicit denied relationship stays too, since ADR-0119
    ships that edge with its polarity: only its confidence is lowered to
    `lowered`, so that nothing accepts it automatically."""
    from pipeline.named_entities import NAMED_LISTS
    from pipeline.object_mentions import MentionIndex, spans_to_mentions
    from pipeline.stage3_llm import EntityTypeReview

    lists = {etype.value: field for etype, field in NAMED_LISTS.items()}
    claims = [(e.value, e.entity_type.value, e.source or "llm") for e in entities
              if e.entity_type.value in NAMED_TYPES]
    claims += [(name, etype, "llm") for etype, field in lists.items() for name in getattr(llm_result, field)]
    if llm_result.campaign_name:
        claims.append((llm_result.campaign_name, "campaign", "llm"))
    if not claims or not text:
        return

    index = MentionIndex(text)
    denials: dict[str, Mention | None] = {}
    for name, _etype, _source in claims:
        key = name.strip().lower()
        if key not in denials:
            mentions = spans_to_mentions(index, index.spans(name))[0]
            denial = denied_presence(name, mentions, index)
            denials[key] = denial if denial and _all_seen(name, text, len(mentions)) else None
    if not any(denials.values()):
        return

    denied_ends = {
        str(value).strip().lower() for rel in llm_result.relationships
        if getattr(rel.assertion, "polarity", None) == AssertionPolarity.DENIED
        for value in (rel.source_value, rel.target_value)
    }
    held: dict[tuple[str, str], EntityTypeReview] = {}
    for name, etype, source in claims:
        key = name.strip().lower()
        denial = denials[key]
        if denial is not None and key not in denied_ends and not keep(name, etype):
            held.setdefault((key, etype), EntityTypeReview(
                name=name, entity_type=etype, source=source, reason=reason, quote=denial.sentence))

    def stays(name: str, etype: str) -> bool:
        return (name.strip().lower(), etype) not in held

    for i, e in enumerate(entities):
        key = e.value.strip().lower()
        if e.entity_type.value in NAMED_TYPES and key in denied_ends and denials.get(key) is not None:
            entities[i] = e.model_copy(update={"confidence": min(e.confidence, lowered)})
    entities[:] = [e for e in entities if stays(e.value, e.entity_type.value)]
    for etype, field in lists.items():
        setattr(llm_result, field, [n for n in getattr(llm_result, field) if stays(n, etype)])
    if llm_result.campaign_name and not stays(llm_result.campaign_name, "campaign"):
        llm_result.campaign_name = None
    known = {(h.name.strip().lower(), h.entity_type) for h in llm_result.entity_review}
    llm_result.entity_review = [*llm_result.entity_review, *(h for k, h in held.items() if k not in known)]
