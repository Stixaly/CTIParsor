"""
ATT&CK group and software ids written alone in a report (#1395).

A table column "ATT&CK ID", a line "ATT&CK group G0007" or an official attack.mitre.org
URL names an entry by its id only.  Stage 2b matches names, so such an id was lost.
This module resolves an id only in an explicit ATT&CK context, against the gazetteer
of the ATT&CK release the run reads (no network), and never creates a relationship.

The contexts (a bare id with none of them is counted `no_context` and ignored):
  - a cell of a table whose header column names ATT&CK or MITRE;
  - a line of ids only, in the run that follows an "ATT&CK ID" header line;
  - the same sentence and line, at most _LABEL_GAP characters after an "ATT&CK group|software|ID"
    or "MITRE ATT&CK" label, with no other ATT&CK code between them;
  - an official URL: host exactly attack.mitre.org (parsed), http or https, path
    /groups/G#### or /software/S####.  An id inside any other URL has no context.
"""
from __future__ import annotations

import bisect
import re
import sys
from collections.abc import Iterable
from urllib.parse import urlsplit

from api.logging_config import get_logger
from models.schemas import EntityType, RawEntity
from pipeline import aliases, attack_ids, gazetteer_policy, stage2b_gazetteer
from pipeline.object_mentions import MENTION_CAP, MentionIndex, spans_to_mentions
from pipeline.overrides import drop_denied

logger = get_logger(__name__)

#: A bare id: G or S and four digits, in capitals, not glued to a letter, a digit, "_" or "-",
#: and not the start of a version ("G0007.1").  Fixed length, so the scan is linear.
_ID = re.compile(r"(?<![A-Za-z0-9_-])([GS][0-9]{4})(?![A-Za-z0-9_-])(?!\.[0-9])")
# Any scheme, so that an ftp:// or other URL is seen as a URL (and so untrusted); the scheme is
# bounded, so the scan stays linear.
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{0,15}://[^\s<>\"')\]]+")
_URL_PUNCTUATION = ".,;:"
_GROUP_PATH = re.compile(r"/groups/(G[0-9]{4})/?")
_SOFTWARE_PATH = re.compile(r"/software/(S[0-9]{4})/?")
#: ATT&CK named in a column header, or in a label (case-insensitive).
_ATTACK_WORD = re.compile(r"\b(?:att&ck|mitre)\b", re.IGNORECASE)
_LABEL = re.compile(r"\bmitre\s+att&ck\b|\batt&ck\s+(?:group|software|id)\b", re.IGNORECASE)
#: Characters between a label and its id, at most; and the window read before an id.
_LABEL_GAP = 40
_WINDOW = 80
#: Another ATT&CK code between a label and its id: that code belongs to another entry.
_OTHER_CODE = re.compile(r"\b(?:TA[0-9]{4}|[GST][0-9]{4}(?:\.[0-9]{3})?)\b")
_SENTENCE_END = re.compile(r"[.;!?](?=\s)")
_ID_HEADER = re.compile(r"(?:mitre\s+)?att&ck\s+id", re.IGNORECASE)
_ID_LINE = re.compile(r"[GS][0-9]{4}(?:[ \t,;]+[GS][0-9]{4})*")
_SEPARATOR_CELL = re.compile(r":?-{2,}:?")
_NAME_PUNCTUATION = re.compile(r"[()\[\],;:|]")
#: A name is looked for in runs of up to this many words, none shorter than _MIN_NAME_LENGTH
#: (the gazetteer's own floor, stage2b_gazetteer._MIN_NAME_LEN).
_NAME_WORDS = 4
_MIN_NAME_LENGTH = 4
#: The words an id is attached to: before "(G0007", "(ID: G0007", or the text of a Markdown link.
_BEFORE_ID = re.compile(r"^([^\n]*?)(?:[(\[][ \t]*(?:ID:?[ \t]*)?|\]\([^()\s]*)$", re.IGNORECASE)
#: The name right after an id: "G0007 (APT28)".
_AFTER_ID = re.compile(r"[ \t]*\(([^()\n]{1,80})\)")
_PIPE = re.compile(r"(?<!\\)\|")      # "\\|" is a character of its cell, not its end
_EXAMPLES = 5
_CONFIDENCE = 0.92      # as an exact canonical-name match of the gazetteer


def find_attack_refs(text: str, known: list[RawEntity]) -> tuple[list[RawEntity], dict]:
    """The entities the bare ATT&CK ids of `text` name, and what was refused.

    Returns (created, counts).  `created` are the new entities; an id already held by an entity
    of `known` (same mitre_id) is merged into it instead, its spans added to the mentions.  A name
    the analyst denied is not created, and counted `denied`.  `counts`: found (ids in an ATT&CK context), created,
    merged (occurrences merged into an entity), denied, no_context, unknown_id, name_mismatch,
    index_unavailable, and examples (at most five refusals: id, reason, detail).
    """
    counts: dict = {"found": 0, "created": 0, "merged": 0, "denied": 0, "no_context": 0, "unknown_id": 0,
                    "name_mismatch": 0, "index_unavailable": 0, "examples": []}
    if not text or not _ID.search(text):
        return [], counts

    unavailable = stage2b_gazetteer.load_error()
    release = attack_ids.release_version()
    url_ids, url_spans = _official_urls(text)
    known_by_id: dict[str, RawEntity] = {}
    for entity in known:
        if entity.mitre_id:
            known_by_id.setdefault(entity.mitre_id, entity)
    created: dict[str, RawEntity] = {}
    spans: dict[str, list[tuple[int, int]]] = {}

    def refuse(kind: str, mid: str, detail: str) -> None:
        counts[kind] += 1
        if len(counts["examples"]) < _EXAMPLES:
            counts["examples"].append({"id": mid, "reason": kind, "detail": detail})

    table_cols: dict[int, str] = {}   # column index -> header, in the table being read
    in_table = False
    id_run = False                    # inside a run of ids under an "ATT&CK ID" header
    for line_start, line in _lines(text):
        stripped = line.strip()
        cells = _cells(line) if "|" in line else None
        header_line = _ID_HEADER.fullmatch(stripped) is not None
        ids_only = cells is None and _ID_LINE.fullmatch(stripped) is not None
        run_ok = id_run and ids_only
        id_run = header_line or run_ok
        header = False
        if cells is None:
            in_table = False
            table_cols = {}
        elif _is_separator(cells):
            continue
        elif not in_table:
            header = True
            table_cols = {k: text_ for k, (_, _, text_) in enumerate(cells) if _ATTACK_WORD.search(text_)}
            in_table = True
        starts = [a for a, _, _ in cells] if cells is not None else []
        row_names: dict[str, list[frozenset[str]]] | None = None

        for m in _ID.finditer(line):
            mid = m.group(1)
            p = m.start(1)
            s, e = line_start + p, line_start + m.end(1)
            if s in url_ids:
                context = "official_url"
            elif _inside(s, url_spans):
                context = None            # an id in any other URL is never bare
            elif cells is not None:
                k = bisect.bisect_right(starts, p) - 1
                cell_start = cells[k][0]
                if k in table_cols and not header:
                    context = "table_header"
                elif _label_before(line[max(cell_start, p - _WINDOW):p]):
                    context = "label"
                else:
                    context = None
            elif run_ok:
                context = "id_list"
            elif _label_before(line[max(0, p - _WINDOW):p]):
                context = "label"
            else:
                context = None
            if context is None:
                counts["no_context"] += 1
                continue

            counts["found"] += 1
            if unavailable is not None:
                refuse("index_unavailable", mid, unavailable)
                continue
            entry = aliases.attack_entry_for_id(mid)
            if entry is None:
                refuse("unknown_id", mid, f"absent from ATT&CK {release}: newer, deprecated, revoked or a typo")
                continue
            if cells is not None:
                if row_names is None:
                    row_names = _attached_names([text_ for _, _, text_ in cells])
                names = row_names
            else:
                before = _BEFORE_ID.search(line[max(0, p - _WINDOW):p])
                after = _AFTER_ID.match(line, m.end(1))
                near = ([" ".join(before.group(1).split()[-_NAME_WORDS:])] if before else [])
                names = _attached_names([*near, *([after.group(1)] if after else [])])
            attached = names.get(mid[0], [])
            if attached and not any(mid in ids for ids in attached):
                refuse("name_mismatch", mid, f"a name attached to it is {', '.join(sorted(attached[0]))}")
                continue

            spans.setdefault(mid, []).append((s, e))
            if mid in known_by_id or mid in created:
                counts["merged"] += 1
                continue
            canonical, entity_type = entry
            created[mid] = RawEntity(
                value=canonical,
                entity_type=EntityType(entity_type),
                context=f"{mid} cited in the report; name from ATT&CK {release}",
                confidence=_CONFIDENCE,
                mitre_id=mid,
                source="gazetteer",      # its mentions carry the quote, as for a name
            )

    kept = drop_denied(list(created.values()))
    counts["created"], counts["denied"] = len(kept), len(created) - len(kept)
    if spans:
        index = MentionIndex(text)
        for mid, found_spans in spans.items():
            _set_mentions(known_by_id[mid] if mid in known_by_id else created[mid], index, found_spans)
    return kept, counts


def _lines(text: str) -> list[tuple[int, str]]:
    """(start offset, line without its carriage return) of every line of `text`."""
    out: list[tuple[int, str]] = []
    pos = 0
    for raw in text.split("\n"):
        out.append((pos, raw.rstrip("\r")))
        pos += len(raw) + 1
    return out


def _cells(line: str) -> list[tuple[int, int, str]]:
    """The cells of a pipe row as (start, end, stripped text), offsets within `line`.  The empty
    cell before a leading pipe is not one, so a row with it and a row without it have the same columns."""
    pipes = [m.start() for m in _PIPE.finditer(line)]
    edges = [*zip([0, *(p + 1 for p in pipes)], [*pipes, len(line)], strict=True)]
    if len(edges) > 1 and not line[slice(*edges[0])].strip():
        edges = edges[1:]
    return [(start, end, line[start:end].strip()) for start, end in edges]


def _is_separator(cells: list[tuple[int, int, str]]) -> bool:
    """A Markdown table rule: every non-empty cell is dashes, with optional colons."""
    texts = [text for _, _, text in cells if text]
    return bool(texts) and all(_SEPARATOR_CELL.fullmatch(text) for text in texts)


def _label_before(before: str) -> bool:
    """Does an ATT&CK label end at most _LABEL_GAP characters before the id that `before` leads to,
    with no other ATT&CK code and no end of sentence between them?"""
    for m in _LABEL.finditer(before):
        gap = before[m.end():]
        if len(gap) <= _LABEL_GAP and not _OTHER_CODE.search(gap) and not _SENTENCE_END.search(gap):
            return True
    return False


def _official_urls(text: str) -> tuple[dict[int, str], list[tuple[int, int]]]:
    """The ids of the official ATT&CK URLs (offset of the id -> id), and the span of every URL."""
    ids: dict[int, str] = {}
    spans: list[tuple[int, int]] = []
    for m in _URL.finditer(text):
        url = m.group(0).rstrip(_URL_PUNCTUATION)
        spans.append((m.start(), m.start() + len(url)))
        official = _official_id(url)
        if official is not None:
            offset, mid = official
            ids[m.start() + offset] = mid
    return ids, spans


def _official_id(url: str) -> tuple[int, str] | None:
    """(offset of the id in `url`, id) when `url` is an official ATT&CK group or software page.
    The host is the parsed hostname: "attack.mitre.org@evil.example" and
    "attack.mitre.org.evil.example" are other hosts."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None           # a malformed URL is no official page
    if parts.scheme.lower() not in ("http", "https") or parts.hostname != "attack.mitre.org":
        return None
    for pattern in (_GROUP_PATH, _SOFTWARE_PATH):
        match = pattern.fullmatch(parts.path)
        if match:
            return url.find(parts.path) + match.start(1), match.group(1)
    return None


def _inside(pos: int, spans: list[tuple[int, int]]) -> bool:
    """Does `pos` fall in one of the sorted, disjoint `spans`?"""
    k = bisect.bisect_right(spans, (pos, sys.maxsize)) - 1
    return k >= 0 and pos < spans[k][1]


def _attached_names(chunks: Iterable[str]) -> dict[str, list[frozenset[str]]]:
    """The ATT&CK ids of the gazetteer names the chunks carry, as sets per family letter (G or S).
    A name of the other family is no clash with the id, nor is a name that is also an ordinary word
    ("Ping" in a note column, docs/gazetteer-ordinary-words.md)."""
    ordinary = gazetteer_policy.decisions()
    names: dict[str, set[frozenset[str]]] = {}
    for chunk in chunks:
        words = [word.strip(".") for word in _NAME_PUNCTUATION.sub(" ", chunk).split()]
        for i in range(len(words)):
            for j in range(i + 1, min(len(words), i + _NAME_WORDS) + 1):
                form = " ".join(words[i:j])
                if len(form) < _MIN_NAME_LENGTH or form.lower() in ordinary:
                    continue
                ids = aliases.attack_ids_for_surface(form)
                for letter in {mid[:1] for mid in ids}:
                    names.setdefault(letter, set()).add(frozenset(mid for mid in ids if mid[:1] == letter))
    return {letter: sorted(sets, key=sorted) for letter, sets in names.items()}


def _set_mentions(entity: RawEntity, index: MentionIndex, spans: list[tuple[int, int]]) -> None:
    """The entity's mentions (those of its name are looked for when it has none) with the
    id spans added: sorted, without duplicates, capped at
    MENTION_CAP, a truncation logged as object_mentions does."""
    kept = [(m.start, m.end) for m in entity.mentions if m.start is not None and m.end is not None]
    if not entity.mentions:
        kept = index.spans(entity.value, entity_type=entity.entity_type.value)
    mentions, dropped = spans_to_mentions(index, sorted({*kept, *spans}), limit=MENTION_CAP)
    entity.mentions = mentions
    if dropped:
        logger.warning("[attack_refs] %s has %d more mentions than the cap %d — truncated",
                       entity.mitre_id, dropped, MENTION_CAP)
