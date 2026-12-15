"""Opt-in extraction of literal host artifacts from the original report text."""
from __future__ import annotations

import re
import unicodedata
from collections import Counter
from collections.abc import Iterator

from models.schemas import EntityType, Mention, RawEntity
from pipeline.env_flags import env_bool
from pipeline.evidence_span import sentence_bounds
from pipeline.regex_safety import compile_pattern

MAX_VALUE_CHARS = 2048
MAX_MENTIONS = 256

_MUTEX_WORDS = ("mutexes", "mutex", "mutant")
_MUTEX = compile_pattern("|".join(_MUTEX_WORDS), re.IGNORECASE | re.ASCII)
_LIST_ITEM = compile_pattern(r"[ \t]*[-*+][ \t]+")
_GUID = compile_pattern(r"[{]?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}[}]?", re.IGNORECASE)
_COMMAND_NAMES = ("powershell", "pwsh", "cmd", "rundll32", "reg", "schtasks", "certutil", "wmic", "bash", "curl")
_COMMAND = compile_pattern(rf"(?:{'|'.join(_COMMAND_NAMES)})(?:\.exe)?", re.IGNORECASE | re.ASCII)
_COMMAND_PREFIX = compile_pattern(r"[ \t]*(?:[-*+>$][ \t]+)?")
_POWERSHELL_VERB_NOUN = compile_pattern(r"[A-Za-z]+-[A-Za-z][A-Za-z0-9-]*")
_PHYSICAL_LINE = compile_pattern(r"[^\r\n]*(?:\r\n|\r|\n|$)")
_PROSE = frozenset({
    "is", "are", "was", "were", "has", "have", "had", "can", "could", "will", "would",
    "should", "then", "which", "while", "followed", "follows", "used", "runs", "ran",
    "launches", "launched", "executes", "executed",
})
_INVOCATION = frozenset({"ran", "runs", "execute", "executes", "executed", "launched", "invoked"})
_MISSING_NAME = frozenset({"none", "n/a", "unknown", "not applicable"})
_QUOTES = {"`": "`", '"': '"', "'": "'", "“": "”", "‘": "’"}
_WORD_MARKS = {"Mn", "Mc", "Me"}
_CONTINUATION = {"bash": "\\", "curl": "\\", "powershell": "`", "pwsh": "`", "cmd": "^"}
_TOKEN_END = frozenset(" \t,;`'\"“”‘’<>()|")


def enabled() -> bool:
    return env_bool("EXTRACT_HOST_ARTIFACTS")


def has_literal_value(entity: RawEntity) -> bool:
    """Processes and mutexes with extracted evidence keep case in identity."""
    return entity.entity_type == EntityType.COMMAND_LINE or (
        entity.entity_type == EntityType.MUTEX and entity.source == "ioc" and bool(entity.mentions)
    )


def _word(char: str) -> bool:
    return bool(char) and (char == "_" or char.isalnum() or unicodedata.category(char) in _WORD_MARKS)


def _unsafe(value: str) -> bool:
    return any(char != "\t" and (
        char.isspace() and char != " " or unicodedata.category(char) in {"Cc", "Cf", "Cs"}
        or "\ufe00" <= char <= "\ufe0f" or "\U000e0100" <= char <= "\U000e01ef"
    ) for char in value)


def _skip_space(text: str, pos: int) -> int:
    while pos < len(text) and text[pos] in " \t":
        pos += 1
    return pos


def _word_at(text: str, pos: int, word: str) -> bool:
    end = pos + len(word)
    return text[pos:end].lower() == word and not _word(text[end:end + 1])


def _starts_option(line: str) -> bool:
    start = _skip_space(line, 0)
    return (line[start:start + 1] in {"-", "/"} and
            (line[start + 1:start + 2].isalnum() or line[start + 1:start + 2] in {"-", "?"}))


def _mutex_values(line: str, counts: Counter[str], *, list_start: int | None = None
                  ) -> Iterator[tuple[str, int, int]]:
    passed = 0
    triggers: Iterator[tuple[int, int]] = (m.span() for m in _MUTEX.finditer(line)
                                            if m[0].lower() in _MUTEX_WORDS)
    if list_start is not None:
        triggers = iter(((list_start, list_start),))
    for start, end in triggers:
        if list_start is None:
            preceding = line[max(0, start - 1):start]
            following = line[end:end + 1]
            if start < passed or _word(preceding) or _word(following):
                continue
            # A quoted JSON/property name is not a prose trigger.
            if following and _QUOTES.get(preceding) == following:
                continue
        pos = _skip_space(line, end)
        intro = list_start is not None
        if _word_at(line, pos, "name"):
            separator = _skip_space(line, pos + len("name"))
            if line[separator:separator + 1] in {":", "="}:
                pos = separator
        if line[pos:pos + 1] in {":", "="}:
            pos = _skip_space(line, pos + 1)
            intro = True
        else:
            for label in ("named", "called"):
                if _word_at(line, pos, label):
                    pos = _skip_space(line, pos + len(label))
                    intro = True
                    break
        while pos < len(line):
            quote = _QUOTES.get(line[pos])
            if quote:
                pos += 1
                stop = line.find(quote, pos)
                if stop == -1:
                    counts["host_artifact_ambiguous"] += 1
                    passed = len(line)
                    break
                value = line[pos:stop]
                after = stop + 1
                if value.strip().lower() in _MISSING_NAME or not any(char.isalnum() for char in value):
                    counts["host_artifact_ambiguous"] += 1
                    passed = after
                    break
            else:
                after = pos
                while after < len(line) and line[after] not in _TOKEN_END:
                    after += 1
                if after == pos:
                    break
                value = line[pos:after].removesuffix(".")
                stop = pos + len(value)
                namespace, slash, name = value.partition("\\")
                namespaced = bool(slash) and namespace.lower() in {"global", "local"}
                guid = _GUID.fullmatch(value) and value.startswith("{") == value.endswith("}")
                sep_pos = _skip_space(line, after)
                has_list_boundary = line[sep_pos:sep_pos + 1] in {",", ";", ""}
                labelled = (intro and has_list_boundary and value.isidentifier()
                            and value.lower() not in _PROSE | _MISSING_NAME)
                if not ((namespaced and name) or guid or labelled):
                    if intro or namespaced:
                        counts["host_artifact_ambiguous"] += 1
                    break
            passed = after
            yield value, pos, stop
            pos = _skip_space(line, after)
            if line[pos:pos + 1] in {",", ";"}:
                pos = _skip_space(line, pos + 1)
                if _word_at(line, pos, "and"):
                    pos = _skip_space(line, pos + 3)
            elif pos > after and _word_at(line, pos, "and"):
                pos = _skip_space(line, pos + 3)
            else:
                break


def _arguments(text: str, start: int, outer: str, escape: str) -> tuple[int, str]:
    """Scan once for the command's boundary. Inner quotes protect punctuation."""
    quote = ""
    i = start
    while i < len(text):
        char = text[i]
        following = text[i + 1:i + 2]
        if char == escape and following and following in {"'", '"', escape} and quote != "'":
            i += 2
            continue
        if quote:
            if char == quote:
                quote = ""
        elif char == outer:
            return i, "closed"
        elif char in "\"'":
            # Apostrophes inside an unquoted word belong to the word in
            # Windows syntax; on POSIX they begin a quoted segment.
            if char != "'" or escape == "\\" or not _word(text[i - 1:i]):
                quote = char
        elif not outer:
            if char in "|;&" and following in {"", " ", "\t", char}:
                return i, "operator"
            if char in ".!?" and following in {" ", "\t"}:
                pos = _skip_space(text, i + 1)
                if text[pos:pos + 1].isupper():
                    return i, "sentence"
            if char in " \t" and (i == start or text[i - 1] not in " \t"):
                pos = _skip_space(text, i)
                word_end = pos
                while word_end < min(pos + 9, len(text)) and text[word_end].isalpha():
                    word_end += 1
                if text[pos:word_end].lower() in _PROSE and not _word(text[word_end:word_end + 1]):
                    return i, "prose"
        i += 1
    return i, "open" if quote or outer else "end"


def _has_argument(args: str, bare: str) -> bool:
    first = args.split(None, 1)[0] if args else ""
    if not first or first.lower() in _PROSE or first in {"-", "/", ".", "?", "...", "…"}:
        return False
    if first[0] in "-/'\"$%\\" or any(c in first for c in "=\\/:."):
        return True
    if bare in {"powershell", "pwsh"}:
        return bool(_POWERSHELL_VERB_NOUN.fullmatch(first))
    if bare == "reg":
        return first.lower() in {"add", "compare", "copy", "delete", "export", "import",
                                 "load", "query", "restore", "save", "unload", "flags"}
    if bare == "wmic":
        return first.lower() in {"process", "service", "os", "computersystem", "useraccount", "logicaldisk"}
    return False


def _command_value(line: str, start: int, after: int, outer: str, bare: str,
                   lines: list[str], line_no: int, counts: Counter[str]) -> tuple[str | None, int, int]:
    """Value, last physical line used, and its exclusive end (relative to that line).

    An empty string is no candidate; None is a candidate with an ambiguous boundary.
    """
    marker = _CONTINUATION.get(bare)
    escape = "^" if bare == "cmd" else "`" if bare in {"powershell", "pwsh"} else "\\"
    parts = [line[start:]]
    joined_length = len(parts[0])
    while marker and parts[-1].endswith(marker):
        # A Markdown backtick closes code; it is not PowerShell continuation.
        if outer == marker:
            break
        trailing = len(parts[-1]) - len(parts[-1].rstrip(marker))
        if trailing % 2 == 0 or line_no + 1 == len(lines):
            break
        next_line = lines[line_no + 1]
        if not _starts_option(next_line):
            break
        if joined_length > MAX_VALUE_CHARS:
            counts["host_artifact_value_cap"] += 1
            return "", line_no, len(line)
        parts[-1] = parts[-1][:-1]
        parts.append(next_line)
        joined_length += len(next_line) - 1
        line_no += 1
        line = next_line

    joined = "".join(parts)
    arg_start = after - start
    stop, boundary = _arguments(joined, arg_start, outer, escape)
    candidate = joined[:stop].rstrip(" \t")
    offset = len(candidate) - sum(map(len, parts[:-1]))
    end = offset + (start if len(parts) == 1 else 0)
    args = candidate[arg_start:].lstrip(" \t")
    if not _has_argument(args, bare):
        return "", line_no, after if len(parts) == 1 else max(end, 0)
    if boundary in {"open", "prose", "operator"} or offset < 0:
        return None, line_no, len(line)
    if (not outer and boundary == "end" and marker
            and (len(candidate) - len(candidate.rstrip(marker))) % 2):
        return None, line_no, len(line)
    if not outer and candidate[-1:] in ".!?" and boundary != "sentence":
        return None, line_no, len(line)
    return candidate, line_no, end


def _lines(text: str) -> tuple[list[str], list[int]]:
    lines, starts = [], []
    start = 0
    for match in _PHYSICAL_LINE.finditer(text):
        raw = match[0]
        lines.append(raw.rstrip("\r\n"))
        starts.append(start)
        start += len(raw)
    return lines, starts


def _sentence(text: str, lo: int, hi: int, start: int, end: int) -> str:
    """Keep the original sentence when bounded by this line or explicit wrap."""
    lo = max(lo, start - 240)
    window = text[lo:min(hi, end + 240)]
    for left, right in sentence_bounds(window):
        if lo + left <= start and end <= lo + right:
            return window[left:right]
    return window.strip()


def extract_host_artifacts(text: str) -> tuple[list[RawEntity], dict[str, int]]:
    """Return unique literal values with exact source spans, plus refusal counts.

    Scan the original text once, per report. No normalization or interpretation
    of arguments; only explicit, unescaped continuation markers are removed.
    """
    counts: Counter[str] = Counter()
    entities: dict[tuple[EntityType, str], RawEntity] = {}
    kept = 0

    def emit(kind: EntityType, value: str, start: int, end: int, lo: int, hi: int) -> None:
        nonlocal kept
        if len(value) > MAX_VALUE_CHARS:
            counts["host_artifact_value_cap"] += 1
        elif not value or not value.strip() or _unsafe(value):
            counts["host_artifact_invalid_value"] += 1
        elif kept >= MAX_MENTIONS:
            counts["host_artifact_report_cap"] += 1
        else:
            sentence = _sentence(text, lo, hi, start, end)
            key = kind, value
            if key not in entities:
                entities[key] = RawEntity(entity_type=kind, value=value, context=sentence)
            entities[key].mentions.append(Mention(start=start, end=end, sentence=sentence))
            kept += 1

    lines, starts = _lines(text)
    through_line = -1
    mutex_list = False
    for i, line in enumerate(lines):
        line_end = starts[i] + len(line)
        bullet = _LIST_ITEM.match(line) if mutex_list else None
        read_item = False
        for value, start, end in _mutex_values(line, counts, list_start=bullet.end() if bullet else None):
            emit(EntityType.MUTEX, value, starts[i] + start, starts[i] + end, starts[i], line_end)
            read_item = True
        label = line.strip(" \t")
        list_header = label.endswith(":") and label[:-1].rstrip(" \t").lower() in _MUTEX_WORDS
        mutex_list = bool(bullet and read_item) or list_header

        if i <= through_line:
            continue
        prefix = _COMMAND_PREFIX.match(line)
        prefix_end = prefix.end() if prefix else 0
        passed = 0
        for match in _COMMAND.finditer(line):
            start, end = match.span()
            if start < passed:
                continue
            before = line[start - 1:start] if start else ""
            if _word(before) or before in {".", "-", "/", "\\"}:
                continue
            outer = _QUOTES.get(before, "")
            anchor = start
            while anchor > 0 and line[anchor - 1] in " \t":
                anchor -= 1
            verb_start = anchor
            while verb_start > max(0, anchor - 9) and line[verb_start - 1].isalpha():
                verb_start -= 1
            invoked = (anchor < start and line[verb_start:anchor].lower() in _INVOCATION
                       and not _word(line[max(0, verb_start - 1):verb_start]))
            anchored = (start == prefix_end or bool(outer) or invoked or
                        (anchor > 0 and line[anchor - 1] == ":"))
            if not anchored:
                continue
            if line[end:end + 1] not in {" ", "\t", ""}:
                continue
            bare = match[0].lower().removesuffix(".exe")
            if bare not in _COMMAND_NAMES:
                continue
            next_option = i + 1 < len(lines) and _starts_option(lines[i + 1])
            if _skip_space(line, end) == len(line) and next_option:
                counts["host_artifact_ambiguous"] += 1
                continue
            command, last, stop = _command_value(line, start, end, outer, bare, lines, i, counts)
            passed = stop + bool(outer) if last == i else len(line)
            through_line = last
            if command is None:
                counts["host_artifact_ambiguous"] += 1
            elif command:
                # An indented next line starting with another option might
                # continue this command, but there is no explicit marker.
                if last == i and stop == len(line.rstrip(" \t")) and next_option:
                    counts["host_artifact_ambiguous"] += 1
                    continue
                lo, hi = starts[i] + start, starts[last] + stop
                emit(EntityType.COMMAND_LINE, command, lo, hi, starts[i], starts[last] + len(lines[last]))
    return list(entities.values()), dict(counts)
