"""Opt-in extraction of literal host artifacts (mutexes, command lines) from report text.

The text is the one Stage 2 reads. run_document refangs the whole report before
any stage, so a defanged `hxxp://` in the original is `http://` here, and every
offset and IoC of the run refers to that refanged text (#974). Values are copied
as written: never decoded, completed or normalized.
"""
from __future__ import annotations

import re
import string
import unicodedata
from collections import Counter
from collections.abc import Iterator

from models.schemas import EntityType, Mention, RawEntity
from pipeline.env_flags import env_bool
from pipeline.evidence_span import sentence_bounds
from pipeline.regex_safety import compile_pattern

MAX_VALUE_CHARS = 2048
MAX_MENTIONS = 256
MAX_ROW_CHARS = 480

_MUTEX_WORDS = ("mutexes", "mutex", "mutant")
_MUTEX = compile_pattern("|".join(_MUTEX_WORDS), re.IGNORECASE | re.ASCII)
_GUID = compile_pattern(r"[{]?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}[}]?", re.IGNORECASE)
_COMMAND_NAMES = ("powershell", "pwsh", "cmd", "rundll32", "reg", "schtasks", "certutil", "wmic", "bash", "curl")
_COMMAND = compile_pattern(rf"(?:{'|'.join(_COMMAND_NAMES)})(?:\.exe)?", re.IGNORECASE | re.ASCII)
_PHYSICAL_LINE = compile_pattern(r"[^\r\n]*(?:\r\n|\r|\n|$)")
# A next line that can only continue a command cut by the layout (#974 review): a
# %NAME% or $NAME placeholder then a blank, a pipe, && or ||, a redirection. A path
# (%NAME%\x), a known command, a list item or prose does not match.
_CONTINUES_LINE = compile_pattern(
    r"(?:(?:%[A-Za-z_][A-Za-z0-9_]*%|\$[A-Za-z_][A-Za-z0-9_]*)[ \t]|\||&&|[0-9]?[<>])")
_PROSE = frozenset({
    "is", "are", "was", "were", "has", "have", "had", "can", "could", "will", "would",
    "should", "then", "which", "while", "followed", "follows", "used", "runs", "ran",
    "launches", "launched", "executes", "executed",
})
# Verbs that introduce a command in prose: "the actor ran cmd /c whoami".
_INVOCATION = frozenset({
    "ran", "runs", "execute", "executes", "executed", "launched", "invoked",
    "used", "uses", "using", "use", "spawned", "spawns", "running", "executing", "launching",
})
# Lowercase words that join clauses. After the first argument of a command that a
# verb introduced in prose, one of them may be the sentence's, not the command's.
_CONNECTORS = frozenset({"and", "by", "to", "for", "with", "from", "in", "on", "at", "of", "as", "then"})
_MISSING_NAME = frozenset({
    "none", "n/a", "unknown", "not applicable", "nan", "null", "nil", "true", "false", "yes", "no",
})
_QUOTES = {"`": "`", '"': '"', "'": "'", "“": "”", "‘": "’"}
_WORD_MARKS = {"Mn", "Mc", "Me"}
_CONTINUATION = {"bash": "\\", "curl": "\\", "powershell": "`", "pwsh": "`", "cmd": "^"}
_TOKEN_END = frozenset(" \t,;`'\"“”‘’<>()|")
# Characters of a path to a binary: C:\x\cmd.exe, %SystemRoot%\x\cmd.exe, /bin/bash.
_PATH_CHARS = frozenset(string.ascii_letters + string.digits + "_-.:\\/%~")


def enabled() -> bool:
    """Whether EXTRACT_HOST_ARTIFACTS asks for the pass (off by default, ADR-0124)."""
    return env_bool("EXTRACT_HOST_ARTIFACTS")


def has_literal_value(entity: RawEntity) -> bool:
    """Processes and mutexes with extracted evidence keep case in identity."""
    return entity.entity_type == EntityType.COMMAND_LINE or (
        entity.entity_type == EntityType.MUTEX and entity.source == "ioc" and bool(entity.mentions)
    )


def _word(char: str) -> bool:
    return bool(char) and (char == "_" or char.isalnum() or unicodedata.category(char) in _WORD_MARKS)


def unsafe_value(value: str) -> bool:
    """True when a literal value holds a character no host artifact may carry: a control,
    a format character (bidi overrides, zero-width, byte order mark), a surrogate, a
    variation selector, a tag, or a blank other than the space. Tab alone is allowed.

    Public so that the API refuses a hand-typed command line for the same reasons as
    the extractor (ADR-0124, #974 round 2)."""
    return any(char != "\t" and (
        char.isspace() and char != " " or unicodedata.category(char) in {"Cc", "Cf", "Cs"}
        or "\ufe00" <= char <= "\ufe0f" or "\U000e0100" <= char <= "\U000e01ef"
    ) for char in value)


def _skip_space(text: str, pos: int) -> int:
    while pos < len(text) and text[pos] in " \t":
        pos += 1
    return pos


def _after_marker(line: str, markers: str) -> int | None:
    """Where the text after a leading marker (a bullet, a prompt) and its blanks starts; None without one."""
    pos = _skip_space(line, 0)
    if pos >= len(line) or line[pos] not in markers:
        return None
    after = _skip_space(line, pos + 1)
    return after if after > pos + 1 else None


def _verb_noun(token: str) -> bool:
    """A PowerShell command name: Verb-Noun, in ASCII letters, digits after the noun's first letter."""
    verb, dash, noun = token.partition("-")
    return (token.isascii() and bool(dash) and verb.isalpha() and noun[:1].isalpha()
            and noun.replace("-", "").isalnum())


def _word_at(text: str, pos: int, word: str) -> bool:
    end = pos + len(word)
    return text[pos:end].lower() == word and not _word(text[end:end + 1])


def _starts_option(line: str) -> bool:
    start = _skip_space(line, 0)
    return (line[start:start + 1] in {"-", "/"} and
            (line[start + 1:start + 2].isalnum() or line[start + 1:start + 2] in {"-", "?"}))


def _token_end(text: str, pos: int, memo: list[int]) -> int:
    """First token separator at or after `pos`. `memo` keeps the last scan: a
    position inside it has the same answer, so triggers on one long run of
    characters share one scan instead of each rescanning it (#974 review)."""
    if memo[0] <= pos <= memo[1]:
        return memo[1]
    end = pos
    while end < len(text) and text[end] not in _TOKEN_END:
        end += 1
    memo[0], memo[1] = pos, end
    return end


def _mutex_values(line: str, counts: Counter[str], *, list_start: int | None = None
                  ) -> Iterator[tuple[str, int, int]]:
    passed = 0
    memo = [-1, -1]
    triggers: Iterator[tuple[int, int]] = (m.span() for m in _MUTEX.finditer(line)
                                            if m[0].lower() in _MUTEX_WORDS)
    if list_start is not None:
        triggers = iter(((list_start, list_start),))
    for start, end in triggers:
        cell = key = False
        if list_start is None:
            preceding = line[max(0, start - 1):start]
            following = line[end:end + 1]
            if start < passed or _word(preceding) or _word(following):
                continue
            # A possessive (mutex's lock) is not a trigger: an apostrophe and a letter follow it.
            if following in {"'", "’"} and _word(line[end + 1:end + 2]):
                continue
            # A quoted JSON/property name is not a prose trigger. The key "Mutex" labels the
            # quoted value after its colon; a longer key ('Use a mutex': True) labels nothing.
            quoted_key = bool(following) and _QUOTES.get(preceding) == following
            colon = _skip_space(line, end + 1) if following in _QUOTES.values() and following else -1
            if colon >= 0 and line[colon:colon + 1] == ":":
                opening = _skip_space(line, colon + 1)
                if line[opening:opening + 1] == "b":   # a Python bytes literal
                    opening += 1
                if not quoted_key or line[opening:opening + 1] not in {'"', "'"}:
                    continue
                end, key = opening, True
            elif quoted_key:
                continue
            # A table cell that holds only the trigger starts the line or follows a pipe.
            lead = start
            while lead > 0 and line[lead - 1] in " \t":
                lead -= 1
            cell = lead == 0 or line[lead - 1] == "|"
        pos = _skip_space(line, end)
        intro = list_start is not None
        if _word_at(line, pos, "name"):
            separator = _skip_space(line, pos + len("name"))
            if line[separator:separator + 1] in {":", "=", "|"}:
                pos = separator
        elif _word_at(line, pos, "value"):
            pos = _skip_space(line, pos + len("value"))
        table = key   # one value only: what follows is the next cell, or the next key
        if cell and line[pos:pos + 1] == "|":
            # "Mutex | Global\Foo": the next cell holds the name, and only one.
            pos = _skip_space(line, pos + 1)
            intro = table = True
        elif line[pos:pos + 1] in {":", "="}:
            pos = _skip_space(line, pos + 1)
            intro = True
        else:
            for label in ("named", "called", "with the name"):
                if _word_at(line, pos, label):
                    pos = _skip_space(line, pos + len(label))
                    intro = True
                    break
        while pos < len(line):
            quote = _QUOTES.get(line[pos])
            if quote:
                pos += 1
                stop = line.find(quote, pos)
                # A single quote followed by a letter is an apostrophe: 'Sample's Lock'.
                while quote == "'" and stop != -1 and _word(line[stop + 1:stop + 2]):
                    stop = line.find(quote, stop + 1)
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
                # Capped: a longer token is no value, and slicing it whole for every trigger is quadratic.
                after = min(_token_end(line, pos, memo), pos + MAX_VALUE_CHARS + 1)
                if after == pos:
                    break
                value = line[pos:after].removesuffix(".")
                stop = pos + len(value)
                namespace, slash, name = value.partition("\\")
                namespaced = bool(slash) and namespace.lower() in {"global", "local"}
                guid = _GUID.fullmatch(value) and value.startswith("{") == value.endswith("}")
                sep_pos = _skip_space(line, after)
                has_list_boundary = line[sep_pos:sep_pos + 1] in {",", ";", ""}
                labelled = (intro and not table and has_list_boundary and value.isidentifier()
                            and value.lower() not in _PROSE | _MISSING_NAME)
                if not ((namespaced and name) or guid or labelled):
                    if intro or namespaced:
                        counts["host_artifact_ambiguous"] += 1
                    break
            passed = after
            yield value, pos, stop
            if table:
                break
            pos = _skip_space(line, after)
            if line[pos:pos + 1] in {",", ";"}:
                pos = _skip_space(line, pos + 1)
                if _word_at(line, pos, "and"):
                    pos = _skip_space(line, pos + 3)
            elif pos > after and _word_at(line, pos, "and"):
                pos = _skip_space(line, pos + 3)
            else:
                break


def _arguments(text: str, start: int, outer: str, escape: str, prose: bool = False,
               first_only: bool = False) -> tuple[int, str]:
    """Scan once for the command's boundary. Inner quotes protect punctuation.

    `prose`: a verb in a sentence introduced the command. A lowercase connector
    after its first argument may then belong to the sentence: the end is
    "connector", which the caller counts as ambiguous (#974 review).
    `first_only`: stop at the first unquoted blank after the first argument
    ("first"). The first argument alone decides whether there is one.
    """
    quote = ""
    first = _skip_space(text, start)
    first_end = first
    while first_end < len(text) and text[first_end] not in " \t":
        first_end += 1
    i = start
    while i < len(text):
        char = text[i]
        if first_only and i > first and not quote and char in " \t":
            return i, "first"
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
                word = text[pos:word_end]
                if word.lower() in _PROSE and not _word(text[word_end:word_end + 1]):
                    return i, "prose"
                if (prose and pos > first_end and word in _CONNECTORS
                        and not _word(text[word_end:word_end + 1])):
                    return i, "connector"
        i += 1
    return i, "open" if quote or outer else "end"


def _has_argument(args: str, bare: str) -> bool:
    first = args.split(None, 1)[0] if args else ""
    if not first or first.lower() in _PROSE or first in {"-", "/", ".", "?", "...", "…"}:
        return False
    if first.endswith(":"):
        # "included:" introduces a list in prose: a label, not an argument (#974 review).
        return False
    if first[0] in "-/'\"$%\\" or any(c in first for c in "=\\/:."):
        return True
    if bare in {"powershell", "pwsh"}:
        return _verb_noun(first)
    if bare == "reg":
        return first.lower() in {"add", "compare", "copy", "delete", "export", "import",
                                 "load", "query", "restore", "save", "unload", "flags"}
    if bare == "wmic":
        return first.lower() in {"process", "service", "os", "computersystem", "useraccount", "logicaldisk"}
    return False


def _rooted(token: str) -> bool:
    """A path to a binary: a drive, a %VARIABLE%, a root, or ./ ../ ~/. Never a URL."""
    if not token or "://" in token:
        return False
    if token[0] in "\\/":
        return True
    if token[0] == "%" and "%" in token[1:]:
        return True
    if len(token) > 2 and token[1] == ":" and token[0].isalpha() and token[2] in "\\/":
        return True
    return token.startswith(("./", ".\\", "../", "..\\", "~/", "~\\"))


def _path_start(line: str, start: int, end: int, floor: int) -> tuple[int, int]:
    """(value start, name end) of a command's path, or (start, end) without one.

    A path is written without spaces before the name, or quoted with spaces
    ("C:\\Program Files\\x\\cmd.exe"). It reads back no further than `floor`, the
    end of the previous command name, so a line of names costs one pass.
    """
    if start == 0 or line[start - 1] not in "\\/":
        return start, end
    quote = line.rfind('"', floor, start)
    if (quote != -1 and line[end:end + 1] == '"' and _rooted(line[quote + 1:start])
            and line[end + 1:end + 2] in {"", " ", "\t"}):
        return quote, end + 1
    p = start
    while p > floor and line[p - 1] in _PATH_CHARS:
        p -= 1
    return (p, end) if _rooted(line[p:start]) else (start, end)


def _continues(line: str, outer: str, marker: str | None, line_no: int, lines: list[str]) -> bool:
    """Whether the next physical line continues this one: an explicit marker, then an option."""
    if not marker or outer == marker or not line.endswith(marker) or line_no + 1 >= len(lines):
        return False
    trailing = len(line) - len(line.rstrip(marker))
    return trailing % 2 == 1 and _starts_option(lines[line_no + 1])


def _settle(candidate: str, boundary: str, arg_start: int, outer: str, bare: str,
            marker: str | None, prose: bool) -> str | None:
    """The reading of a candidate: "" when it holds no argument, None when its end is
    uncertain, else the candidate itself, without the full stop that closes a verb's sentence."""
    if (prose and not outer and boundary == "end" and candidate.endswith(".")
            and len(candidate) - 1 > arg_start and candidate[-2:-1] not in {" ", "\t"}):
        # "ran cmd /c whoami." is "cmd /c whoami": a full stop glued to the last token
        # closes the sentence. "cmd /c dir ." keeps it: an argument, so ambiguous.
        candidate = candidate[:-1].rstrip(" \t")
    if not _has_argument(candidate[arg_start:].lstrip(" \t"), bare):
        return ""
    if boundary in {"open", "prose", "operator", "connector"}:
        return None
    if not outer and boundary == "end" and marker and (len(candidate) - len(candidate.rstrip(marker))) % 2:
        return None
    if not outer and candidate[-1:] in ".!?" and boundary != "sentence":
        return None
    return candidate


def _command_value(line: str, start: int, after: int, outer: str, bare: str,
                   lines: list[str], line_no: int, counts: Counter[str], *,
                   prose: bool = False) -> tuple[str | None, int, int]:
    """Value, last physical line used, and its exclusive end (relative to that line).

    An empty string is no candidate; None is a candidate with an ambiguous boundary.
    """
    marker = _CONTINUATION.get(bare)
    escape = "^" if bare == "cmd" else "`" if bare in {"powershell", "pwsh"} else "\\"
    # The first argument alone decides whether there is one: a name followed by
    # prose costs its own token, not a scan of the rest of the line (#974 review).
    head, _ = _arguments(line, after, outer, escape, prose, first_only=True)
    if head < len(line) and not _has_argument(line[after:head].lstrip(" \t"), bare):
        return "", line_no, after
    if not _continues(line, outer, marker, line_no, lines):
        # One physical line: read in place, nothing copied.
        stop, boundary = _arguments(line, after, outer, escape, prose)
        value = _settle(line[start:stop].rstrip(" \t"), boundary, after - start, outer, bare, marker, prose)
        if value is None:
            return None, line_no, len(line)
        if value == "":
            return "", line_no, after
        return value, line_no, start + len(value)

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
    stop, boundary = _arguments(joined, after - start, outer, escape, prose)
    value = _settle(joined[:stop].rstrip(" \t"), boundary, after - start, outer, bare, marker, prose)
    if value is None:
        return None, line_no, len(line)
    if value == "":
        return "", line_no, 0
    end = len(value) - sum(map(len, parts[:-1]))
    if end < 0:
        return None, line_no, len(line)
    return value, line_no, end


def _lines(text: str) -> tuple[list[str], list[int]]:
    lines, starts = [], []
    start = 0
    for match in _PHYSICAL_LINE.finditer(text):
        raw = match[0]
        line = raw.rstrip("\r\n")
        # A no-break space that ends a line is layout: glued to the value, it had it refused.
        lines.append(line.rstrip("\u00a0 \t") if line.endswith("\u00a0") else line)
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


def _table_rule(line: str) -> bool:
    """Whether a line is the |---|:---:| rule under the header of a Markdown table. Read without a regex."""
    cells = line.strip(" \t").removeprefix("|").removesuffix("|").split("|")
    dashes = [cell.strip(" \t").removeprefix(":").removesuffix(":") for cell in cells]
    return all(len(cell) >= 3 and not cell.strip("-") for cell in dashes)


def _table_headers(lines: list[str]) -> dict[int, str]:
    """The header of each table row: the line above the |---|---| rule, for the rows right under it."""
    headers: dict[int, str] = {}
    header = ""
    for i, line in enumerate(lines):
        if "|" not in line:
            header = ""
        elif len(line) <= MAX_ROW_CHARS and _table_rule(line):
            above = lines[i - 1] if i else ""
            header = above.strip(" \t") if "|" in above and len(above) <= MAX_ROW_CHARS else ""
        elif header:
            headers[i] = header
    return headers


def extract_host_artifacts(text: str) -> tuple[list[RawEntity], dict[str, int]]:
    """Return unique literal values with exact source spans, plus refusal counts.

    `text` is the report Stage 2 reads, already refanged by run_document: each
    span is an offset into that text. Scan once per report. No normalization or
    interpretation of arguments; only explicit, unescaped continuation markers are removed.
    The sentence of a value in a table is its row, under the header of that table (#974).
    """
    counts: Counter[str] = Counter()
    entities: dict[tuple[EntityType, str], RawEntity] = {}
    kept = 0

    def emit(kind: EntityType, value: str, start: int, end: int, lo: int, hi: int, header: str = "") -> None:
        nonlocal kept
        if len(value) > MAX_VALUE_CHARS:
            counts["host_artifact_value_cap"] += 1
        elif not value or not value.strip() or unsafe_value(value):
            counts["host_artifact_invalid_value"] += 1
        elif kept >= MAX_MENTIONS:
            counts["host_artifact_report_cap"] += 1
        else:
            row = text[lo:hi].strip(" \t") if header and hi - lo <= MAX_ROW_CHARS else ""
            sentence = "\n".join(filter(None, (header, row or _sentence(text, lo, hi, start, end))))
            key = kind, value
            if key not in entities:
                entities[key] = RawEntity(entity_type=kind, value=value, context=sentence)
            entities[key].mentions.append(Mention(start=start, end=end, sentence=sentence))
            kept += 1

    lines, starts = _lines(text)
    headers = _table_headers(lines)
    through_line = -1
    mutex_list = False
    for i, line in enumerate(lines):
        line_end = starts[i] + len(line)
        bullet = _after_marker(line, "-*+") if mutex_list else None
        read_item = False
        for value, start, end in _mutex_values(line, counts, list_start=bullet):
            emit(EntityType.MUTEX, value, starts[i] + start, starts[i] + end, starts[i], line_end,
                 headers.get(i, ""))
            read_item = True
        label = line.strip(" \t")
        list_header = label.endswith(":") and label[:-1].rstrip(" \t").lower() in _MUTEX_WORDS
        mutex_list = bool(bullet and read_item) or list_header

        if i <= through_line:
            continue
        marked = _after_marker(line, "-*+>$")
        prefix_end = _skip_space(line, 0) if marked is None else marked
        trimmed = len(line.rstrip(" \t"))   # once per line: rstrip copies a long line that ends in blanks
        passed = 0
        previous = 0
        for match in _COMMAND.finditer(line):
            name_start, name_stop = match.span()
            floor, previous = previous, name_stop
            start, end = _path_start(line, name_start, name_stop, floor)
            if start < passed:
                continue
            before = line[start - 1:start] if start else ""
            if _word(before) or (start == name_start and before in {".", "-", "/", "\\"}):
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
            next_continues = i + 1 < len(lines) and _CONTINUES_LINE.match(lines[i + 1].lstrip(" \t")) is not None
            if _skip_space(line, end) == len(line) and next_option:
                counts["host_artifact_ambiguous"] += 1
                continue
            command, last, stop = _command_value(line, start, end, outer, bare, lines, i, counts,
                                                 prose=invoked and not outer)
            passed = stop + bool(outer) if last == i else len(line)
            through_line = last
            if command is None:
                counts["host_artifact_ambiguous"] += 1
            elif command:
                # An indented next line starting with another option might
                # continue this command, but there is no explicit marker. A next
                # line that only a continuation can start cuts the layout: uncertain.
                if last == i and stop == trimmed and (next_option or next_continues):
                    counts["host_artifact_ambiguous"] += 1
                    continue
                lo, hi = starts[i] + start, starts[last] + stop
                emit(EntityType.COMMAND_LINE, command, lo, hi, starts[i], starts[last] + len(lines[last]),
                     headers.get(i, ""))
    return list(entities.values()), dict(counts)
