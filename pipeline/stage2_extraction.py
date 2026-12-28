"""Stage 2: deterministic extraction with regular expressions and, when it loads, spaCy.

extract_entities() refangs the text (refang()) and returns, as RawEntity values,
the hashes, the network indicators (IP addresses, domains, URLs, emails), the
CVE identifiers, the ATT&CK technique IDs, MAC addresses, AS numbers, file paths,
bare file names and registry keys.  The spaCy named entities are added when the
model is installed and SKIP_HEAVY_MODELS is off.  RegexExtractionStage wraps the
function for the stage registry.  Patterns are compiled through
pipeline.regex_safety.
"""

import ipaddress
import json
import re
import sys
from array import array
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlsplit

from models.schemas import EntityType, RawEntity
from pipeline import ioc_role, ner_precision
from pipeline.attack_ids import resolve
from pipeline.cve_ids import possible_year
from pipeline.env_flags import env_bool, env_bounded_int
from pipeline.partial_reads import PartialRead, partial_read
from pipeline.regex_safety import PY_DIGIT, continues_a_word, glued_to_a_word
from pipeline.regex_safety import PY_WHITESPACE as _WS
from pipeline.regex_safety import compile_pattern as _compile_pattern
from pipeline.url_case import cased_tail, writes_tail

_SKIP_HEAVY = env_bool("SKIP_HEAVY_MODELS")

# spaCy reads at most this many characters of the text one extract_entities()
# call is given (#940, ADR-0110): the bound is a cost choice, and when it cuts
# the stage report says how much of the document was read (ner_partial_read()).
# A value out of its range is the default, with a warning.
_SPACY_MAX_TEXT_CHARS = env_bounded_int("SPACY_MAX_TEXT_CHARS", default=100_000)

# What the last _extract_ner_entities() call read under that cap: a PartialRead
# when the cap cut, None when it did not.  Per call, like _discards.
_ner_read: ContextVar[PartialRead | None] = ContextVar("stage2_ner_read", default=None)


def ner_partial_read() -> PartialRead | None:
    """The spaCy character cap's cut of the last extract_entities() call, or None."""
    return _ner_read.get()

from api.logging_config import get_logger  # noqa: E402

logger = get_logger(__name__)

try:
    import spacy as _spacy_module
except ImportError:
    _spacy_module = None  # type: ignore[assignment]

# RE2 reads `\d`, `\w` and `\b` as ASCII, `re` (no re2) as Unicode (ADR-0049,
# 2026-10-18).  An IoC is ASCII: the patterns below say [0-9], and those that
# say `\b` pass re.ASCII so that `re` cuts the same words RE2 does -- "T1059"
# glued to Chinese text is found by both.  Where a letter glued to the match
# means it was cut out of a longer word ("o@evil.com" out of "joão@evil.com"),
# the caller drops it with regex_safety.glued_to_a_word.

# Regex to detect bare version numbers (e.g. "0.1.16", "1.167.71") that SpaCy
# sometimes tags as PRODUCT or even ORG and would otherwise pollute entity lists.
# fullmatch() is used so no anchors are needed in the pattern.  Digits of any
# script (PY_DIGIT, Python's `\d`): a number is not a name, and the
# `value.isdigit()` test beside it reads them all too.
_VERSION_PATTERN = _compile_pattern(rf"[{PY_DIGIT}]+[.{PY_DIGIT}\-]*[{PY_DIGIT}]")

# Common tokens that SpaCy labels as PRODUCT but are clearly not malware families.
# Kept intentionally conservative — only entries we're very confident about.
_NER_PRODUCT_BLOCKLIST = frozenset({
    # Generic tech acronyms
    "api", "sdk", "ide", "cli", "ui", "ux", "css", "html", "json", "xml", "yaml",
    "rest", "rpc", "grpc", "graphql", "http", "https", "tcp", "udp", "dns",
    "ssl", "tls", "oauth", "jwt", "ldap", "saml", "sso", "mfa", "2fa",
    # Languages / runtimes
    "python", "javascript", "typescript", "java", "golang", "go", "rust", "ruby",
    "node", "nodejs", "deno", "bun", "php",
    # Frameworks / libraries
    "react", "vue", "angular", "svelte", "next", "nuxt", "django", "flask",
    "fastapi", "spring", "express", "rails",
    # Platforms / infra
    "linux", "windows", "macos", "android", "ios", "ubuntu", "debian",
    "docker", "kubernetes", "terraform", "ansible", "active directory",
    # Registries / package managers
    "npm", "pypi", "pip", "cargo", "nuget", "maven",
    # Cloud / CDN
    "aws", "azure", "gcp", "cloudflare", "akamai",
    # CTI / STIX meta-terms
    "ioc", "ttp", "cve", "cpe", "stix", "taxii", "c2",
    # Misc words that slip through
    "package", "library", "module", "plugin", "extension", "script",
    "binary", "executable", "payload", "dropper",
})

try:
    import iocextract
    _IOCEXTRACT_AVAILABLE = True
except ImportError:
    _IOCEXTRACT_AVAILABLE = False

_nlp = None
_nlp_model_name: str | None = None
if _spacy_module is not None and not _SKIP_HEAVY:
    try:
        _nlp = _spacy_module.load("en_core_web_lg")
        _nlp_model_name = "en_core_web_lg"
    except OSError:
        try:
            _nlp = _spacy_module.load("en_core_web_sm")
            _nlp_model_name = "en_core_web_sm"
            logger.info("en_core_web_lg not installed, using en_core_web_sm")
        except OSError:
            _nlp = None

_nlp_status_logged = False


def _log_missing_models_once() -> None:
    """Warn once per process about a missing iocextract or spaCy model (not when skipped by choice)."""
    global _nlp_status_logged
    if _nlp_status_logged:
        return
    _nlp_status_logged = True
    if not _IOCEXTRACT_AVAILABLE:
        logger.warning("iocextract not installed: IPv6 addresses are not extracted")
    if _nlp is None and not _SKIP_HEAVY:
        logger.warning("spaCy model en_core_web_lg/en_core_web_sm not installed: named-entity recognition is off")


_log_missing_models_once()


def nlp_status() -> dict:
    """What Stage 2 loaded at import: the spaCy model name (None if none), whether
    spaCy was skipped by choice, and whether iocextract is installed."""
    return {
        "spacy_model": _nlp_model_name,
        "spacy_skipped": _SKIP_HEAVY,
        "iocextract": _IOCEXTRACT_AVAILABLE,
    }

# --- Patterns regex ---

# CVE IDs — tolerate the dash/hyphen variants and zero-width characters that
# "smart" typography (Word/PDF exports) and copy-paste often substitute for
# the literal hyphen between CVE / year / sequence number.
# Dashes: hyphen-minus, hyphen..horizontal bar (U+2010-2015), minus sign,
#         small/fullwidth hyphen-minus, soft hyphen.
_CVE_DASH = "\\-‐-―−﹣－­"
# Zero-width / invisible separators that can appear between CVE components.
_CVE_ZW = "​‌‍⁠﻿"
# The sequence number is 4 to 12 digits: CVE-2024-12345678 is an id, and a
# bound of 7 cut it to CVE-2024-1234567.  A longer run is glued digits, refused
# by _extract_cves rather than cut.
_CVE_PATTERN = _compile_pattern(
    rf"CVE[{_CVE_ZW}]*[{_CVE_DASH}][{_CVE_ZW}]*[0-9]{{4}}[{_CVE_ZW}]*[{_CVE_DASH}][{_CVE_ZW}]*[0-9]{{4,12}}",
    re.IGNORECASE,
)
_CVE_ZW_PATTERN = _compile_pattern(f"[{_CVE_ZW}]")
_CVE_DASH_PATTERN = _compile_pattern(f"[{_CVE_DASH}]")

# MITRE ATT&CK IDs — technique (T####[.###]) and tactic (TA####).  Any case:
# _extract_mitre_ttps keeps one written in lower case only when the bundled
# ATT&CK index holds it.
_MITRE_TTP_PATTERN = _compile_pattern(r"\bTA?[0-9]{4}(?:\.[0-9]{3})?\b", re.ASCII | re.IGNORECASE)

# Hash-block pattern — a run of hex fragments separated only by whitespace or
# line breaks.  A plain contiguous-hex pattern can't read IOC tables, which wrap
# a single MD5/SHA1/SHA256 across 1, 2 or 3 lines inside a narrow cell, e.g.
#     2ab684d93c1553fad87041b4de
#     a97188a97e78589deee2a7bacf
#     f905564f3a35
# so we capture the whole block and let _extract_hashes_regex decide whether the
# fragments are one wrapped hash or several stacked ones.  The surrounding
# non-hex text ("File Hash", filenames, descriptions) separates one table row
# from the next.  (?<![...]) / (?![...]) keep us from slicing hex out of a
# longer token.
#
# RE2 has no lookaround (ADR-0049), so the blocks are built from tokens: an
# ASCII alphanumeric run, found by RE2, is a hash fragment when it is all hex
# and 2+ long, and fragments separated by whitespace alone form one block.
# This is what `(?<![0-9a-zA-Z])[0-9a-fA-F]{2,}(?:\s+[0-9a-fA-F]{2,})*
# (?![0-9a-zA-Z])` matched under `re`: its guards made every fragment a whole
# run, since a shorter one would leave a hex character next to it.
_ALNUM_RUN_PATTERN = _compile_pattern(r"[0-9A-Za-z]+")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _hash_blocks(text: str) -> Iterator[tuple[int, str]]:
    """(start, block) for each run of hex fragments, in order."""
    start = end = -1
    for m in _ALNUM_RUN_PATTERN.finditer(text):
        token_start, token_end = m.span()
        if token_end - token_start >= 2 and _HEX_CHARS.issuperset(m.group()):
            if start >= 0 and text[end:token_start].isspace():
                end = token_end           # same block: whitespace alone between
                continue
            if start >= 0:
                yield start, text[start:end]
            start, end = token_start, token_end
        elif start >= 0:
            yield start, text[start:end]
            start = -1
    if start >= 0:
        yield start, text[start:end]

# The leading (?<![\d.]) and trailing (?!\d|\.\d) guards stop the pattern from
# slicing four octets out of a longer dotted-number run.  Without them
# "192.168.1.1.5" (a 5-part build/sequence string) yielded a bogus IoC
# "192.168.1.1".  The trailing guard refuses a fifth octet, not a full stop:
# until 2026-10 it was (?![\d.]), which dropped every address that ends a
# sentence ("…beacons to 141.138.157.240."); 5 C2 addresses in AnnoCTR.
#
# RE2 has no lookaround (ADR-0049): the pattern is the four octets, and
# _ipv4_matches drops the matches the guards refuse.  Nothing else is lost: a
# shorter last octet would be followed by a digit too, and no match can start
# inside a refused one, where every character follows a digit or a dot.  One
# finditer pass: google-re2 encodes the whole text at each call, so a search
# restarted after each refusal is quadratic on an IoC appendix.  The octets
# are [0-9] under both engines (an address is ASCII; `\d` let `re` ship
# "８.８.８.８"); the guards read any digit (str.isdecimal()), so a digit of
# another script glued to an address still refuses it.
_IPV4_PATTERN = _compile_pattern(
    r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
)
# An address with its prefix length, "203.0.113.0/24" (#972): a range, one observable.
# The same guards as _ipv4_matches, applied in _extract_network_iocs; the prefix
# is 0 to 32 and no digit or letter follows it (checked there, RE2 having no lookahead).
_IPV4_CIDR_PATTERN = _compile_pattern(
    r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
    r"/(?:3[0-2]|[12][0-9]|[0-9])"
)
# A run of IPv6 characters, then "/" and a number, "2001:db8:42::/48" (#1385).
# Loose on purpose: _ipv6_ranges checks the address, the prefix and the
# characters around it.  An address has at most 45 characters.
_IPV6_CIDR_PATTERN = _compile_pattern(r"[0-9A-Fa-f:.]{2,45}/[0-9]{1,5}")
# How an address in use begins: global unicast (2000::/3), unique local (fc00::/7),
# link-local and multicast (fe.., ff..), or the NAT64 prefix.  It tells "2001:db8::"
# from the end of a clock time ("10:30::") and from a label ("bad:2001:db8::").
_IPV6_START = _compile_pattern(r"(?:[23][0-9A-Fa-f]{3}|[Ff][C-Fc-f][0-9A-Fa-f]{2}|64:[Ff][Ff]9[Bb]):")


def _is_canonical_ipv4(value: str) -> bool:
    """True for a canonical IPv4 literal.  The pattern above still matches leading-zero
    octets ("010.20.30.40", "192.168.001.1"); ipaddress refuses them — inet_aton reads
    "010" as octal 8 — so they are not an address a bundle can carry (#1226)."""
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def _is_canonical_ipv4_range(value: str) -> bool:
    """The same check for an address with its prefix length, "203.0.113.0/24" (#972, #1226)."""
    try:
        return isinstance(ipaddress.ip_network(value, strict=False), ipaddress.IPv4Network)
    except ValueError:
        return False


def _ipv6_ranges(text: str) -> tuple[list[str], str]:
    """The IPv6 ranges `text` writes, and `text` with each blanked out (#1385), so
    that no later pass makes a host of the same mention.

    A range is kept as written, host bits included ("2001:db8:42::5/48"), as an
    IPv4 one is: turning it into its network would say more than the report does.
    A number over 128, or with a leading zero, is no prefix: it is recorded (`invalid_prefix_length`) and
    the text is left alone, so an address before it is still read as an address."""
    ranges: list[str] = []
    kept: list[str] = []
    pos = 0
    for m in _IPV6_CIDR_PATTERN.finditer(text):
        start, end = m.span()
        before, after = text[start - 1:start], text[end:end + 2]
        # After "/": the path of a URL.
        if (before in ("/", "_", "%", "-") or after[:1].isalnum() or after[:1] in ("/", "_")
                or (after[:1] in (".", ":") and after[1:].isalnum())):
            continue
        address, prefix = m.group().split("/")
        # A sentence's dots or a label's colon before the address ("range :2001:db8::/32").
        lead = len(address) - len(address.lstrip("." if address.startswith("::") else ".:"))
        # A label glued to it: the run holds the end of "range:", or all of "bad:".
        head, _, rest = address[lead:].partition(":")
        if ((before.isalnum() and not lead) or (head.isalpha() and not _IPV6_START.match(address[lead:]))) \
                and _IPV6_START.match(rest):
            lead += len(head) + 1
        elif before.isalnum() and not lead:
            continue
        address, start = address[lead:], start + lead
        if not _is_ipv6_network_address(address):
            continue
        if int(prefix) > 128 or prefix != str(int(prefix)):
            _discard("invalid_prefix_length", f"{address}/{prefix}")
            continue
        ranges.append(f"{address}/{prefix}")
        kept += [text[pos:start], " " * (end - start)]
        pos = end
    return ranges, "".join(kept) + text[pos:] if kept else text


def _is_ipv6_network_address(address: str) -> bool:
    """An address a prefix can follow: one worth reporting on its own, one of two
    groups that ends in "::", which is how a network is written ("2001:db8::"),
    "::" itself, or one that holds an IPv4 address ("::ffff:203.0.113.0")."""
    if address != "::" and "." not in address and not (address.endswith("::") and _IPV6_START.match(address)):
        return _ipv6_literal(address) is not None
    try:
        ipaddress.IPv6Address(address)
    except ValueError:
        return False
    return True


def _ipv4_matches(text: str) -> Iterator[str]:
    for m in _IPV4_PATTERN.finditer(text):
        start, end = m.span()
        before, after = text[start - 1:start], text[end:end + 2]
        if (before.isdecimal() or before == "."
                or after[:1].isdecimal() or (after[:1] == "." and after[1:].isdecimal())):
            continue
        # "Log4j version 2.17.1.0" is a version, not an address; a port after it
        # ("2.17.1.0:443") still makes it one (#973).
        if _names_a_version(text, start) and not (text[end:end + 1] == ":" and text[end + 1:end + 2].isdecimal()):
            _discard("version_number", m.group())
            continue
        if not _is_canonical_ipv4(m.group()):
            _discard("leading_zero_octet", m.group())
            continue
        yield m.group()


# A version word that names the number before an address: "version 2.17.1.0",
# "v2.17.1.0", "rev. 1.2.3.4" (#973).  Only the 20 characters before the address
# are read, and a line break ends the phrase.
_VERSION_WORDS = ("version", "ver", "rev")
_VERSION_WINDOW = 20


def _names_a_version(text: str, start: int) -> bool:
    """Does the text just before `start` end with a version word, blanks and one full stop aside?"""
    if text[start - 1:start] in ("v", "V") and not text[start - 2:start - 1].isalnum():
        return True
    window_start = max(0, start - _VERSION_WINDOW)
    before = text[window_start:start].rstrip(" \t")
    # "Version: 2.17.1.0", "ver. 1.2.3.4": one colon or one full stop after the word.
    if before.endswith((".", ":")):
        before = before[:-1].rstrip(" \t")
    for word in _VERSION_WORDS:
        if before[-len(word):].lower() == word:
            begin = window_start + len(before) - len(word)
            # The word is whole: "over 1.2.3.4" is not "ver".
            if begin == 0 or not text[begin - 1].isalnum():
                return True
    return False


# What the regex pass refuses during one extract_entities() call (#973): reason ->
# {"count": n, "examples": up to _DISCARD_EXAMPLES values}.  extract_entities() starts
# it empty; nothing is recorded outside a call.
_discards: ContextVar[dict[str, dict[str, Any]] | None] = ContextVar("stage2_discards", default=None)
_DISCARD_EXAMPLES = 5


def _discard(reason: str, value: str) -> None:
    """Records one value the regex pass refused, and why, for the call in progress."""
    record = _discards.get()
    if record is None:
        return
    entry = record.setdefault(reason, {"count": 0, "examples": []})
    entry["count"] += 1
    if len(entry["examples"]) < _DISCARD_EXAMPLES and value not in entry["examples"]:
        entry["examples"].append(value)


def discarded_counts() -> dict[str, int]:
    """How many values the last extract_entities() call refused, per reason."""
    record = _discards.get() or {}
    return {reason: entry["count"] for reason, entry in record.items()}


def discarded_iocs() -> dict[str, list[str]]:
    """Up to five values the last extract_entities() call refused, per reason."""
    record = _discards.get() or {}
    return {reason: list(entry["examples"]) for reason, entry in record.items()}


# Technology names shaped like a domain or a file name ("ASP.NET", "Node.js").  Such
# a value is not reported, unless the text wrote it defanged ("asp[.]net"): then
# it is an indicator.  deno.land is not listed: it is the live host of Deno's
# module registry.
_TECH_NAMES = frozenset({
    "asp.net", "vb.net", "ado.net", "node.js", "vue.js", "next.js", "nuxt.js", "react.js",
    "express.js", "three.js", "d3.js", "chart.js", "socket.io", "angular.js", "backbone.js",
    "ember.js",
})


def _written_defanged(source: "tuple[str, array[int]] | None", start: int, end: int, value: str) -> bool:
    """Was refanged[start:end] (`value`) written neutralised in the text, as "asp[.]net"?
    `source` is the text refang read and the offset in it of each refanged character
    (refang_with_offsets); None when the caller has no text, and nothing is defanged."""
    if source is None:
        return False
    original, offsets = source
    return original[offsets[start]:offsets[end - 1] + 1].lower() != value.lower()

# Bare filenames (no path) — only when the extension is executable / script /
# installer-like, so we capture malware artefacts (payload.exe, _fanout.sh,
# meshctrl.js) without flooding on prose like "report.pdf" or "figure.png".
# Defined here, before _DOMAIN_PATTERN below, so the domain matcher's TLD-
# exclusion list can be *derived* from it (ADR-0056) instead of hand-
# duplicating it — the two lists drifted apart in practice: .msi/.pl/.sys/
# .cmd/.app were in this list but missing from the domain exclusion, so bare
# filenames like "cert.pl" and "pagefile.sys" also matched _DOMAIN_PATTERN
# and produced a contradictory domain+file pair for the same string on a
# real report (measured 2026-09-20: 11 of 137 domain/file conflicts on a
# 12-report corpus).
#
# ".com" is deliberately NOT in this list, even though old-style DOS .com
# executables are a real (if rare) technique: a bare ".com" string with no
# path prefix is overwhelmingly a domain in CTI report text — measured on
# the same corpus, all 113 distinct bare ".com" strings that matched both
# patterns were domains (0 were malware filenames; that was 126 of the 137
# conflicts, by far the largest share). The ambiguity cannot be resolved by
# excluding ".com" from _DOMAIN_PATTERN instead, since .com is the single
# most common TLD in the world. A ".com" file mentioned WITH a path (e.g.
# "C:\Windows\Temp\update.com") is unaffected — _WIN_PATH_PATTERN below
# does not consult this list, so the path form is still caught.
_MALWARE_FILE_EXTS = (
    "exe|dll|sys|drv|scr|cpl|ocx|bin|elf|so|ko|"
    "ps1|psm1|psd1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|lnk|"
    "sh|bash|zsh|py|pyc|pyw|pl|rb|php|jar|war|apk|dmg|app|msi|iso|img|"
    # #972: office macro documents, droppers and archives, disk images.  Of these
    # only app and zip are TLDs; zip was already in _DOMAIN_EXTRA_NON_TLD_EXTS, so
    # the domain exclusion is unchanged by it.
    "docm|xlsm|dotm|pptm|dat|tmp|chm|xll|url|reg|inf|pif|zip|7z|rar|vhd|vhdx"
)
# The same extensions as a set: a path with a space in it is a file only when its
# extension is one of these (_extract_file_paths).
_KNOWN_FILE_EXTS = frozenset(_MALWARE_FILE_EXTS.split("|"))

# Extensions _DOMAIN_PATTERN must also reject that are not malware-adjacent
# (so don't belong in _MALWARE_FILE_EXTS itself) — common document/media/
# data/code file types a domain-shaped string could otherwise be mistaken
# for ("report.pdf" is not a domain).
_DOMAIN_EXTRA_NON_TLD_EXTS = (
    "ts", "go", "zip", "tar", "gz", "pdf", "docx?", "xlsx?", "png", "jpg",
    "gif", "svg", "css", "json", "xml", "yml", "yaml", "log", "txt", "md",
    "cfg", "ini", "conf",
)

# Domaines : structure générique (sous-domaines + TLD ≥ 2 chars)
# Exclut les extensions de fichiers courantes (.py, .js, .exe…) et les nombres purs.
# The exclusion set is built from _MALWARE_FILE_EXTS + the extras above,
# rather than hand-typed a second time, precisely so it cannot drift out of
# sync with _MALWARE_FILE_EXTS again the way it already had (see comment
# above _MALWARE_FILE_EXTS).
_DOMAIN_NON_TLD_EXTS = "|".join(sorted(
    set(_MALWARE_FILE_EXTS.split("|")) | set(_DOMAIN_EXTRA_NON_TLD_EXTS)
))
# Every TLD of more than 12 letters: the whole IANA list of them (IDNs aside: see
# _IDN_TLD), from data.iana.org/TLD/tlds-alpha-by-domain.txt version 2026110200.
# Listed rather than a wider bound, which would make "object.serialization" in code
# a domain.
_LONG_TLDS = ("americanexpress", "americanfamily", "international", "kerryproperties",
              "lifeinsurance", "sandvikcoromant", "travelersinsurance", "weatherchannel")
# An IDN TLD written as its A-label (IANA lists 151; xn--p1ai is .рф): "xn--", then
# letters and digits with at most the one hyphen punycode puts before its encoded
# part (xn--vermgensberatung-pwb).  A shape rather than a list: no word of prose or
# code takes it.  The two-letter branch is kept off "xn--": it stopped there, and
# test.xn--p1ai gave the domain "test.xn".  A TLD written in Unicode
# (test.vermögensberatung) is still not extracted, nor is any non-ASCII label.
_IDN_TLD = r"xn--[a-zA-Z0-9]{1,59}(?:-[a-zA-Z0-9]{1,58})?"
# Up to 30 labels: a bound of 5 cut a deeper name and kept a wrong one
# ("a.b.c.d.e.f.example.com" gave "b.c.d.e.f.example").  Not the 126 DNS
# allows: the cost grows with the bound at each start on a run of dots
# (tests/test_re2_fallbacks.py), and 126 took 1.01 s on CI against its 1 s
# budget.  _domain_accepted applies the 253-character cap of a DNS name.
_DOMAIN_PATTERN = _compile_pattern(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.){1,30}"
    # The two-letter lookahead is tried first: the extension alternation after it
    # costs about six times more, and runs at each of the up to 30 backtracking steps.
    r"(?=[a-zA-Z]{2})"
    rf"(?!(?:{_DOMAIN_NON_TLD_EXTS})\b)"
    rf"(?:{'|'.join(_LONG_TLDS)}|{_IDN_TLD}|(?!xn--)[a-zA-Z]{{2,12}})\b",
    re.IGNORECASE,
)
_DOMAIN_MAX_LENGTH = 253


def _domain_accepted(domain: str) -> bool:
    """Is this `_DOMAIN_PATTERN` match short enough to be a DNS name?"""
    return len(domain) <= _DOMAIN_MAX_LENGTH


# Suffixes the IANA root does not hold but malware resolves: Tor, Namecoin and
# EmerDNS.  Their other suffixes (.lib, .coin, .emc) read as file or code names.
_ALTERNATIVE_ROOT_TLDS = frozenset({"onion", "bit", "bazar"})


def _load_tlds() -> frozenset[str]:
    """The top-level domains of the embedded IANA list, and the alternative roots."""
    path = Path(__file__).parent / "data" / "iana_tlds.json"
    return frozenset(json.loads(path.read_text(encoding="utf-8"))["tlds"]) | _ALTERNATIVE_ROOT_TLDS


_TLDS = _load_tlds()


def _known_suffix(domain: str, source: "tuple[str, array[int]] | None", start: int, end: int) -> bool:
    """Can `domain` (refanged[start:end], lower case) be a DNS name by its last label (#1374)?
    "agent.pdb" and "net.webclient" have the shape of one.  A name the author wrote
    neutralised ("host[.]corp") is an indicator whatever its suffix."""
    return domain.rsplit(".", 1)[-1] in _TLDS or _written_defanged(source, start, end, domain)

# URLs complètes (http/https/ftp + domaine + chemin optionnel)
_URL_PATTERN = _compile_pattern(
    r"(?:https?|ftp)://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+",
    re.IGNORECASE,
)

# The path that can follow a domain written WITHOUT a scheme (#1006):
# "evil-c2[.]com/gate.php".  A "/" then URI path characters; whitespace ends the
# match, so prose after the path is never taken, and the caller strips the
# trailing punctuation a sentence leaves on it.  Plain RE2, no lookaround
# (ADR-0049).
_DOMAIN_PATH_PATTERN = _compile_pattern(
    r"/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]+"
)
# An optional port between the domain and the path (#1006): "evil-c2[.]com:8080/gate.php".
# 1 to 5 digits; the caller refuses a number above 65535, and a ":" followed by anything
# else is no port (the value is treated as before: the domain alone).
_DOMAIN_PORT_PATTERN = _compile_pattern(r":([0-9]{1,5})")
# Trailing characters a sentence leaves at the end of a path — the same set the
# URL pass above strips (a trailing "/", "?" or "#" is kept, as for a URL).
_PATH_TRAILING = "\".),;}\\'"

# Emails.  A letter glued to either end means the address goes on in it: RE2
# cut "o@evil.com" out of "joão@evil.com", another mailbox.
_EMAIL_PATTERN = _compile_pattern(
    r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b", re.ASCII
)

# The "user:pass@" of a URL, from its "://" to the last "@" before the authority
# ends: that "@" is not an email's (#917).  "/", "?" and "#" end the authority, so
# an address in a query ("?email=a@b.com") is still an email.
_URL_USERINFO_PATTERN = _compile_pattern(r"://[^/?#" + _WS + r"]*@")

# MAC addresses — colon or hyphen separated (00:1A:2B:3C:4D:5E / 00-1A-2B-3C-4D-5E)
# Cisco dot notation (001A.2B3C.4D5E) included as a second alternative.
_MAC_COLON_HYPHEN = _compile_pattern(
    r"\b(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}\b", re.ASCII
)
_MAC_CISCO = _compile_pattern(
    r"\b[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\b", re.ASCII
)

# ASN — "AS15169", "AS 15169", "ASN15169", "ASN 15169" (1–10 digits).
# Case-sensitive on purpose: matching the lowercase English word "as" (e.g.
# "as 2024 approached", "increased as 50 percent") generated a flood of bogus
# AS numbers.  ASNs are conventionally written uppercase, so requiring "AS"/"ASN"
# in caps removes the prose false positives while keeping every real format.
# `_WS`, not `\s`, here and below: RE2's `\s` is ASCII only, and "AS\xa015169"
# from an HTML page is a match under `re` (regex_safety.PY_WHITESPACE).  The
# caller drops a match glued to a word: RE2 read "ÚLTIMOS DÍAS 2024" as AS2024.
_ASN_PATTERN = _compile_pattern(
    r"\bAS(?:N[" + _WS + r"]*|[" + _WS + r"]*)([0-9]{1,10})\b", re.ASCII)

# Windows file paths — a drive letter, a UNC share or an environment variable
# ("%APPDATA%\", "$env:TEMP\") at the root, at least one path component, and a
# file extension.  A directory may hold single spaces between its words
# ("Program Files\"); a blank run or a sentence's full stop still ends the path.
# The filename has no space, and a path with a space in it is kept only when its
# extension is a known one (_KNOWN_FILE_EXTS, checked in _extract_file_paths): "C:\Program
# Files\Acme is the folder." is prose.  Plain RE2, no lookaround (ADR-0049).
# Examples: C:\Windows\System32\cmd.exe  \\server\share\payload.dll
#           C:\Program Files\Acme\update.exe  %APPDATA%\Microsoft\svc.exe
# The caller drops a path whose extension runs on into a word: RE2 gave
# "C:\x\relatório.comunica" for "...relatório.comunicação".
# No IGNORECASE: its letters are [A-Za-z] already, and it added only the Kelvin
# sign and the long s (and, under `re`, the Turkish dotted and dotless i).
_WIN_PATH_PATTERN = _compile_pattern(
    r"(?:[A-Za-z]:\\|\\\\[^\\" + _WS + r"]+\\[^\\" + _WS + r"]+\\"   # drive root or UNC root
    r"|%[A-Za-z0-9_]+%\\|\$[Ee][Nn][Vv]:[A-Za-z0-9_]+\\)"            # or an environment variable
    # Up to 24 directories, each a token with no blank, or 2 to 5 words joined by one
    # space with no dot nor comma ("Program Files", "%GPO ID%"): a sentence's ". "
    # or ", " ends the path, and the bounds keep `re` linear on hostile text.
    r"(?:(?:[^\\" + _WS + r"\n\r\t<>:\"|?*\x00-\x1F]+"
    r"|[A-Za-z0-9_()&'+%\-]+(?: [A-Za-z0-9_()&'+%\-]+){1,4})\\){0,24}"
    r"[^\\" + _WS + r"\n\r\t<>:\"|?*\x00-\x1F]+\.(?:[A-Za-z]{2,10}|7z)\b",  # filename.ext (no spaces)
    re.ASCII,
)

# Bare filenames (no path) — _MALWARE_FILE_EXTS is defined earlier (next to
# _DOMAIN_PATTERN, which derives its own exclusion list from it — see the
# comment there). The lookbehind skips filenames that are already part of a
# captured path (preceded by "/" or "\") so we don't double-extract them.
# A name may be in any script ("Матеріали_конференції_pdf.exe", #1376).  The
# lookarounds keep this pattern on `re`, whose `\w` is Unicode: RE2's is ASCII.
_BARE_FILENAME_PATTERN = _compile_pattern(
    r"(?<![\w./\\-])"                          # not mid-word and not inside a path
    r"(\w[\w.-]*\.(?:" + _MALWARE_FILE_EXTS + r"))"
    r"(?![\w-])",                              # full extension, nothing trailing
    re.IGNORECASE,
)

# A filename with spaces in it (#1376) is read only where the text marks both its
# ends: quotes, Markdown code, parentheses, or a table cell.  No `\w` and no
# lookaround, so RE2 and `re` read it alike.  What the content must be is checked by
# _spaced_filename.
_QUOTES = "\"“”„«»`'‘’"
_BOUNDED_FILENAME_PATTERN = _compile_pattern(
    r"([" + _QUOTES + r"(|])([^" + _QUOTES + r"()|<>:/\\?*\r\n]{1,120}\.(?:" + _MALWARE_FILE_EXTS + r"))"
    r"[ *]{0,4}[" + _QUOTES + r")|]",
    re.IGNORECASE,
)
_SPACED_FILENAME_MAX_WORDS = 10
# The headings, of a row or of a column, whose cells are file names.
_FILENAME_HEADINGS = frozenset(("file name", "filename", "file", "name", "file names", "filenames"))
_CELL_FILENAME_PATTERN = _compile_pattern(
    r"^[^" + _QUOTES + r"()|<>:/\\?*\r\n]{1,120}\.(?:" + _MALWARE_FILE_EXTS + r")$", re.IGNORECASE)
# Words of a command or of a sentence: between quotes, "run the file update.exe" and
# "wscript doc.vbs" are not one filename.
_NOT_IN_A_FILENAME = frozenset((
    "a an the this that is was are were via using run runs running ran execute executes executed start starts "
    "detects creates writes deletes installs contains "
    "launch launches open opens drop drops dropped download downloads downloaded load loads call calls "
    "named called file files python python3 powershell pwsh cmd wscript cscript rundll32 regsvr32 mshta msiexec "
    "bash sh sudo java node perl ruby php start-process iex curl wget chmod"
).split())
# Nouns that say what the next name is: "the Winnti Dropper Install.exe" names Install.exe.
_FILENAME_LABELS = frozenset((
    "name filename file archive attachment document dropper downloader loader payload script binary executable "
    "installer library driver malware trojan backdoor implant sample process module dll exe zip rar "
    "md5 sha1 sha256 sha512"
).split())
# What may stand before the first word of a sentence, a cell or a list item.
_SEGMENT_START = frozenset(".!?:;\"“”„«»`'‘’([{|*•→>-–—=")

# Unix / Linux file paths — must start with a recognised system root directory
# to avoid false positives on prose fragments.
# Examples: /tmp/backdoor.elf  /usr/bin/python3  /proc/self/exe
# Runs on `re` (tests/test_re2_fallbacks.py): a path refused for the word
# character before it can hold a valid one ("x/tmp/a./usr/bin"), which a filter
# after one RE2 pass cannot find, and restarting RE2 after each refusal is
# quadratic (google-re2 encodes the whole text at each call).
_UNIX_PATH_PATTERN = _compile_pattern(
    r"(?<!\w)"
    r"/(?:bin|boot|dev|etc|home|lib(?:64)?|opt|proc|root|run|sbin|srv|sys|tmp|usr|var)"
    r"(?:/[^\s\x00-\x1F<>\"'`|&;()\[\]{}\\]+)+",
)

# Windows registry keys — all standard hive abbreviations and full names.
# Examples: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
#           HKEY_CURRENT_USER\Software\Classes\...
# re.ASCII: "HKLM\..." glued to Chinese text is a key to RE2 and to `re` alike.
# It also keeps `re`'s IGNORECASE to ASCII, where RE2 still folds the Kelvin
# sign into "K" and the long s into "S": a hive so spelled is a key to RE2 only.
_REG_KEY_PATTERN = _compile_pattern(
    r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT"
    r"|HKEY_USERS|HKEY_CURRENT_CONFIG|HKLM|HKCU|HKCR|HKU|HKCC)"
    r"(?:\\[^\\\n\r\t<>:\"|\x00-\x1F]+)+",
    re.IGNORECASE | re.ASCII,
)
# A full stop and a blank: the end of a sentence after a key ("…\Run. It then").
_SENTENCE_STOP = _compile_pattern(r"\.[" + _WS + r"]")

# ---------------------------------------------------------------------------
# Defanging — normalise all common CTI analyst conventions back to live form.
#
# Combined into a single regex for O(1) matching passes over large documents.
# The blanks before a spaced "[.]" are bounded (`{1,16}`, not `+`): an
# unbounded leading `\s+` makes backtracking `re` (no re2) rescan a run of
# blanks from each of its positions — quadratic on report text.  No real
# defang puts 16 blanks before its dot; past that, `[.]` alone still refangs.
# The blanks are `_WS`, which a no-break space from an HTML page is.
# ---------------------------------------------------------------------------
_DEFANG_PATTERN = _compile_pattern(
    r"hxxps?(?:://|\[:]//|\[://\]|\[\.\]//)|h\[tt\]ps?(?:://|\[:]//|\[://\])|"
    r"https?\[s\]://|https?\[:]://|meow://|fxx?ps?(?:://|\[:]//)|"
    r"[" + _WS + r"]{1,16}\[\.\][" + _WS + r"]+|[" + _WS + r"]{1,16}\(\.\)[" + _WS + r"]+|"
    r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}|"
    r"\[:\]|\(:\)|"
    r"\[//\]|\[/\]|"
    r"\[@\]|\(@\)|\{@\}|\[at\]|\(at\)|\{at\}",
    re.IGNORECASE
)

# A dot defanged with one bracket — "www.destroy2013.]com", "107.150.112.]250",
# "evil[.com" — between two alphanumerics, so prose ("[.NET]", "(e.g.]") stays.
# 9 of AnnoCTR's 400 texts write their indicators this way; until 2026-10 none
# of those indicators was extracted.
# The two alphanumerics around it are checked by _half_bracket_repl (RE2 has no
# lookaround, ADR-0049).  A refused match hides no other: every match opens
# with "." or "[", and its neighbour inside a match is then "[" or "]".
_HALF_BRACKET_DOT = _compile_pattern(r"\.\]|\[\.")
_ASCII_ALNUM = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


def _half_bracket_repl(m: re.Match) -> str:
    text, (start, end) = m.string, m.span()
    if start and end < len(text) and text[start - 1] in _ASCII_ALNUM and text[end] in _ASCII_ALNUM:
        return "."
    return m.group()

# The spellings of "@" that a defanged dot can sit beside in an address.
_AT_SPELLINGS = ("@", "[@]", "(@)", "{@}", "[at]", "(at)", "{at}")


def _beside_at(match: re.Match) -> bool:
    """Is the match glued to an "@" on either side: "me@[.]evil", "me[.]@evil"?"""
    text, (start, end) = match.string, match.span()
    before = text[max(0, start - 4):start].lower()
    after = text[end:end + 4].lower()
    return (any(before.endswith(s) for s in _AT_SPELLINGS)
            or any(after.startswith(s) for s in _AT_SPELLINGS))


def _defang_repl(match: re.Match) -> str:
    m = match.group(0).lower()

    if m.startswith('meow'):
        return 'http://'
    if m.startswith('h') or m.startswith('f'):
        if m.startswith('f'):
            return 'ftp://'
        # Any http variation that contains 's' but is not explicitly HTTP
        if 's' in m and m != 'http[:]//' and m != 'hxxp://' and m != 'h[tt]p://':
            return 'https://'
        return 'http://'

    # Check '@' forms before '.'/'{' — "{@}" and "(@)" would otherwise be
    # mistaken for the dot-replacement branch below.
    if 'at' in m or '@' in m:
        return '@'
    if 'dot' in m or '.' in m or '{' in m:
        # Beside an "@" the dot is the address's own separator: "me@[.]evil[.]com"
        # is me@evil.com, not me@.evil.com.
        return '' if _beside_at(match) else '.'
    if '//' in m:
        return '//'
    if '/' in m:
        return '/'
    if ':' in m:
        return ':'
    return m

def refang(text: str) -> str:
    """
    Normalise defanged IoCs back to their live form.
    Handles all common CTI analyst conventions in a single fast regex pass.
    """
    if not text:
        return text
    return _HALF_BRACKET_DOT.sub(_half_bracket_repl, _DEFANG_PATTERN.sub(_defang_repl, text))


def _sub_with_offsets(pattern, repl, text: str, offsets: "array[int]") -> "tuple[str, array[int]]":
    """`pattern.sub(repl, text)`, carrying each character's offset in the
    original text; a replacement's characters all point at its match's start."""
    out: list[str] = []
    out_offsets = array("I")        # four bytes a character: a list of ints takes about nine times that
    pos = 0
    for m in pattern.finditer(text):
        start, end = m.span()
        out.append(text[pos:start])
        out_offsets.extend(offsets[pos:start])
        replacement = repl(m)
        out.append(replacement)
        out_offsets.extend(array("I", (offsets[start],)) * len(replacement))
        pos = end
    out.append(text[pos:])
    out_offsets.extend(offsets[pos:])
    return "".join(out), out_offsets


def refang_with_offsets(text: str) -> "tuple[str, array[int]]":
    """`refang(text)`, and for each of its characters the offset in `text` it
    came from.  For a caller that holds spans on the defanged text (an
    evaluation's annotations) and finds a quote in the refanged one, which is
    what the pipeline reads."""
    if not text:
        return text, array("I")
    once, offsets = _sub_with_offsets(_DEFANG_PATTERN, _defang_repl, text, array("I", range(len(text))))
    return _sub_with_offsets(_HALF_BRACKET_DOT, _half_bracket_repl, once, offsets)


def defangs_a_technology(written: str, text: str) -> bool:
    """Did the report write a technology's name defanged?  `text` is `written`
    refanged: it then holds that name more often than `written` does."""
    before, after = written.lower(), text.lower()
    return any(after.count(name) > before.count(name) for name in _TECH_NAMES)


def defangs_an_unknown_suffix(written: str, text: str) -> bool:
    """Did the report write a name whose suffix is no known TLD defanged, as
    "host[.]corp" (#1374)?  `text` is `written` refanged."""
    if written == text:
        return False
    before, after = (
        Counter(m.group().lower() for m in _DOMAIN_PATTERN.finditer(t)
                if m.group().lower().rsplit(".", 1)[-1] not in _TLDS)
        for t in (written, text))
    return any(count > before[name] for name, count in after.items())


def cite_defanged_names(text: str, source: "tuple[str, array[int]]", entities: list[RawEntity]) -> None:
    """#1392: an entity named like a technology ("asp[.]net") is proved by the
    places that wrote it defanged, not by the prose about the technology.

    `text` is the refanged report, `source` the report as written and the offset
    in it of each character of `text`.  Sets the entity's mentions and context."""
    named = [e for e in entities
             if e.entity_type in (EntityType.DOMAIN, EntityType.FILE) and e.value.lower() in _TECH_NAMES]
    if not named:
        return
    from pipeline.object_mentions import MentionIndex, spans_to_mentions

    index = MentionIndex(text)
    ctx = ioc_role.ReportContext(text)
    for e in named:
        spans = [(start, end) for start, end in index.spans(e.value, entity_type=e.entity_type.value)
                 if _written_defanged(source, start, end, e.value)]
        if spans:
            e.mentions, _dropped = spans_to_mentions(index, spans)
            e.context = ctx.mention_window(spans[0][0])


def extract_entities(text: str, *, host_artifacts: bool | None = None,
                     source: "tuple[str, array[int]] | None" = None) -> list[RawEntity]:
    """
    Extrait toutes les entités IoC du texte.

    `source`: for a text already refanged (a chunk of the report), the report as it
    was written and the offset in it of each character of `text`.  Without it, `text`
    is what the author wrote.

    Stratégie :
    - Refanging d'abord  → normalise hxxps, [.], etc.
    - Hashes             → regex fixe, toujours fiable
    - Réseau (IP/URL/…)  → regex ; IPv6 : iocextract, validé
    - CVE / TTP          → regex
    - NER                → spaCy pour malwares et acteurs
    """
    refused_by_reason: dict[str, dict[str, Any]] = {}
    _discards.set(refused_by_reason)   # this call's refusals only (#973)
    _ner_read.set(None)                # this call's partial read only (#940)
    refanged, offsets = refang_with_offsets(text)
    source = (text, offsets) if source is None else (source[0], array("I", map(source[1].__getitem__, offsets)))

    entities: list[RawEntity] = []
    entities.extend(_extract_hashes_regex(refanged))
    entities.extend(_extract_network_iocs(refanged, source))
    entities.extend(_extract_cves(refanged))
    entities.extend(_extract_mitre_ttps(refanged))
    entities.extend(_extract_mac_addresses(refanged))
    entities.extend(_extract_asns(refanged))
    entities.extend(_extract_file_paths(refanged))
    entities.extend(_extract_bare_filenames(refanged, source))
    entities.extend(_extract_registry_keys(refanged))

    if _nlp is not None:
        entities.extend(_extract_ner_entities(refanged))

    entities = _deduplicate(entities)
    from pipeline.host_artifacts import enabled, extract_host_artifacts

    if host_artifacts is None:
        host_artifacts = enabled()
    if host_artifacts:
        host_entities, refused = extract_host_artifacts(text)
        entities.extend(host_entities)
        for reason, count in refused.items():
            refused_by_reason[reason] = {"count": count, "examples": []}
    # After the host-artifact pass, so a command line or mutex the vision model
    # transcribed in a figure gets the figure source too (#958 item 4).
    _attach_mention_context(refanged, entities)
    return entities


def _attach_mention_context(text: str, entities: list[RawEntity]) -> None:
    """#958: the sentence a regex-extracted IoC is cited in travels with the
    entity as its `context` — the one column the job store keeps for every
    row, unlike `evidence_text` (TTP rows only, ADR-0028) — so Stage 4 can
    read the observable's role in the report's own words.  NER entities
    already carry their sentence.

    The values are indexed in ONE pass over the chunk (`index_values`), then
    each mention is a dict lookup — this stays linear on an appendix of
    thousands of IoCs (tests/test_stage2_performance.py)."""
    observables = [e for e in entities if e.entity_type in ioc_role.OBSERVABLE_IOC_TYPES]
    if not observables:
        return
    targets = {id(e) for e in observables if not e.context}
    ctx = ioc_role.ReportContext(text)
    ctx.index_values([e.value for e in observables])
    low = text.lower()
    for e in observables:
        positions = ctx.mention_positions(e.value)
        pos = positions[0] if positions else -1
        if pos < 0:
            # A hash the layout wrapped across lines is not a substring, and its
            # value is the joined hash: the line break is not in it.  The text
            # still holds the hash's first fragment, so a hash is also looked for
            # by its longest prefix (at least 8 characters) that the text holds.
            first = e.value.lower().split()[0] if e.value.lower().split() else ""
            tries = [first] if len(first) >= 8 else []
            if e.entity_type in _HASH_TYPE_BY_LEN.values():
                tries += [first[:size] for size in (32, 16, 8) if len(first) > size]
            for part in tries:
                pos = low.find(part)
                if pos >= 0 and not writes_tail(text[pos:pos + len(part)], cased_tail(e.value)):
                    pos = -1        # another URL, whose path differs by its case (#1421)
                if pos >= 0:
                    break
        # #958 item 4: every mention inside a figure block means the value was
        # transcribed by the vision model (Stage 1f) — it gets a distinct,
        # sub-auto-accept confidence and a visible source.  A mention in the
        # report's own text wins: the text read is the stronger one.  A value
        # the text does not hold as a substring (a wrapped hash) is located by
        # its first fragment above: when that fragment is inside a figure
        # block, the value was vision-read and is downgraded too.
        if positions:
            fig_ords = ctx.figure_ordinals(positions)
            figure_ord = fig_ords[0] if fig_ords and len(fig_ords) == len(positions) else None
        elif pos >= 0:
            fig = ctx.figure_at(pos)
            figure_ord = fig[0] if fig is not None else None
        else:
            figure_ord = None
        if figure_ord is not None:
            e.source = f"figure:{figure_ord}"
            e.confidence = min(e.confidence, ioc_role.FIGURE_OBSERVABLE_CONFIDENCE)
        if id(e) not in targets:
            continue    # its extractor already set the citing sentence
        if pos >= 0:
            e.context = ctx.mention_window(pos)


def attach_report_mention_context(report_text: str, entities: list[RawEntity]) -> None:
    """#1274: rebuild the mention/figure context of `entities` on the FULL
    report text.

    The per-chunk pass of `extract_entities` builds its `ReportContext` on the
    chunk alone: a figure block split at a chunk boundary has lost its opening
    sentinel in the later chunk, so an observable transcribed only there falls
    back to `source="ioc"`, confidence 1.0.  The orchestrator calls this once
    the chunks are merged — and on the document-level host artifacts, which
    `extract_entities` never sees — so those keep `source="figure:N"` /
    0.85 (#958 item 4)."""
    if not entities:
        return
    refanged, _offsets = refang_with_offsets(report_text)
    _attach_mention_context(refanged, entities)


_HASH_TYPE_BY_LEN = {128: EntityType.SHA512, 64: EntityType.SHA256, 40: EntityType.SHA1, 32: EntityType.MD5}

# Algorithm labels that precede a hash column/cell in an IOC table ("SHA-256",
# "Hash (md5)", "SHA 1"…).  Used only to break genuinely ambiguous blocks, where
# the fragments read equally well as one wrapped hash or as several stacked ones.
# "SHA1" and "MD5" must not be followed by a digit ("SHA-12", "md50"): checked
# in _labelled_hash_len, RE2 having no lookahead (ADR-0049).  A refused match
# hides no other: none can start inside one.
_HASH_LABEL_PATTERNS = (
    (128, _compile_pattern(r"sha[" + _WS + r"\-_]*512", re.IGNORECASE), False),
    (64, _compile_pattern(r"sha[" + _WS + r"\-_]*256", re.IGNORECASE), False),
    (40, _compile_pattern(r"sha[" + _WS + r"\-_]*1", re.IGNORECASE), True),
    (32, _compile_pattern(r"md[" + _WS + r"\-_]*5", re.IGNORECASE), True),
)
# How far back to look for that label — one or two table rows.
_HASH_LABEL_WINDOW = 200
# Words that may accompany a single hash algorithm in a section heading without
# Markdown "#" ("Sha256 Hashes", "SHA-256 Indicators", "File Hashes (MD5)").
_SECTION_HEADING_FILLERS = frozenset({
    "hash", "hashes", "ioc", "iocs", "indicator", "indicators", "file", "files",
    "list", "table", "appendix", "section", "value", "values", "digest", "digests",
    "checksum", "checksums", "fingerprint", "fingerprints", "observed", "malicious",
    "sample", "samples", "artifact", "artifacts", "of", "the", "and", "for", "by",
})
_TABLE_SEP_CELL = _compile_pattern(r":?-{3,}:?")
_MAX_SPLIT_HASH_LINE_GAP = 3
_WORD_RE = _compile_pattern(r"[A-Za-z0-9]+")


@dataclass(frozen=True)
class _HashLayout:
    """Line-level table and section context for disambiguating wrapped hashes (#1375)."""

    line_starts: list[int]
    line_table_id: list[int]
    line_table_col_labels: list[dict[int, int]]
    line_table_single_label: list[int | None]
    line_section_label: list[int | None]
    line_boundary_start: list[int]
    line_is_blank: list[bool]
    line_is_heading: list[bool]
    line_is_header_row: list[bool]
    line_is_sep: list[bool]

    def line_of(self, offset: int) -> int:
        idx = bisect_right(self.line_starts, offset) - 1
        return max(0, idx)


@dataclass(frozen=True)
class HashContext:
    """Document-wide hash context carried across chunks in Stage 2 (#1375)."""

    intact_hashes: frozenset[str]
    consumed_half_to_joined: dict[str, tuple[RawEntity, ...]]


_doc_hash_context: ContextVar[HashContext | None] = ContextVar("stage2_doc_hash_context", default=None)


def _line_hash_labels(segment: str) -> set[int]:
    """All hash algorithm lengths (32/40/64/128) named inside `segment`."""
    found: set[int] = set()
    for hash_len, pattern, no_digit_after in _HASH_LABEL_PATTERNS:
        for match in pattern.finditer(segment):
            if no_digit_after and segment[match.end():match.end() + 1].isdecimal():
                continue
            found.add(hash_len)
            break
    return found


def _has_long_hex_run(line: str, min_len: int = 16) -> bool:
    for m in _ALNUM_RUN_PATTERN.finditer(line):
        tok = m.group()
        if len(tok) >= min_len and _HEX_CHARS.issuperset(tok):
            return True
    return False


def _parse_pipe_cells(line: str) -> list[str] | None:
    """Cells of a pipe-delimited table row, or None for ordinary lines."""
    pipes = line.count("|")
    if pipes == 0:
        return None
    stripped = line.strip()
    if pipes == 1:
        left, right = stripped.split("|", 1)
        if not left.strip() or not right.strip():
            return None
        return [left.strip(), right.strip()]
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    return [cell.strip() for cell in stripped.split("|")]


def _table_sep_row(line: str) -> bool:
    """True for a Markdown table separator line (`| --- | --- |`)."""
    cells = _parse_pipe_cells(line)
    if not cells or len(cells) < 2:
        return False
    return all(bool(_TABLE_SEP_CELL.fullmatch(c)) for c in cells if c) and any(cells)


def _section_heading_hash_len(line: str) -> tuple[bool, int | None]:
    """Return `(is_heading, single_algo_len_or_None)` for a line (#1375)."""
    stripped = line.strip()
    if not stripped or "|" in stripped or _has_long_hex_run(stripped):
        return False, None
    title = ioc_role.heading_title(stripped)
    if title is not None:
        labels = _line_hash_labels(title)
        return True, next(iter(labels)) if len(labels) == 1 else None
    if len(stripped) > 80 or stripped.endswith((".", "?", "!", ",", ";")):
        return False, None
    words = stripped.split()
    if len(words) > 8:
        return False, None
    labels = _line_hash_labels(stripped)
    if len(labels) != 1:
        return False, None
    # Strip the algorithm label span(s) and verify every leftover word is a heading filler.
    cleaned = stripped
    for _, pattern, no_digit_after in _HASH_LABEL_PATTERNS:
        spans = [
            m.span()
            for m in pattern.finditer(cleaned)
            if not (no_digit_after and cleaned[m.end():m.end() + 1].isdecimal())
        ]
        for start, end in reversed(spans):
            cleaned = f"{cleaned[:start]} {cleaned[end:]}"
    leftovers = [w.lower() for w in _WORD_RE.findall(cleaned)]
    if all(w in _SECTION_HEADING_FILLERS for w in leftovers):
        return True, next(iter(labels))
    return False, None


def _scan_hash_layout(text: str) -> _HashLayout:
    """Single linear pass collecting table column headers and section hash labels."""
    lines = text.splitlines(keepends=True)
    n = len(lines)
    line_starts: list[int] = []
    line_table_id: list[int] = [0] * n
    line_table_col_labels: list[dict[int, int]] = [{}] * n
    line_table_single_label: list[int | None] = [None] * n
    line_section_label: list[int | None] = [None] * n
    line_boundary_start: list[int] = [0] * n
    line_is_blank: list[bool] = [False] * n
    line_is_heading: list[bool] = [False] * n
    line_is_header_row: list[bool] = [False] * n
    line_is_sep: list[bool] = [False] * n

    section_label: int | None = None
    table_id = 0
    active_col_labels: dict[int, int] = {}
    active_single_label: int | None = None
    active_ncols = 0
    last_boundary = 0
    non_table_prose_run = 0
    offset = 0

    for i, raw in enumerate(lines):
        line_starts.append(offset)
        line = raw.rstrip("\r\n")
        if not line.strip():
            line_is_blank[i] = True
            non_table_prose_run += 1
            if non_table_prose_run >= 2:
                table_id = 0
                active_col_labels = {}
                active_single_label = None
                active_ncols = 0
        else:
            is_heading, heading_len = _section_heading_hash_len(line)
            if is_heading:
                line_is_heading[i] = True
                section_label = heading_len
                table_id = 0
                active_col_labels = {}
                active_single_label = None
                active_ncols = 0
                last_boundary = offset
                non_table_prose_run = 0
            elif _table_sep_row(line):
                line_is_sep[i] = True
                non_table_prose_run = 0
            else:
                cells = _parse_pipe_cells(line)
                if cells is not None:
                    has_hex = _has_long_hex_run(line)
                    next_is_sep = i + 1 < n and _table_sep_row(lines[i + 1].rstrip("\r\n"))
                    col_labels: dict[int, int] = {}
                    if not has_hex:
                        for col_idx, cell in enumerate(cells):
                            lbls = _line_hash_labels(cell)
                            if len(lbls) == 1:
                                col_labels[col_idx] = next(iter(lbls))
                    if col_labels:
                        unique = set(col_labels.values())
                        table_id += 1
                        active_col_labels = col_labels
                        active_single_label = next(iter(unique)) if len(unique) == 1 else None
                        active_ncols = len(cells)
                        last_boundary = offset
                        line_is_header_row[i] = True
                    elif (
                        next_is_sep
                        and not has_hex
                        and (table_id == 0 or len(cells) != active_ncols or non_table_prose_run >= 2)
                    ):
                        # A new table header with no hash algorithm clears any prior table's labels.
                        table_id += 1
                        active_col_labels = {}
                        active_single_label = None
                        active_ncols = len(cells)
                        last_boundary = offset
                        line_is_header_row[i] = True
                    non_table_prose_run = 0
                elif _has_long_hex_run(line):
                    non_table_prose_run = 0
                else:
                    non_table_prose_run += 1
                    ends_sentence = line.strip().endswith((".", "?", "!"))
                    if non_table_prose_run >= 2 or (ends_sentence and len(line.split()) >= 8):
                        table_id = 0
                        active_col_labels = {}
                        active_single_label = None
                        active_ncols = 0

        line_table_id[i] = table_id
        line_table_col_labels[i] = active_col_labels
        line_table_single_label[i] = active_single_label
        line_section_label[i] = section_label
        line_boundary_start[i] = last_boundary
        offset += len(raw)

    return _HashLayout(
        line_starts=line_starts,
        line_table_id=line_table_id,
        line_table_col_labels=line_table_col_labels,
        line_table_single_label=line_table_single_label,
        line_section_label=line_section_label,
        line_boundary_start=line_boundary_start,
        line_is_blank=line_is_blank,
        line_is_heading=line_is_heading,
        line_is_header_row=line_is_header_row,
        line_is_sep=line_is_sep,
    )


def _cell_index_at(line: str, rel_offset: int) -> int | None:
    """Column index of `rel_offset` inside a pipe-delimited line, or None."""
    pipes = line.count("|")
    if pipes == 0:
        return None
    if pipes == 1:
        pos = line.find("|")
        left, right = line[:pos], line[pos + 1:]
        if not left.strip() or not right.strip():
            return None
        return 0 if rel_offset <= pos else 1
    leading_pipe = line.lstrip().startswith("|")
    count = line[:rel_offset].count("|")
    return max(0, count - 1) if leading_pipe else count


def _labelled_hash_len(text: str, block_start: int, *, floor: int = 0) -> int | None:
    """
    Length (32/40/64/128) of the hash algorithm named closest before `block_start`,
    bounded by `floor` and `_HASH_LABEL_WINDOW`, or None when none is named.
    """
    window_start = max(floor, block_start - _HASH_LABEL_WINDOW)
    if window_start >= block_start:
        return None
    window = text[window_start:block_start]
    best_pos, best_len = -1, None
    for hash_len, pattern, no_digit_after in _HASH_LABEL_PATTERNS:
        last = None
        for match in pattern.finditer(window):
            if no_digit_after and window[match.end():match.end() + 1].isdecimal():
                continue
            last = match
        if last is not None and last.start() > best_pos:
            best_pos, best_len = last.start(), hash_len
    return best_len


def _effective_hash_label(
    text: str,
    layout: _HashLayout,
    block_start: int,
    line_idx: int,
    cell_idx: int | None,
) -> int | None:
    """Algorithm length from inline cell/line label, active table column, bounded window, or section (#1375)."""
    line_start = layout.line_starts[line_idx]
    inline_floor = line_start
    if cell_idx is not None:
        pipe_pos = text.rfind("|", line_start, block_start)
        if pipe_pos >= 0:
            inline_floor = pipe_pos + 1
    inline = _labelled_hash_len(text, block_start, floor=inline_floor)
    if inline is not None:
        return inline

    if layout.line_table_id[line_idx]:
        col_labels = layout.line_table_col_labels[line_idx]
        if cell_idx is not None and col_labels:
            return col_labels.get(cell_idx)
        if cell_idx is None and layout.line_table_single_label[line_idx] is not None:
            return layout.line_table_single_label[line_idx]

    window_label = _labelled_hash_len(text, block_start, floor=layout.line_boundary_start[line_idx])
    if window_label is not None:
        return window_label

    return layout.line_section_label[line_idx]


def _intact_hashes(text: str) -> frozenset[str]:
    """Lower-cased intact 40/64/128-hex file hashes appearing unsplit in `text`."""
    found: set[str] = set()
    for block_start, block in _hash_blocks(text):
        if " " in block or "\n" in block or "\t" in block or "\r" in block:
            continue
        if len(block) not in (40, 64, 128):
            continue
        if _non_file_label(text, block_start) is None:
            found.add(block.lower())
    return frozenset(found)


# Labels that name a fingerprint which is not a file's hash (#973), and the reason
# a value under one is refused.  ja3s and ja4 are TLS fingerprints, as ja3 is.
_NON_FILE_LABELS = {
    "imphash": "imphash", "ja3": "ja3", "ja3s": "ja3", "ja4": "ja3",
    "commit": "commit_id", "guid": "non_file_hash", "uuid": "non_file_hash",
    "ssdeep": "non_file_hash", "tlsh": "non_file_hash",
}
# How far before a hex run its label may be, on the same line.
_NON_FILE_LABEL_WINDOW = 40


def _non_file_label(text: str, block_start: int) -> str | None:
    """
    The reason (a value of _NON_FILE_LABELS) when the label nearest before `block_start`,
    within 40 characters on the same line, names a fingerprint that is not a file's hash;
    None when that label is an algorithm (MD5, SHA-1, SHA-256) or no label is near.
    """
    window = text[max(0, block_start - _NON_FILE_LABEL_WINDOW):block_start]
    line = window[max(window.rfind("\n"), window.rfind("\r")) + 1:]
    nearest_end, reason = -1, None
    for m in _ALNUM_RUN_PATTERN.finditer(line):
        label = m.group().lower()
        if label in _NON_FILE_LABELS and m.end() > nearest_end:
            nearest_end, reason = m.end(), _NON_FILE_LABELS[label]
    for _, pattern, no_digit_after in _HASH_LABEL_PATTERNS:
        for m in pattern.finditer(line):
            if no_digit_after and line[m.end():m.end() + 1].isdecimal():
                continue
            if m.end() > nearest_end:
                nearest_end, reason = m.end(), None
    if reason is None:
        return None
    between = [w.lower() for w in _ALNUM_RUN_PATTERN.findall(line[nearest_end:])]
    return reason if all(w in _LABEL_FILLERS for w in between) else None


# Words that may stand between a fingerprint's label and its value.
_LABEL_FILLERS = frozenset({"hash", "hashes", "fingerprint", "fingerprints", "digest", "value",
                            "string", "id", "is", "of"})


def _extract_hashes_detailed(
    text: str,
    *,
    extra_intact: frozenset[str] = frozenset(),
    record_discards: bool = True,
) -> tuple[list[RawEntity], dict[str, set[str]], set[str], frozenset[str]]:
    """Extract hashes plus metadata used to build a document-level `HashContext`."""
    layout = _scan_hash_layout(text)
    local_intact = _intact_hashes(text)
    intact = local_intact | extra_intact

    # Collect valid hex blocks and their structural coordinates in one pass.
    records: list[tuple[int, str, list[str], int, int | None, int | None]] = []
    for block_start, block in _hash_blocks(text):
        fragments = block.split()
        reason = _non_file_label(text, block_start)
        if reason is not None:
            if record_discards:
                # An imphash, a TLS fingerprint or a commit id is not a file's hash (#973).
                refused = [f for f in fragments if len(f) in _HASH_TYPE_BY_LEN]
                if not refused and len("".join(fragments)) in _HASH_TYPE_BY_LEN:
                    refused = ["".join(fragments)]
                for f in refused:
                    _discard(reason, f)
            continue
        line_idx = layout.line_of(block_start) if layout.line_starts else 0
        line_start = layout.line_starts[line_idx] if layout.line_starts else 0
        line_end = text.find("\n", line_start)
        line_text = text[line_start:line_end if line_end >= 0 else len(text)].rstrip("\r")
        cell_idx = _cell_index_at(line_text, block_start - line_start)
        label_len = _effective_hash_label(text, layout, block_start, line_idx, cell_idx)
        records.append((block_start, block, fragments, line_idx, cell_idx, label_len))

    def _cand32(fragments: list[str]) -> str | None:
        if len(fragments) == 1 and len(fragments[0]) == 32:
            return fragments[0]
        if len(fragments) > 1 and len("".join(fragments)) not in _HASH_TYPE_BY_LEN:
            complete = [f for f in fragments if len(f) in _HASH_TYPE_BY_LEN]
            if len(complete) == 1 and len(complete[0]) == 32:
                return complete[0]
        return None

    def _clean_gap(line_a: int, line_b: int) -> bool:
        if line_b < line_a or line_b - line_a > _MAX_SPLIT_HASH_LINE_GAP:
            return False
        for mid in range(line_a + 1, line_b):
            if layout.line_is_blank[mid] or layout.line_is_heading[mid] or layout.line_is_header_row[mid]:
                return False
        return True

    results: list[RawEntity] = []
    seen_values: set[str] = set()
    consumed_to_joined: dict[str, set[str]] = {}
    standalone_md5s: set[str] = set()

    def emit(v: str, *, standalone: bool = False) -> None:
        v = v.lower()
        et = _HASH_TYPE_BY_LEN.get(len(v))
        if et is None:
            return
        if standalone and et == EntityType.MD5:
            standalone_md5s.add(v)
        if v in seen_values:
            return
        seen_values.add(v)
        results.append(RawEntity(value=v, entity_type=et))

    i = 0
    while i < len(records):
        _bs, block, fragments, line_idx, cell_idx, label_len = records[i]
        # Pair two 32-hex halves split across table borders/cells (#1375),
        # skipping tiny non-hash hex tokens (e.g. "10", "ad", "cc") in other columns.
        if i + 1 < len(records):
            first_32 = _cand32(fragments)
            if first_32 is not None:
                j = i + 1
                while j < len(records):
                    _nbs, _nblk, nfrags, nline, ncell, nlabel = records[j]
                    if not _clean_gap(line_idx, nline):
                        j = -1
                        break
                    has_hash = (
                        len("".join(nfrags)) in _HASH_TYPE_BY_LEN
                        or any(len(f) in _HASH_TYPE_BY_LEN for f in nfrags)
                    )
                    if not has_hash:
                        j += 1
                        continue
                    second_32 = _cand32(nfrags)
                    if second_32 is not None:
                        joined_pair = (first_32 + second_32).lower()
                        same_table = (
                            layout.line_table_id[line_idx] > 0
                            and layout.line_table_id[line_idx] == layout.line_table_id[nline]
                        )
                        compatible_cell = cell_idx is None or ncell is None or cell_idx == ncell
                        corroborated = joined_pair in intact
                        table_sha256 = same_table and compatible_cell and label_len == 64 and nlabel == 64
                        if corroborated or table_sha256:
                            emit(joined_pair)
                            consumed_to_joined.setdefault(first_32.lower(), set()).add(joined_pair)
                            consumed_to_joined.setdefault(second_32.lower(), set()).add(joined_pair)
                            i = j + 1
                            break
                    j = -1
                    break
                if j >= 0 and j < len(records):
                    continue

        if len(fragments) == 1:
            emit(block, standalone=True)
            i += 1
            continue

        joined = "".join(fragments)
        complete = [f for f in fragments if len(f) in _HASH_TYPE_BY_LEN]
        join_is_hash = len(joined) in _HASH_TYPE_BY_LEN

        if len(complete) == len(fragments):
            # Stack — unless the column/section names the joined algorithm, or
            # the full document holds the joined hash unsplit (#1375).
            if join_is_hash and (
                label_len == len(joined)
                or (label_len is None and joined.lower() in intact)
            ):
                joined_low = joined.lower()
                emit(joined_low)
                for f in fragments:
                    consumed_to_joined.setdefault(f.lower(), set()).add(joined_low)
            else:
                for f in fragments:
                    emit(f, standalone=True)
        elif join_is_hash and not (
            # A label naming a different algorithm that one fragment already
            # satisfies means the fragments are real and the join is noise.
            label_len is not None
            and label_len != len(joined)
            and any(len(f) == label_len for f in complete)
        ):
            emit(joined)
        else:
            for f in complete:
                emit(f, standalone=True)
        i += 1

    return results, consumed_to_joined, standalone_md5s, local_intact


@contextmanager
def document_hash_context(doc_text: str) -> Iterator[HashContext]:
    """Provide document-wide table headers and intact hashes across chunked Stage 2 calls (#1375)."""
    refanged = refang(doc_text)
    _ents, consumed_map, standalone_md5s, intact = _extract_hashes_detailed(refanged, record_discards=False)
    resolved: dict[str, tuple[RawEntity, ...]] = {}
    for half, joined_set in consumed_map.items():
        if half in standalone_md5s:
            continue
        items: list[RawEntity] = []
        for jh in sorted(joined_set):
            et = _HASH_TYPE_BY_LEN.get(len(jh))
            if et is not None:
                items.append(RawEntity(value=jh, entity_type=et))
        if items:
            resolved[half] = tuple(items)
    ctx = HashContext(intact_hashes=intact, consumed_half_to_joined=resolved)
    token = _doc_hash_context.set(ctx)
    try:
        yield ctx
    finally:
        _doc_hash_context.reset(token)


def _extract_hashes_regex(text: str) -> list[RawEntity]:
    """
    Extract MD5, SHA1, SHA256 and SHA512 hashes — including hashes that a PDF has wrapped
    across multiple lines inside a table cell.

    A "block" is a run of hex fragments separated only by whitespace/newlines.
    Such a block has two possible readings, and picking the wrong one hands the
    analyst a hash that appears nowhere in the report:

      • a *wrap* — one hash the layout broke across lines
        (26 + 26 + 12 → one SHA-256);
      • a *stack* — several complete hashes in one table column with no other
        text between them (32 + 32 → two MD5s, NOT one SHA-256).

    Rules, in order:
      1. every fragment is itself a complete hash length → stack; emit each one.
         Joining them would fabricate a hash (the common IOC-table failure).
      2. otherwise, if the joined length is 32/40/64 → wrap; emit the join.
         At least one fragment can't stand alone, so the join is the only
         reading that yields a hash at all.
      3. otherwise → emit whichever fragments are complete hashes, nothing else.

    A column header, section heading, inline label, or an unsplit occurrence
    elsewhere in the document overrides rules 1 and 2 when it contradicts them
    (#1375) — without widening the local 200-character fallback window.
    """
    ctx = _doc_hash_context.get()
    extra_intact = ctx.intact_hashes if ctx is not None else frozenset()
    results, _consumed, _standalone, _intact = _extract_hashes_detailed(text, extra_intact=extra_intact)
    if ctx is None or not ctx.consumed_half_to_joined:
        return results
    out: list[RawEntity] = []
    seen: set[str] = set()
    for ent in results:
        if ent.entity_type == EntityType.MD5 and ent.value in ctx.consumed_half_to_joined:
            for repl in ctx.consumed_half_to_joined[ent.value]:
                if repl.value not in seen:
                    seen.add(repl.value)
                    out.append(RawEntity(value=repl.value, entity_type=repl.entity_type))
        elif ent.value not in seen:
            seen.add(ent.value)
            out.append(ent)
    return out


def _extract_network_iocs(text: str, source: "tuple[str, array[int]] | None" = None) -> list[RawEntity]:
    """
    Extrait IP, URL, domaines et emails, from text `refang` already ran on.

    IPv4, IPv6 ranges, URLs, emails and domains come from this module's regexes;
    iocextract gives the IPv6 addresses only.  Until 2026-10 the code also asked it for
    URLs and emails, but behind an `extract_ipv6s(text, refang=True)` that
    raised TypeError (the function takes no `refang`) on every report, so none
    of the three ever ran and no IPv6 address was ever extracted.  Turning the
    URL and email helpers on was measured on AnnoCTR's 400 texts and rejected:
    +244 URLs, mostly copies of ones the regex has with Markdown escapes or a
    trailing slash kept, and +39 emails, mostly not addresses
    ("i7-6700hqcpu@2.60ghz", "screen-shot-…@11.48.30-am.png") — and each new
    email hides its host from the domain list (avsvmcloud.com, SUNBURST's C2).

    `iocextract.extract_ipv4s` is deliberately NOT called either: its
    backtracking pattern is quadratic in the size of the text (39 s for a
    45 KB report with a 2,000-address appendix); tests/test_stage2_performance.py
    keeps Stage 2 linear.
    """
    results: list[RawEntity] = []

    # Plages IPv6 (#1385), before the addresses and the IPv4 ranges, which would each
    # take a part of them ("::ffff:203.0.113.0/120").
    ranges, text_ip = _ipv6_ranges(text)
    results += [RawEntity(value=v, entity_type=EntityType.IPV6) for v in ranges]

    if _IOCEXTRACT_AVAILABLE:
        try:
            candidates = list(iocextract.extract_ipv6s(text_ip))
        except Exception as exc:
            # Nothing else extracts IPv6: say so instead of losing that fact.
            logger.warning(f"[Stage 2] iocextract failed, no IPv6 extraction: {type(exc).__name__}: {exc}")
            candidates = []
        for candidate in candidates:
            ip = _ipv6_literal(candidate.strip())
            if ip:
                results.append(RawEntity(value=ip, entity_type=EntityType.IPV6))

    # Plages IPv4 (#972): the address of a range is blanked out of the text the
    # address pass reads, so "203.0.113.0/24" is one ipv4 observable, not two.
    blanked: list[str] = []
    pos = 0
    for m in _IPV4_CIDR_PATTERN.finditer(text_ip):
        start, end = m.span()
        before, after = text_ip[start - 1:start], text_ip[end:end + 2]
        if (before.isdecimal() or before in (".", "/") or after[:1].isalnum() or after[:1] == "/"
                or (after[:1] == "." and after[1:].isdecimal())):
            continue
        if not _is_canonical_ipv4_range(m.group()):
            # A leading-zero octet ("203.000.113.0/24") is refused, not normalised:
            # inet_aton would read it as octal (#1226).  The range is still blanked
            # out below, so the address pass does not see it a second time.
            _discard("leading_zero_octet", m.group())
        else:
            results.append(RawEntity(value=m.group(), entity_type=EntityType.IPV4))
        blanked += [text_ip[pos:start], " " * (end - start)]
        pos = end
    if blanked:
        text_ipv4 = "".join(blanked) + text_ip[pos:]
    else:
        text_ipv4 = text_ip

    # IPv4 par regex
    for ip in _ipv4_matches(text_ipv4):
        results.append(RawEntity(value=ip, entity_type=EntityType.IPV4))

    # URLs complètes
    url_spans: list[tuple[int, int]] = []
    for m in _URL_PATTERN.finditer(text):
        url_spans.append(m.span())
        url = m.group()
        # Only strip trailing punctuation that cannot be part of a URL
        # Keep trailing slash, hash, query params
        # A trailing ")" is kept when the URL's parentheses balance: "(" and ")" are
        # legal URI sub-delims (RFC 3986) and Wikipedia-style titles end in one
        # (.../APT29_(group)) -- stripping it corrupts a real link, while
        # "(https://example.com/a)" in prose still loses its unmatched ")".
        # A URL between double quotes ends at the closing quote (#497): its ";"
        # or "," is part of it, and only the unbalanced ")" is still cut.
        quoted = (m.start() > 0 and text[m.start() - 1] == '"'
                  and m.end() < len(text) and text[m.end()] == '"')
        trailing = ")" if quoted else '".),;}\''
        while url and url[-1] in trailing and not (
            url[-1] == ")" and url.count(")") <= url.count("(")
        ):
            url = url[:-1]
        results.append(RawEntity(value=url, entity_type=EntityType.URL))

    # Emails
    email_spans: list[tuple[int, int]] = []
    userinfo_at = {m.end() - 1 for m in _URL_USERINFO_PATTERN.finditer(text)}
    for m in _EMAIL_PATTERN.finditer(text):
        if text.index("@", m.start(), m.end()) in userinfo_at:
            continue
        start = m.start()
        while start and text[start - 1] in "._%+-":    # "josé.perez@": the cut is before the dot
            start -= 1
        if glued_to_a_word(text, start, m.end()):
            continue
        results.append(RawEntity(value=m.group().lower(), entity_type=EntityType.EMAIL))
        email_spans.append(m.span())

    # Domaines isolés (pas déjà capturés dans une URL)
    # Extract hostnames properly via urlparse so path components don't cause
    # false suppression (e.g. url "/data/evil.com/log" wouldn't suppress evil.com).
    url_hostnames = set()
    url_host_paths: set[str] = set()
    for e in results:
        if e.entity_type == EntityType.URL:
            host = _url_host(e.value)
            if host:
                url_hostnames.add(host)
            host_path = _url_host_path(e.value)
            if host_path:
                url_host_paths.add(host_path)
        elif e.entity_type == EntityType.EMAIL:
            parts = e.value.split("@")
            if len(parts) == 2:
                url_hostnames.add(parts[1].lower())
    for m in _DOMAIN_PATTERN.finditer(text):
        domain = m.group().lower()
        if not _domain_accepted(domain):
            continue
        start, end = m.span()
        # The head of a longer dotted name: "reminder.uue" of "reminder.uue.rar", once
        # the pattern refused the file extension that ends it (#972), is no domain.
        if text[end:end + 1] == "." and text[end + 1:end + 2].isalnum():
            continue
        if domain in _TECH_NAMES and not _written_defanged(source, start, end, domain):
            _discard("technology_name", m.group())
            continue
        if not _known_suffix(domain, source, start, end):
            _discard("unknown_tld", m.group())
            continue
        # The host of a URL or an e-mail is not a second observable, but only where it
        # is written as that host: the same domain listed on its own elsewhere is one
        # the author gives as an indicator, and it is kept.
        if domain in url_hostnames and (_in_spans(start, url_spans) or _in_spans(start, email_spans)):
            continue
        results.append(RawEntity(value=domain, entity_type=EntityType.DOMAIN))

    # Domaine suivi d'un chemin, écrit SANS schéma ("evil-c2[.]com/gate.php", #1006):
    # the domain pass above keeps the domain; this adds the host+path (port optional)
    # as a URL-typed entity whose value has no scheme — a url SCO needs one (Stage 4
    # refuses not_a_uri), so Stage 4 patterns it with LIKE over url:value instead
    # of inventing a scheme.  A trailing "/" alone ("evil.com/") is no path, an
    # email's host keeps its single entity, and a host+path already captured by a
    # schemed URL of the SAME path is deduplicated — a schemed URL of a DIFFERENT
    # path on the same host does not suppress it.  The e-mail's host is excluded only
    # where it is written inside that e-mail (#1391): the same host written elsewhere
    # with a path is a path of its own.
    for m in _DOMAIN_PATTERN.finditer(text):
        start, end = m.span()
        domain = m.group().lower()
        if not _domain_accepted(domain):
            continue
        # Same "head of a longer dotted name" guard as the domain pass above.
        if text[end:end + 1] == "." and text[end + 1:end + 2].isalnum():
            continue
        if domain in _TECH_NAMES and not _written_defanged(source, start, end, domain):
            continue
        if not _known_suffix(domain, source, start, end):
            continue          # counted by the domain pass above
        if _in_spans(start, email_spans):
            continue
        if any(s <= start < e for s, e in url_spans):
            continue
        # A Windows path component ("C:\Windows\Temp\update.com/x"): the domain is
        # part of a file path, not a host followed by a path.
        if start > 0 and text[start - 1] == "\\":
            continue
        # Optional port between the host and the path ("evil-c2[.]com:8080/gate.php").
        tail = text[end:]
        port = ""
        if tail.startswith(":"):
            pnum = _DOMAIN_PORT_PATTERN.match(tail)
            if pnum is None or int(pnum.group(1)) > 65535:
                continue      # ":abc" or ":99999" is no port: treated as before
            port = pnum.group()
            tail = tail[len(port):]
        if not tail.startswith("/"):
            continue
        # Sliced, not matched at `end`: google-re2's match() takes no pos.  The
        # slice is taken only when the domain is followed by "/", which is rare.
        pm = _DOMAIN_PATH_PATTERN.match(tail)
        if pm is None:
            continue
        path = pm.group()
        # Same trailing-punctuation strip as the URL pass above.
        while path and path[-1] in _PATH_TRAILING and not (
            path[-1] == ")" and path.count(")") <= path.count("(")
        ):
            path = path[:-1]
        if not path.strip("/"):
            continue          # "evil.com/" is a domain with a dangling slash, no path
        value = domain + port + path
        if value in url_host_paths:
            continue          # the same host+path is already a schemed URL entity
        pend = end + len(port) + pm.end() - (len(pm.group()) - len(path))
        if source is not None:
            original, offsets = source
            ostart, oend = offsets[start], offsets[pend - 1] + 1
            written = original[ostart:oend]
            # The citation is taken in the ORIGINAL text: the quote the Indicator
            # carries (x_evidence_text) is verbatim what the report wrote.
            citation, cstart = _citation(original, ostart, oend)
        else:
            written = value
            citation, cstart = _citation(text, start, pend)
        results.append(RawEntity(value=value, entity_type=EntityType.URL, written=written,
                                 evidence_text=citation, evidence_start=cstart))

    return results


def _in_spans(pos: int, spans: list[tuple[int, int]]) -> bool:
    """Is `pos` inside one of `spans`, sorted and disjoint as `finditer` gives them?"""
    i = bisect_right(spans, (pos, sys.maxsize)) - 1
    return i >= 0 and pos < spans[i][1]


def _url_host_path(url: str) -> str:
    """`host[:port]/path?query#fragment` of a schemed URL, host lower-cased — the
    value a scheme-less "host/path" entity would carry for the same URL (#1006),
    so the two spellings dedup instead of shipping two Indicators for one URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if not parts.scheme or not parts.netloc:
        return ""
    host = parts.netloc.rsplit("@", 1)[-1].lower().rstrip(".")
    return (host + parts.path
            + (("?" + parts.query) if parts.query else "")
            + (("#" + parts.fragment) if parts.fragment else ""))


def _ipv6_literal(candidate: str) -> str | None:
    """
    `candidate` when it is an IPv6 address worth reporting, else None.

    iocextract's IPv6 pattern is loose: in AnnoCTR's 400 texts it returned 101
    candidates and not one address — 100 clock times ("02:46:43") and MAC
    addresses, which `ipaddress` refuses, and an 8-byte fingerprint
    ("6C:0C:E2:DD:05:84:C4:7C"), which it accepts.  So: a valid address, with
    at least three groups (not "abc::def" from C++ scope syntax), and not
    eight two-digit groups (a colon-separated byte string).
    """
    try:
        ipaddress.IPv6Address(candidate)
    except ValueError:
        return None
    groups = [g for g in candidate.split(":") if g]
    if len(groups) < 3:
        return None
    if "::" not in candidate and all(len(g) == 2 for g in groups):
        return None
    return candidate


def _url_host(url: str) -> str:
    """Hostname of a URL, port stripped — never raising on report-derived text.

    `urlparse` is not safe to call on arbitrary strings. Since Python 3.11
    `urlsplit` validates a bracketed netloc as an IPv6 literal via
    `ipaddress.ip_address()`, so any URL whose host is bracketed but not a valid
    address raises ValueError. CTI reports produce exactly that: a real Mandiant
    report contained `http://[actor-controlled-ip]/…` — a redaction placeholder —
    and the unguarded call killed the whole ingestion job at stage 2, losing a
    report that was otherwise fully processable.

    Brackets are routine in this corpus (defanging, redaction), so the failure is
    recurring rather than exotic. Returns "" when the host cannot be determined:
    the caller only uses these to suppress duplicate domain matches, and missing
    one suppression is trivial next to failing the report.
    """
    try:
        netloc = urlparse(url).netloc
    except ValueError:
        # Fall back to a purely lexical split — no validation, no exceptions.
        rest = url.split("://", 1)[-1]
        netloc = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    netloc = netloc.rsplit("@", 1)[-1].strip()   # strip userinfo
    # A trailing dot names the same host ("evil.com." is "evil.com"): the domain
    # matcher reports "evil.com", and it must count as the URL's own host (#916).
    if netloc.startswith("["):
        # Bracketed host: everything to the closing bracket IS the host. Splitting
        # on ":" first would cut a valid IPv6 literal at its own separator and
        # turn "[2001:db8::1]:8080" into "2001".
        end = netloc.find("]")
        return (netloc[1:end] if end != -1 else netloc[1:]).lower().rstrip(".")
    return netloc.lower().split(":")[0].rstrip(".")          # host:port


def _extract_mac_addresses(text: str) -> list[RawEntity]:
    """
    Extract MAC addresses in colon/hyphen (00:1A:2B:3C:4D:5E) and
    Cisco dot (001A.2B3C.4D5E) notation.
    All values are normalised to lower-case colon form for deduplication.
    """
    results: list[RawEntity] = []
    seen: set[str] = set()

    for m in _MAC_COLON_HYPHEN.finditer(text):
        v = m.group().lower().replace("-", ":")
        if v not in seen:
            seen.add(v)
            results.append(RawEntity(value=v, entity_type=EntityType.MAC_ADDR))

    for m in _MAC_CISCO.finditer(text):
        raw = m.group().replace(".", "").lower()
        # Convert "001a2b3c4d5e" → "00:1a:2b:3c:4d:5e"
        v = ":".join(raw[i:i+2] for i in range(0, 12, 2))
        if v not in seen:
            seen.add(v)
            results.append(RawEntity(value=v, entity_type=EntityType.MAC_ADDR))

    return results


def _extract_asns(text: str) -> list[RawEntity]:
    """
    Extract Autonomous System Numbers: AS15169, AS 15169, ASN 15169.
    Stores the canonical "AS{n}" form.
    """
    results: list[RawEntity] = []
    seen: set[str] = set()
    for m in _ASN_PATTERN.finditer(text):
        if glued_to_a_word(text, *m.span()):
            continue
        v = f"AS{m.group(1)}"
        if v not in seen:
            seen.add(v)
            results.append(RawEntity(value=v, entity_type=EntityType.ASN))
    return results


def _extract_file_paths(text: str) -> list[RawEntity]:
    """
    Extract Windows absolute paths (C:\\...) and common Unix system paths
    (/tmp/..., /usr/bin/..., etc.).

    Note: bare filenames without a path (e.g. "payload.exe") are intentionally
    NOT extracted here — they generate too many false positives in prose.
    Filenames found inside an extracted path are captured implicitly via the
    full path value.
    """
    results: list[RawEntity] = []
    seen: set[str] = set()

    for pattern in (_WIN_PATH_PATTERN, _UNIX_PATH_PATTERN):
        for m in pattern.finditer(text):
            if pattern is _WIN_PATH_PATTERN and continues_a_word(text[m.end():m.end() + 1]):
                continue                  # the extension goes on
            v = m.group().strip()
            if pattern is _WIN_PATH_PATTERN and " " in v and v.rsplit(".", 1)[-1].lower() not in _KNOWN_FILE_EXTS:
                continue                  # a path with a space is a file only with a known extension (#972)
            if v.startswith("/"):
                v = v.rstrip(".,:;!?")          # sentence punctuation after a Unix path is prose
            key = v.lower()
            if key not in seen:
                seen.add(key)
                results.append(RawEntity(value=v, entity_type=EntityType.FILE))

    return results


def _reads_as_one_name(words: list[str]) -> bool:
    """Are these words, up to the file's extension, one name and not a command or a sentence?"""
    if not 2 <= len(words) <= _SPACED_FILENAME_MAX_WORDS or not all(words):
        return False
    if any(w.lower() in _NOT_IN_A_FILENAME or w[0] in "-%$" for w in words):
        return False
    # Not "loader.dll and update.exe".
    return not any(w.rstrip(",;").rsplit(".", 1)[-1].lower() in _KNOWN_FILE_EXTS for w in words[:-1] if "." in w)


def _names_under_a_heading(text: str) -> Iterator[tuple[int, str]]:
    """(offset, name) of each filename with spaces in a column headed "File name" of a
    Markdown table (#1376).  The heading is the first line of the table, in one pass.  A
    cell may list several, separated by commas or semicolons."""
    columns: set[int] | None = None       # of the table in progress; None outside a table
    offset = 0
    for line in text.split("\n"):
        if not line.lstrip().startswith("|"):
            columns = None
        else:
            cells = line.split("|")
            if columns is None:
                columns = {i for i, c in enumerate(cells) if c.strip(" *\r").lower() in _FILENAME_HEADINGS}
            elif columns:
                start = offset
                for i, cell in enumerate(cells):
                    names = [n.strip(" *\r") for n in cell.replace(";", ",").split(",")] if i in columns else []
                    if all(_CELL_FILENAME_PATTERN.match(n) for n in names):
                        at = 0
                        for name in names:
                            at = cell.index(name, at)
                            if _reads_as_one_name(name.split(" ")):
                                yield start + at, name
                            at += len(name)
                    start += len(cell) + 1
        offset += len(line) + 1


def _spaced_filename(text: str, opening: int, name: str) -> bool:
    """Is `name`, found after the mark text[opening], one filename with spaces in it?"""
    words = name.split(" ")
    if not _reads_as_one_name(words):
        return False
    mark = text[opening]
    if mark == "(":
        # Parentheses also hold prose: only a name with no Latin word before its last one.
        return all(not w.isascii() for w in words[:-1])
    if mark == "|":
        # A cell also holds prose: only one that follows a "File name" cell.
        return text[max(0, opening - 40):opening].rsplit("|", 1)[-1].strip(" *").lower() in _FILENAME_HEADINGS
    return not (opening and text[opening - 1].isalnum())      # an apostrophe or a closing quote


def _starts_mid_name(text: str, start: int, name: str) -> bool:
    """Can the word before `name` (at text[start]) be the head of the same filename (#1376)?
    "K-Lite Codec Pack.exe" is not the file Pack.exe, and prose does not say where the
    name starts."""
    if start < 2 or text[start - 1] not in " \n":
        return False
    head = start - 1
    while head and start - head <= 64 and (text[head - 1].isalnum() or text[head - 1] in "_-&+'"):
        head -= 1
    word = text[head:start - 1]
    if not word:
        return False
    if not name[0].isascii():
        return not word[0].isascii()      # the same foreign script, or close enough
    if text[start - 1] == "\n" or not (word[0].isupper() and name[0].isupper()):
        return False
    if word.lower() in _FILENAME_LABELS:
        return False
    # The capital of a sentence's or a line's first word says nothing.
    before = text[max(0, head - 3):head].rstrip(" ")
    return bool(before) and before[-1] != "\n" and before[-1] not in _SEGMENT_START


def _extract_bare_filenames(text: str, source: "tuple[str, array[int]] | None" = None) -> list[RawEntity]:
    """
    Extract bare filenames (no directory) that carry an executable / script /
    installer extension — e.g. `meshagent64-azure-ops.exe`, `_fanout.sh`,
    `meshctrl.js`.  These are common in IOC tables ("File Path / Name" columns)
    where the full path isn't given, so `_extract_file_paths` misses them.
    The extension allow-list keeps prose filenames (report.pdf, chart.png) out.
    """
    results: list[RawEntity] = []
    seen: set[str] = set()
    whole = [(*m.span(2), m.group(2).strip(" *")) for m in _BOUNDED_FILENAME_PATTERN.finditer(text)
             if _spaced_filename(text, m.start(1), m.group(2).strip(" *"))]
    if "|" in text:
        whole += [(at, at + len(name), name) for at, name in _names_under_a_heading(text)]
    whole.sort()
    spaced: list[tuple[int, int]] = []    # disjoint: a cell may be read both ways
    for start, end, v in whole:
        if spaced and start < spaced[-1][1]:
            continue
        spaced.append((start, end))
        if v.lower() not in seen:
            seen.add(v.lower())
            results.append(RawEntity(value=v, entity_type=EntityType.FILE))
    for m in _BARE_FILENAME_PATTERN.finditer(text):
        v = m.group(1).strip()
        start, end = m.span(1)
        if _in_spans(start, spaced):
            continue                      # the last word of a name kept whole above
        if _starts_mid_name(text, start, v):
            _discard("partial_filename", v)
            continue
        if v.lower() in _TECH_NAMES and not _written_defanged(source, start, end, v.lower()):
            _discard("technology_name", v)
            continue
        key = v.lower()
        if key not in seen:
            seen.add(key)
            results.append(RawEntity(value=v, entity_type=EntityType.FILE))
    return results


def _trim_trailing_prose(value: str) -> str:
    """
    Remove trailing prose from a registry key path.

    _REG_KEY_PATTERN's segment class allows spaces — it has to, because real
    keys contain them ("Windows NT", "Internet Settings") — so the last segment
    runs to the end of the line and swallows the rest of the sentence.

    Heuristic: registry key components are TitleCase, the English prose that
    follows them is not.  Drop the last space-separated fragment while it does
    not start with an upper-case letter or a digit.
    """
    while " " in value:
        last_space_idx = value.rfind(" ")
        fragment = value[last_space_idx + 1:]
        if not fragment or (not fragment[0].isupper() and not fragment[0].isdigit()):
            value = value[:last_space_idx]
        else:
            break
    return value


def _trim_trailing_drive_letter(value: str, next_char: str | None) -> str:
    """
    Remove a trailing single-letter drive indicator if followed by a colon.

    "reg save HKLM\\SYSTEM C:\\temp\\sys.tmp" matches through the space and the
    drive letter, stopping only at the colon.  A single letter before a colon is
    a drive; anything longer is a key component:

        "HKLM\\SYSTEM C"            + ":"  -> "C"  is a drive letter -> trimmed
        "HKLM\\SOFTWARE\\Windows NT" + ":"  -> "NT" is a component    -> kept
    """
    if next_char == ":" and " " in value:
        last_space_idx = value.rfind(" ")
        fragment = value[last_space_idx + 1:]
        if len(fragment) == 1 and fragment.isalpha():
            return value[:last_space_idx]
    return value


def _extract_registry_keys(text: str) -> list[RawEntity]:
    """
    Extract Windows registry key paths starting with any recognised hive
    abbreviation or full name (HKLM, HKCU, HKEY_LOCAL_MACHINE, …).

    Hive abbreviations are preserved here so the value stays findable in the
    displayed document text; Stage 4 expands them at the STIX boundary, where
    the spec forbids them.
    """
    results: list[RawEntity] = []
    seen: set[str] = set()
    for m in _REG_KEY_PATTERN.finditer(text):
        v = m.group().strip()

        # Drive-letter check runs FIRST: it is the unambiguous signal (a
        # single letter immediately before a colon), so stripping it before
        # the prose heuristic runs means the prose word that preceded the
        # drive letter (e.g. "...settings D:\...") gets its own turn at
        # _trim_trailing_prose instead of being hidden behind an uppercase
        # single-letter fragment the prose loop stops at and never looks
        # past. Doing it in the other order was the bug: _trim_trailing_prose
        # broke on the drive letter first and never re-examined the prose
        # word to its left.
        next_char = text[m.end()] if m.end() < len(text) else None
        v = _trim_trailing_drive_letter(v, next_char)
        v = _trim_trailing_prose(v)
        # The sentence ends at a full stop and a blank in the last segment only: a
        # segment before a backslash holds one when a vendor name does ("Acme Corp. Ltd\Run").
        head, sep, last = v.rpartition("\\")
        stop = _SENTENCE_STOP.search(last)
        if stop:
            v = head + sep + last[:stop.start()]

        v = v.rstrip(".,;:!?)]}\"' \\")

        # Trimming can leave a bare hive, which is not a key path.
        if "\\" not in v:
            continue

        key = v.upper()
        if key not in seen:
            seen.add(key)
            results.append(RawEntity(value=v, entity_type=EntityType.REGISTRY_KEY))
    return results


def _extract_cves(text: str) -> list[RawEntity]:
    seen: set[str] = set()
    results: list[RawEntity] = []
    for m in _CVE_PATTERN.finditer(text):
        # A letter glued to the id means it was cut out of a longer word ("XCVE-2024-3400").
        if glued_to_a_word(text, *m.span()):
            continue
        # Strip zero-width separators and normalise any dash variant to "-"
        # so "CVE​‑ 2024– 1234" becomes the canonical "CVE-2024-1234".
        v = _CVE_ZW_PATTERN.sub("", m.group())
        v = _CVE_DASH_PATTERN.sub("-", v).upper()
        if not possible_year(v):
            _discard("impossible_cve_year", v)
            continue
        if v not in seen:
            seen.add(v)
            results.append(RawEntity(value=v, entity_type=EntityType.CVE))
    return results


# A break between two sentences of a report (". ", "! ", "? "), or a line break:
# the sentence, or the table row, that holds an ATT&CK id.
# On `re` for its lookbehind (tests/test_re2_fallbacks.py): one step per character.
_QUOTE_BREAK = _compile_pattern(r"(?<=[.!?]) |\n")
# Longest citation kept for an ATT&CK id, the id included.
_QUOTE_MAX = 300


def _citation(text: str, start: int, end: int) -> tuple[str, int]:
    """The sentence (or table row) of `text` holding the id at [start, end), spaces
    normalised and cut to _QUOTE_MAX characters around the id; and the offset in
    `text` where that citation starts.  A value longer than _QUOTE_MAX (a long URL)
    is cited from its first character (#1647)."""
    left = 0
    for b in _QUOTE_BREAK.finditer(text, 0, start):
        left = b.end()
    right = len(text)
    after = _QUOTE_BREAK.search(text, end)
    if after:
        right = after.start()
    budget = max(0, _QUOTE_MAX - (end - start))
    before = budget // 2
    lo = max(left, start - before)
    hi = min(right, end + budget - before, lo + _QUOTE_MAX)
    raw = text[lo:hi]
    return " ".join(raw.split()), lo + len(raw) - len(raw.lstrip())


def _extract_mitre_ttps(text: str) -> list[RawEntity]:
    seen: set[str] = set()
    results: list[RawEntity] = []
    for m in _MITRE_TTP_PATTERN.finditer(text):
        res = resolve(m.group())
        v = res.written
        # A tactic (TA####) names a tactic, not a technique: it gives no attack-pattern.
        if res.status == "tactic":
            continue
        # An id in upper case is kept, known, revoked or not: a report may cite a
        # technique newer than the bundled release (ATTACK_RELEASE), held for review
        # later.  One written in lower case ("t1059.001") is kept only when the index
        # holds it, known or revoked: "t1000" in prose is no technique.  A revoked id
        # keeps the id as written here; Stage 4 replaces it and keeps the trace (#980).
        if v != m.group() and res.status == "unknown":
            continue
        if v not in seen:
            seen.add(v)
            # All ATT&CK technique IDs (T####[.###]) are typed TTP → STIX
            # `attack-pattern` (the only spec object for this concept).
            # evidence_start is relative to this (refanged) chunk; the worker
            # locates the quote in the report and grades it "reported" (#980).
            citation, start = _citation(text, m.start(), m.end())
            results.append(RawEntity(value=v, entity_type=EntityType.TTP, mitre_id=v,
                                     evidence_text=citation, evidence_start=start))
    return results



# Countries / geopolitical names that spaCy labels as GPE but are too generic
# or are frequently false-positives in CTI reports.
_GPE_BLOCKLIST = frozenset({
    # Vague directional / regional terms
    "west", "east", "north", "south", "western", "eastern", "northern", "southern",
    "central", "middle", "far east", "southeast", "southwest", "northeast", "northwest",
    # Internet / cyber meta-terms
    "internet", "web", "dark web", "darknet",
    # Overly generic
    "worldwide", "global", "international", "overseas",
})


def _extract_ner_entities(text: str) -> list[RawEntity]:
    """
    spaCy NER for named entities.

    Extracts two kinds of entities:

    PRODUCT → MALWARE
        Malware family hints.  Filtered against a blocklist of common tech
        terms that spaCy frequently mislabels as PRODUCT.
        NOTE: ORG is intentionally NOT mapped to THREAT_ACTOR — spaCy's
        en_core_web labels every victim company, cloud provider, and package
        registry as ORG.  CTI-specific named entity recognition is handled
        by Stage 2b (Gazetteer) and Stage 2d (CyNER), which are far more
        precise.  Any remaining novel actors are found by the Stage 3 LLM.

    GPE → LOCATION
        Countries, cities, and geopolitical entities — used to populate
        targeted_countries / location STIX objects without LLM involvement.
        Filtered against a small blocklist of directional / generic terms
        that spaCy often mislabels as GPE.
    """
    if _nlp is None:
        # Guards mypy (the module-level None-check in the caller can't be
        # narrowed across the function boundary) and protects against direct
        # calls when spaCy failed to load / SKIP_HEAVY_MODELS is set.
        return []

    # #940: past the cap only a prefix is read; when that happens the stage
    # report says how many characters of the text spaCy saw.  The cap is per
    # call and the orchestrator calls once per chunk, so it cuts only if set
    # below the chunk size.  The cap is
    # clamped at 0: a negative SPACY_MAX_TEXT_CHARS would read a suffix
    # (text[:-1]) and report a misleading count, so 0 means "read nothing".
    cap = max(0, _SPACY_MAX_TEXT_CHARS)
    read_text = text
    if len(text) > cap:
        read_text = text[:cap]
        _ner_read.set(partial_read(
            "spacy_max_chars", "spaCy NER", "characters",
            read=len(read_text), total=len(text), limit=cap,
            env="SPACY_MAX_TEXT_CHARS"))
    doc = _nlp(read_text)
    results = []
    refine = ner_precision.enabled()

    label_map = {
        "PRODUCT": EntityType.MALWARE,
        "GPE":     EntityType.LOCATION,   # country / city / geopolitical entity
    }

    for ent in doc.ents:
        etype = label_map.get(ent.label_)
        if etype is None:
            continue

        value = ent.text.strip()

        # Skip bare version strings ("0.1.16", "1.167.71")
        if _VERSION_PATTERN.fullmatch(value):
            continue
        # Skip npm/Python package scopes/names starting with "@"
        if value.startswith("@"):
            continue
        # Skip very short tokens (single letters, abbreviations < 3 chars) and pure numbers
        if len(value) <= 2 or value.isdigit():
            continue
        if refine:
            value = ner_precision.refine_spacy(value, etype)
            if len(value) <= 2:         # "the US" -> "US": as short as a bare "US"
                continue

        if etype == EntityType.MALWARE:
            if value.lower() in _NER_PRODUCT_BLOCKLIST:
                continue
            results.append(RawEntity(
                value=value,
                entity_type=etype,
                context=ent.sent.text[:200],
                confidence=0.6,
                source="spacy",
            ))

        elif etype == EntityType.LOCATION:
            if value.lower() in _GPE_BLOCKLIST:
                continue
            results.append(RawEntity(
                value=value,
                entity_type=etype,
                context=ent.sent.text[:200],
                confidence=0.72,   # GPE labels are reliable; still below gazetteer (0.88+)
                source="spacy",
            ))

    return results


def _deduplicate(entities: list[RawEntity]) -> list[RawEntity]:
    # A URL is keyed as Stage 4 keys it (#1390): its path keeps its case, so /A and
    # /a are two entries, as in the merge between chunks (orchestrator, #289).
    from pipeline.stage4_stix_mapping import _url_key

    seen: set[tuple] = set()
    unique = []
    for entity in entities:
        value = _url_key(entity.value) if entity.entity_type == EntityType.URL else entity.value.lower()
        key = (value, entity.entity_type)
        if key not in seen:
            seen.add(key)
            unique.append(entity)
    return unique


# ---------------------------------------------------------------------------
# ExtractionStage class wrapper (pipeline.base)
# ---------------------------------------------------------------------------

from pipeline.base import BaseExtractionStage  # noqa: E402


class RegexExtractionStage(BaseExtractionStage):
    """Stage-2 regex extractor as an ExtractionStage implementation."""

    name = "regex"

    def __init__(self, config=None) -> None:  # config ignored; regex has no model
        pass

    def available(self) -> bool:
        """Always True: the regular expressions need no model."""
        return True

    def extract(self, text: str) -> list[RawEntity]:
        """Return the entities of the text found by extract_entities()."""
        return extract_entities(text)
