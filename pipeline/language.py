"""Offline, air-gapped language detection and extraction-scope warnings (#685).

Detects dominant and per-segment languages without mutating the source text.
Every returned :class:`SegmentLanguageSpan` stores exact ``(start, end)``
character offsets into the original input string so
``text[span.start:span.end]`` always matches the untouched source.

This module intentionally stays contract-neutral: it does not modify STIX 2.1
bundles, does not add ``x_lang`` custom properties (deferred to #657/ADR), and
never refuses a report.  It returns structured metadata and actionable English
warnings describing CTIParsor's qualified English-only extraction scope.
"""
from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from typing import Any

SUPPORTED_QUALIFIED_LANGUAGES: frozenset[str] = frozenset({"en"})
UNKNOWN_LANGUAGE = "unknown"
MIXED_LANGUAGE = "mixed"
DEFAULT_METHOD = "trigram_stopword_v1"

_BUILTIN_BACKENDS: dict[str, str] = {
    "builtin": DEFAULT_METHOD,
    "trigram_stopword_v1": DEFAULT_METHOD,
    "stopword_only": "stopword_only",
    "script_only": "script_only",
}

_LATIN_LANGUAGES: tuple[str, ...] = ("en", "fr", "de", "es", "it", "pt")

_NON_BLANK_LINE_RE = re.compile(r"[^\r\n]+")
_ALPHA_TOKEN_RE = re.compile(r"[^\W\d_]+", re.UNICODE)
_RAW_TOKEN_RE = re.compile(r"\S+")
_APOSTROPHE_TRANS = str.maketrans({"\u2019": "'", "\u2018": "'", "\u02bc": "'", "\u2032": "'"})

# Temporary scoring-copy sanitization patterns (never applied to source text).
_URL_RE = re.compile(
    r"(?:(?:https?|hxxps?|ftp|fxp)://|www\.)\S+",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(
    r"\b[\w.+-]+(?:@|\[at\]|\(at\)|\[@\])[\w.-]+(?:\[\.\]|\.)[A-Za-z]{2,}\b",
    re.IGNORECASE,
)
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?![A-Za-z0-9:])",
)
_IPV4_RE = re.compile(
    r"\b(?:\d{1,3}(?:\[\.\]|\.)){3}\d{1,3}(?:/\d{1,2})?\b",
)
_HASH_RE = re.compile(r"\b[0-9a-fA-F]{32,64}\b")
_HEX_LITERAL_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_ATTACK_ID_RE = re.compile(r"\b(?:TA\d{4}|T\d{4}(?:\.\d{3})?|[SG]\d{4})\b")
_WIN_PATH_RE = re.compile(r"\b[A-Za-z]:\\[^\s]+")
_UNIX_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])/(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]*")
_DEFANG_DOMAIN_RE = re.compile(
    r"\b[A-Za-z0-9-]+(?:\[\.\][A-Za-z0-9-]+)+\b",
    re.IGNORECASE,
)
_PLAIN_DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9-]+\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|tk|cc|pw|gov|edu|uk|de|fr|es|it|pt)\b",
    re.IGNORECASE,
)
_MD_TABLE_RULE_RE = re.compile(r"^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-*:?\s*\|?\s*$", re.MULTILINE)
_REPEATED_PIPES_RE = re.compile(r"\|{2,}")

# Tokens that legitimately mix letters and digits in CTI reports.
_BENIGN_ALNUM_RE = re.compile(
    r"^(?:"
    r"2fa|mfa|c2|p2p|b2b|ipv[46]|tls1(?:\.\d)?|sslv?[23]|http[23]|"
    r"v\d+(?:\.\d+)*|q[1-4]|h[12]|win(?:32|64)|x(?:64|86)|"
    r"sha-?(?:1|256|384|512)|md5|crc32|utf-?(?:8|16|32)|base(?:32|64)|"
    r"apt\d+|unc\d+|fin\d+|ta\d+|l\d+|s\d+|k\d+|r\d+"
    r")$",
    re.IGNORECASE,
)

# Noisy punctuation commonly produced by broken OCR.
_OCR_NOISE_CHARS: frozenset[str] = frozenset("~^§¤¦¬`#@%$*_\\")
_VOWELS: frozenset[str] = frozenset("aeiouyàáâãäåæèéêëìíîïòóôõöøùúûüýÿœ")

# Ukrainian-specific Cyrillic letters distinguishing uk from ru.
_UKRAINIAN_LETTERS: frozenset[str] = frozenset("їєіґЇЄІҐ")

# High-precision Latin-script stopwords / function words.
_STOPWORDS: dict[str, frozenset[str]] = {
    "en": frozenset({
        "the", "and", "that", "this", "with", "from", "for", "are", "was", "were",
        "have", "has", "had", "not", "but", "which", "their", "they", "been", "into",
        "through", "during", "before", "after", "using", "used", "also", "more", "most",
        "other", "some", "such", "than", "then", "these", "those", "when", "where",
        "while", "will", "would", "could", "should", "may", "can", "about", "across",
        "between", "against", "under", "over", "its", "his", "her", "our", "your",
        "any", "all", "both", "each", "report", "threat", "actor", "attack", "malware",
        "payload", "command", "control", "network", "server", "campaign", "observed",
        "indicator", "indicators", "compromise", "description", "evidence", "target",
        "targets", "targeted", "activity", "analysis", "system", "systems", "file",
        "files", "domain", "domains", "address", "addresses", "access", "technique",
    }),
    "fr": frozenset({
        "le", "la", "les", "un", "une", "des", "du", "au", "aux", "et", "est", "sont",
        "dans", "pour", "par", "sur", "avec", "sans", "plus", "pas", "que", "qui",
        "dont", "mais", "ou", "donc", "ni", "car", "ce", "cet", "cette", "ces", "son",
        "sa", "ses", "leur", "leurs", "notre", "nos", "votre", "vos", "nous", "vous",
        "ils", "elles", "elle", "ont", "été", "être", "avoir", "fait", "aussi", "comme",
        "ainsi", "entre", "vers", "après", "avant", "depuis", "pendant", "selon", "sous",
        "tout", "tous", "toute", "toutes", "même", "autre", "autres", "deux", "peut",
        "peuvent", "très", "bien", "encore", "lors", "chez", "contre", "rapport",
        "menace", "attaque", "logiciel", "malveillant", "campagne", "analyse", "réseau",
        "système", "données", "indicateur", "indicateurs", "compromission", "sécurité",
        "cible", "cibles", "observé", "observée", "utilisé", "utilisée", "groupe",
    }),
    "de": frozenset({
        "der", "die", "das", "den", "dem", "des", "ein", "eine", "einer", "eines",
        "einem", "einen", "und", "oder", "aber", "nicht", "ist", "sind", "war", "waren",
        "hat", "haben", "wird", "werden", "wurde", "wurden", "kann", "können", "mit",
        "von", "für", "auf", "aus", "bei", "nach", "über", "unter", "durch", "gegen",
        "ohne", "zwischen", "während", "sowie", "auch", "noch", "nur", "schon", "sehr",
        "mehr", "als", "wie", "wenn", "dass", "weil", "sich", "sie", "wir", "ihr",
        "sein", "seine", "ihre", "diese", "dieser", "dieses", "diesem", "diesen",
        "zum", "zur", "vom", "beim", "im", "in", "an", "zu", "um", "bericht", "angriff",
        "schadsoftware", "netzwerk", "systeme", "hinweise", "bedrohung", "gruppe",
    }),
    "es": frozenset({
        "el", "la", "los", "las", "un", "una", "unos", "unas", "del", "al", "y", "o",
        "que", "en", "de", "por", "para", "con", "sin", "sobre", "entre", "desde",
        "hasta", "contra", "durante", "según", "hacia", "como", "más", "pero", "no",
        "sí", "es", "son", "fue", "fueron", "está", "están", "ha", "han", "había",
        "ser", "estar", "tiene", "tienen", "este", "esta", "estos", "estas", "ese",
        "esa", "su", "sus", "nos", "también", "muy", "todo", "todos", "toda", "todas",
        "otro", "otra", "otros", "otras", "donde", "cuando", "cual", "cuales", "quien",
        "informe", "amenaza", "ataque", "campaña", "análisis", "red", "sistemas",
        "datos", "indicador", "indicadores", "compromiso", "seguridad", "grupo",
    }),
    "it": frozenset({
        "il", "lo", "la", "i", "gli", "le", "un", "uno", "una", "del", "dello", "della",
        "dei", "degli", "delle", "al", "allo", "alla", "ai", "agli", "alle", "dal",
        "dalla", "nel", "nella", "nei", "nelle", "sul", "sulla", "di", "a", "da", "in",
        "con", "su", "per", "tra", "fra", "e", "o", "ma", "che", "non", "è", "sono",
        "era", "erano", "stato", "stata", "stati", "state", "ha", "hanno", "come",
        "più", "anche", "perché", "quando", "dove", "quale", "questo", "questa",
        "questi", "queste", "quello", "quella", "suo", "sua", "loro", "tutto", "tutti",
        "dopo", "prima", "durante", "senza", "contro", "rapporto", "minaccia", "attacco",
        "analisi", "rete", "sistemi", "dati", "sicurezza", "campagna", "gruppo",
    }),
    "pt": frozenset({
        "o", "a", "os", "as", "um", "uma", "uns", "umas", "do", "da", "dos", "das",
        "no", "na", "nos", "nas", "ao", "à", "aos", "às", "pelo", "pela", "de", "em",
        "por", "para", "com", "sem", "sobre", "entre", "desde", "até", "contra",
        "durante", "segundo", "como", "mais", "mas", "não", "sim", "é", "são", "foi",
        "foram", "está", "estão", "tem", "têm", "ser", "estar", "que", "se", "eu",
        "este", "esta", "estes", "estas", "esse", "essa", "seu", "sua", "seus", "suas",
        "também", "muito", "todo", "todos", "toda", "todas", "outro", "outra", "outros",
        "onde", "quando", "qual", "quais", "relatório", "ameaça", "ataque", "campanha",
        "análise", "rede", "sistemas", "dados", "segurança", "grupo", "indicadores",
    }),
}

# French elision prefixes detected on scoring copy after apostrophe normalization.
_FR_ELISION_RE = re.compile(r"\b(?:l|d|n|qu|c|j|s|m|t|jusqu|lorsqu|puisqu)'[a-zàâäçéèêëîïôöùûüœ]", re.IGNORECASE)

# Distinctive diacritics per Latin language.
_DIACRITICS: dict[str, frozenset[str]] = {
    "en": frozenset(),
    "fr": frozenset("éèêëçàùûôîïœâ"),
    "de": frozenset("äöüß"),
    "es": frozenset("ñ¿¡áéíóúü"),
    "it": frozenset("àèéìòù"),
    "pt": frozenset("ãõçáàâéêíóôú"),
}

# Compact character-trigram profiles (top high-signal trigrams, ranked).
_TRIGRAM_PROFILES: dict[str, tuple[str, ...]] = {
    "en": (
        "the", " th", "he ", "ing", "and", "nd ", " an", "ion", "tio", "ed ",
        "er ", "es ", " to", "to ", " in", "in ", "is ", "of ", " of", "on ",
        "ent", "ati", "for", "re ", "tha", "hat", "ter", "ate", "al ", "or ",
        "ith", "wit", " wi", "en ", "as ", " co", "con", "are", "was", "fro",
        "rom", "om ", "st ", "ve ", "ted", "ver", "pro", "ser", "mal", "att",
        "ack", "act", "cti", "rep", "por", "ort", "sec", "ind", "dic", "has",
    ),
    "fr": (
        "ent", "es ", "le ", " de", "de ", "on ", "les", "des", "ion", "tio",
        " la", "la ", "re ", "en ", "nt ", "et ", " le", "un ", "une", "ur ",
        "par", "eur", "men", "eme", "ati", "ous", "ant", "que", " qu", "ue ",
        "est", "st ", "ans", "dan", " da", "ns ", "pou", "our", "ave", "vec",
        "ec ", "sur", " su", "se ", "te ", "ne ", "ait", "iss", "sse", "con",
        " co", "pro", "mal", "rap", "app", "ort", "é ", "aux", "son", "ont",
    ),
    "de": (
        "der", "en ", "die", "ein", "und", "sch", "ich", "er ", "den", "ung",
        "cht", "che", "ver", "gen", "ber", "eit", "ste", "ter", "ent", "ind",
        "nd ", " de", " di", " ei", " un", "ine", "ge ", "te ", "es ", "in ",
        " zu", "mit", "für", "von", "auf", "aus", "bei", "nac", "ach", "uch",
        "wir", "ird", "wur", "urd", "rde", "sic", "ang", "ngr", "gri", "rif",
        "iff", "mal", "net", "etw", "twe", "wer", "erk", "sys", "yst", "das",
    ),
    "es": (
        "de ", " de", "la ", " la", "en ", "el ", "os ", "es ", "as ", "ion",
        "ció", "ent", "ado", "est", "con", "que", " qu", "ue ", "los", "las",
        "un ", "una", "del", " el", " po", "por", "par", "ara", "ra ", " co",
        "pro", "com", "res", "nte", "sta", "ada", "ida", "ien", "ero", "aci",
        "dad", "des", "ser", "men", "ero", "ama", "ata", "taq", "aqu", "inf",
        "for", "orm", "rme", "ame", "ena", "naz", "aza", "gru", "rup", "upo",
    ),
    "it": (
        "di ", " di", "la ", "che", "ion", "zio", "ent", "to ", "re ", "no ",
        "del", "ell", "lla", "per", "con", "una", "un ", " il", "il ", "gli",
        " le", "le ", "in ", " in", " si", "are", "ato", "ata", "ati", "ate",
        "nte", "ere", "ess", "sta", "sti", "ste", "pro", "com", "tra", "fra",
        "non", "ono", "ann", "nno", "min", "ina", "nac", "acc", "att", "tac",
        "cco", "rap", "app", "por", "ort", "rto", "ret", "ete", "sis", "ist",
    ),
    "pt": (
        "de ", " de", "os ", "as ", "do ", "da ", "em ", "en ", "ent", "que",
        " qu", "ue ", "com", "par", "ara", "por", "est", "con", "ão ", "ção",
        "ões", "dos", "das", "uma", "um ", " no", "na ", " se", "nte", "ado",
        "ada", "ido", "ida", "res", "pro", "men", "aci", "dad", "ade", "ver",
        "ser", "ter", "sta", "ais", "mai", "tam", "amb", "mbé", "bém", "for",
        "ata", "taq", "aqu", "rel", "ela", "lat", "ató", "tór", "óri", "rio",
    ),
}

# Precomputed trigram weight tables (higher rank = higher weight).
_TRIGRAM_WEIGHTS: dict[str, dict[str, float]] = {}
for _lang, _trigrams in _TRIGRAM_PROFILES.items():
    _weights: dict[str, float] = {}
    _total = len(_trigrams)
    for _idx, _tg in enumerate(_trigrams):
        _w = float(_total - _idx) / float(_total)
        if _tg not in _weights or _w > _weights[_tg]:
            _weights[_tg] = _w
    _TRIGRAM_WEIGHTS[_lang] = _weights


@dataclass(frozen=True)
class SegmentLanguageSpan:
    """Language detection result for a single contiguous slice of the source text.

    Attributes:
        start: Inclusive start character offset into the original source text.
        end: Exclusive end character offset into the original source text.
        language: Detected BCP-47-like language code, or ``"unknown"``.
        confidence: Deterministic confidence score in ``[0.0, 1.0]``.
        is_short: Whether the segment had too little prose to classify reliably.
        is_poor_ocr: Whether the segment looked like garbled/noisy OCR text.
        char_count: Count of alphabetic characters in the sanitized scoring copy.
        alpha_token_count: Count of alphabetic tokens in the sanitized scoring copy.
        scores: Per-language raw scoring map rounded to 4 decimals.
    """

    start: int
    end: int
    language: str
    confidence: float
    is_short: bool
    is_poor_ocr: bool
    char_count: int
    alpha_token_count: int
    scores: dict[str, float]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this span."""
        return {
            "start": self.start,
            "end": self.end,
            "language": self.language,
            "confidence": self.confidence,
            "is_short": self.is_short,
            "is_poor_ocr": self.is_poor_ocr,
            "char_count": self.char_count,
            "alpha_token_count": self.alpha_token_count,
            "scores": dict(self.scores),
        }


@dataclass(frozen=True)
class LanguageDetectionResult:
    """Document-level and per-segment language detection result (#685).

    Attributes:
        language: Global language code (``"en"``, ``"fr"``, ..., ``"mixed"``, or ``"unknown"``).
        confidence: Deterministic global confidence score in ``[0.0, 1.0]``.
        method: Detection method actually executed (e.g. ``"trigram_stopword_v1"``).
        is_mixed: True when at least two languages meet ``mixed_threshold``.
        is_unknown: True when no segment could be classified reliably.
        is_short: True when the document has insufficient prose to classify reliably.
        is_poor_ocr: True when poor/garbled OCR prevented reliable classification.
        secondary_languages: Ordered tuple of secondary languages (or all languages when mixed).
        language_shares: Share of classified alphabetic characters per language, descending.
        segments: Tuple of :class:`SegmentLanguageSpan` values with exact source offsets.
        warnings: Actionable English warnings describing extraction-scope limitations.
        refused: Always ``False``; CTIParsor warns rather than refusing reports systematically.
        fallback_used: True when a requested optional backend was unavailable.
        fallback_reason: Human-readable fallback explanation when ``fallback_used`` is True.
    """

    language: str
    confidence: float
    method: str
    is_mixed: bool
    is_unknown: bool
    is_short: bool
    is_poor_ocr: bool
    secondary_languages: tuple[str, ...]
    language_shares: dict[str, float]
    segments: tuple[SegmentLanguageSpan, ...]
    warnings: tuple[str, ...]
    refused: bool
    fallback_used: bool
    fallback_reason: str | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this result."""
        return {
            "language": self.language,
            "confidence": self.confidence,
            "method": self.method,
            "is_mixed": self.is_mixed,
            "is_unknown": self.is_unknown,
            "is_short": self.is_short,
            "is_poor_ocr": self.is_poor_ocr,
            "secondary_languages": list(self.secondary_languages),
            "language_shares": dict(self.language_shares),
            "segments": [span.to_dict() for span in self.segments],
            "warnings": list(self.warnings),
            "refused": self.refused,
            "fallback_used": self.fallback_used,
            "fallback_reason": self.fallback_reason,
        }


def _line_kind(line: str) -> str:
    """Classify a single non-blank line as ``'table'`` or ``'prose'``."""
    stripped = line.lstrip()
    if stripped.startswith("|") or line.count("|") >= 2 or "\t" in line:
        return "table"
    return "prose"


def _split_segments(text: str) -> list[tuple[int, int, str]]:
    """Split ``text`` into contiguous prose or table segments preserving exact offsets.

    Returns a list of ``(start, end, kind)`` tuples such that ``text[start:end]``
    is always the untouched original slice.
    """
    segments: list[tuple[int, int, str]] = []
    cur_start: int | None = None
    cur_end = 0
    cur_kind = ""

    for match in _NON_BLANK_LINE_RE.finditer(text):
        line = match.group(0)
        if not line.strip():
            # Whitespace-only line acts as a blank-line separator.
            if cur_start is not None:
                segments.append((cur_start, cur_end, cur_kind))
                cur_start = None
            continue

        start, end = match.span()
        kind = _line_kind(line)

        if cur_start is None:
            cur_start, cur_end, cur_kind = start, end, kind
            continue

        gap = text[cur_end:start]
        has_blank_line = gap.count("\n") >= 2
        if has_blank_line or kind != cur_kind:
            segments.append((cur_start, cur_end, cur_kind))
            cur_start, cur_end, cur_kind = start, end, kind
        else:
            cur_end = end

    if cur_start is not None:
        segments.append((cur_start, cur_end, cur_kind))

    return segments


def _sanitize_for_scoring(segment_text: str, *, is_table: bool) -> str:
    """Build a temporary scoring copy with CTI IoCs and table borders stripped.

    The original source text is never modified.
    """
    cleaned = segment_text.translate(_APOSTROPHE_TRANS)
    if is_table:
        cleaned = _MD_TABLE_RULE_RE.sub(" ", cleaned)
    for pattern in (
        _URL_RE,
        _EMAIL_RE,
        _CVE_RE,
        _ATTACK_ID_RE,
        _WIN_PATH_RE,
        _UNIX_PATH_RE,
        _IPV6_RE,
        _IPV4_RE,
        _HASH_RE,
        _HEX_LITERAL_RE,
        _DEFANG_DOMAIN_RE,
        _PLAIN_DOMAIN_RE,
    ):
        cleaned = pattern.sub(" ", cleaned)
    if is_table:
        # Remove isolated markdown/CSV table pipes without erasing repeated-pipe OCR noise.
        cleaned = re.sub(r"(?<!\|)\|(?!\|)", " ", cleaned)
        cleaned = cleaned.replace("\t", " ")
    return cleaned


def _script_counts(text: str) -> dict[str, int]:
    """Count alphabetic characters by broad script family."""
    counts = {"latin": 0, "cyrillic": 0, "han": 0, "kana": 0, "hangul": 0, "arabic": 0, "other": 0}
    for ch in text:
        if not ch.isalpha():
            continue
        code = ord(ch)
        if 0x0400 <= code <= 0x04FF:
            counts["cyrillic"] += 1
        elif 0x3040 <= code <= 0x30FF:
            counts["kana"] += 1
        elif 0x4E00 <= code <= 0x9FFF:
            counts["han"] += 1
        elif 0xAC00 <= code <= 0xD7AF:
            counts["hangul"] += 1
        elif 0x0600 <= code <= 0x06FF:
            counts["arabic"] += 1
        elif "LATIN" in unicodedata.name(ch, ""):
            counts["latin"] += 1
        else:
            counts["other"] += 1
    return counts


def _detect_poor_ocr(scoring_text: str, alpha_tokens: list[str], script_counts: dict[str, int]) -> bool:
    """Heuristically flag garbled or noisy OCR text on the sanitized scoring copy."""
    raw_tokens = _RAW_TOKEN_RE.findall(scoring_text)
    if not raw_tokens:
        return False

    non_space = "".join(raw_tokens)
    non_space_len = len(non_space)

    # 1. Mixed alphanumeric gibberish tokens (e.g. "Th3", "r3p0rt", "0cr_err", "x9z").
    mixed_count = 0
    for tok in raw_tokens:
        stripped = tok.strip(".,;:!?()[]{}\"'`<>|\\/-_=+*")
        if not stripped:
            continue
        if _BENIGN_ALNUM_RE.match(stripped):
            continue
        has_alpha = any(ch.isalpha() for ch in stripped)
        has_digit = any(ch.isdigit() for ch in stripped)
        if has_alpha and has_digit:
            mixed_count += 1

    if len(raw_tokens) >= 4 and (mixed_count / len(raw_tokens)) >= 0.25:
        return True

    # 2. High ratio of noisy OCR symbols or repeated pipe artifacts.
    noise_chars = sum(1 for ch in non_space if ch in _OCR_NOISE_CHARS)
    repeated_pipe_chars = sum(len(m.group(0)) for m in _REPEATED_PIPES_RE.finditer(scoring_text))
    total_noise = noise_chars + repeated_pipe_chars
    if non_space_len >= 12 and (total_noise / non_space_len) >= 0.12:
        return True

    # 3. Abnormal vowel plausibility on Latin-script text.
    latin_count = script_counts["latin"]
    total_alpha = sum(script_counts.values())
    if latin_count >= 15 and total_alpha > 0 and (latin_count / total_alpha) >= 0.70:
        multi_tokens = [tok.lower() for tok in alpha_tokens if len(tok) >= 2]
        if len(multi_tokens) >= 4:
            vowel_bearing = sum(1 for tok in multi_tokens if any(ch in _VOWELS for ch in tok))
            vowel_chars = sum(1 for ch in scoring_text.lower() if ch in _VOWELS)
            if (vowel_bearing / len(multi_tokens)) < 0.55 or (vowel_chars / latin_count) < 0.16:
                return True

    # 4. Heavily fragmented single-character output (e.g. "T h e r e p o r t").
    if len(alpha_tokens) >= 8:
        single_chars = sum(1 for tok in alpha_tokens if len(tok) == 1)
        if (single_chars / len(alpha_tokens)) >= 0.65:
            return True

    return False


def _score_latin(scoring_text: str, alpha_tokens: list[str], method: str) -> dict[str, float]:
    """Score a Latin-script segment against supported Latin languages."""
    lowered = scoring_text.lower()
    lower_tokens = [tok.lower() for tok in alpha_tokens]
    token_count = len(lower_tokens)

    scores: dict[str, float] = {lang: 0.0 for lang in _LATIN_LANGUAGES}
    if token_count == 0:
        return scores

    if method == "script_only":
        return scores

    # Stopword density score.
    for lang in _LATIN_LANGUAGES:
        sw = _STOPWORDS[lang]
        hits = sum(1 for tok in lower_tokens if tok in sw)
        scores[lang] += (hits / token_count) * 1.4

    # French elision bonus (l', d', n', qu', c', j', s', m', t').
    elisions = len(_FR_ELISION_RE.findall(lowered))
    if elisions:
        scores["fr"] += min(0.65, (elisions / max(token_count, 1)) * 2.5)

    if method == "stopword_only":
        return {lang: round(val, 4) for lang, val in scores.items()}

    # Diacritic clues (only active in full trigram_stopword_v1).
    alpha_chars = [ch for ch in lowered if ch.isalpha()]
    alpha_len = max(len(alpha_chars), 1)
    for lang in _LATIN_LANGUAGES:
        diac = _DIACRITICS[lang]
        if not diac:
            continue
        hits = sum(1 for ch in alpha_chars if ch in diac)
        if hits:
            scores[lang] += min(0.45, (hits / alpha_len) * 3.5)

    # Character trigram cosine similarity.
    padded = " " + re.sub(r"\s+", " ", re.sub(r"[^a-zàáâãäåæèéêëìíîïòóôõöøùúûüýÿœçñß' ]+", " ", lowered)).strip() + " "
    if len(padded) >= 4:
        counts = Counter(padded[i : i + 3] for i in range(len(padded) - 2))
        norm_doc = math.sqrt(sum(v * v for v in counts.values()))
        if norm_doc > 0.0:
            for lang in _LATIN_LANGUAGES:
                weights = _TRIGRAM_WEIGHTS[lang]
                dot = sum(counts[tg] * w for tg, w in weights.items() if tg in counts)
                norm_prof = math.sqrt(sum(w * w for w in weights.values()))
                sim = dot / (norm_doc * norm_prof) if norm_prof > 0.0 else 0.0
                scores[lang] += sim * 1.1

    return {lang: round(val, 4) for lang, val in scores.items()}


def _classify_segment(
    text: str,
    start: int,
    end: int,
    kind: str,
    *,
    method: str,
    min_chars: int,
    min_alpha_tokens: int,
) -> SegmentLanguageSpan:
    """Classify a single contiguous segment while preserving exact offsets."""
    raw_slice = text[start:end]
    scoring = _sanitize_for_scoring(raw_slice, is_table=(kind == "table"))
    scripts = _script_counts(scoring)
    char_count = sum(scripts.values())
    alpha_tokens = _ALPHA_TOKEN_RE.findall(scoring)

    cjk_chars = scripts["han"] + scripts["kana"] + scripts["hangul"]
    is_cjk_dominant = char_count > 0 and (cjk_chars / char_count) >= 0.50
    effective_token_count = cjk_chars if is_cjk_dominant else len(alpha_tokens)
    effective_min_chars = max(12, min_chars // 2) if is_cjk_dominant else min_chars

    is_poor_ocr = _detect_poor_ocr(scoring, alpha_tokens, scripts)
    is_short = (char_count < effective_min_chars) or (effective_token_count < min_alpha_tokens)

    if is_poor_ocr:
        return SegmentLanguageSpan(
            start=start,
            end=end,
            language=UNKNOWN_LANGUAGE,
            confidence=0.15,
            is_short=is_short,
            is_poor_ocr=True,
            char_count=char_count,
            alpha_token_count=effective_token_count,
            scores={},
        )

    if is_short or char_count == 0:
        return SegmentLanguageSpan(
            start=start,
            end=end,
            language=UNKNOWN_LANGUAGE,
            confidence=0.2 if char_count > 0 else 0.0,
            is_short=True,
            is_poor_ocr=False,
            char_count=char_count,
            alpha_token_count=effective_token_count,
            scores={},
        )

    # Check non-Latin scripts first (works across builtin, stopword_only, script_only).
    cyr_share = scripts["cyrillic"] / char_count
    han_kana_share = (scripts["han"] + scripts["kana"]) / char_count
    hangul_share = scripts["hangul"] / char_count
    arabic_share = scripts["arabic"] / char_count

    if cyr_share >= 0.50:
        has_uk = any(ch in _UKRAINIAN_LETTERS for ch in scoring)
        lang = "uk" if has_uk else "ru"
        conf = round(min(0.99, 0.72 + 0.27 * cyr_share), 4)
        return SegmentLanguageSpan(
            start=start,
            end=end,
            language=lang,
            confidence=conf,
            is_short=False,
            is_poor_ocr=False,
            char_count=char_count,
            alpha_token_count=effective_token_count,
            scores={lang: round(cyr_share, 4)},
        )

    if han_kana_share >= 0.50:
        lang = "ja" if scripts["kana"] >= max(2, int(0.08 * (scripts["han"] + scripts["kana"]))) else "zh"
        conf = round(min(0.99, 0.72 + 0.27 * han_kana_share), 4)
        return SegmentLanguageSpan(
            start=start,
            end=end,
            language=lang,
            confidence=conf,
            is_short=False,
            is_poor_ocr=False,
            char_count=char_count,
            alpha_token_count=effective_token_count,
            scores={lang: round(han_kana_share, 4)},
        )

    if hangul_share >= 0.50:
        conf = round(min(0.99, 0.72 + 0.27 * hangul_share), 4)
        return SegmentLanguageSpan(
            start=start,
            end=end,
            language="ko",
            confidence=conf,
            is_short=False,
            is_poor_ocr=False,
            char_count=char_count,
            alpha_token_count=effective_token_count,
            scores={"ko": round(hangul_share, 4)},
        )

    if arabic_share >= 0.50:
        conf = round(min(0.99, 0.72 + 0.27 * arabic_share), 4)
        return SegmentLanguageSpan(
            start=start,
            end=end,
            language="ar",
            confidence=conf,
            is_short=False,
            is_poor_ocr=False,
            char_count=char_count,
            alpha_token_count=effective_token_count,
            scores={"ar": round(arabic_share, 4)},
        )

    # Latin-script languages.
    if method == "script_only":
        return SegmentLanguageSpan(
            start=start,
            end=end,
            language=UNKNOWN_LANGUAGE,
            confidence=0.25,
            is_short=False,
            is_poor_ocr=False,
            char_count=char_count,
            alpha_token_count=effective_token_count,
            scores={},
        )

    scores = _score_latin(scoring, alpha_tokens, method)
    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
    best_lang, best_score = ranked[0]
    second_score = ranked[1][1] if len(ranked) > 1 else 0.0
    total_score = sum(max(0.0, s) for s in scores.values())

    min_score = 0.14 if method == "stopword_only" else 0.20
    margin = best_score - second_score
    if best_score < min_score or (second_score > 0.0 and margin < 0.03):
        return SegmentLanguageSpan(
            start=start,
            end=end,
            language=UNKNOWN_LANGUAGE,
            confidence=round(min(0.35, best_score), 4),
            is_short=False,
            is_poor_ocr=False,
            char_count=char_count,
            alpha_token_count=effective_token_count,
            scores=scores,
        )

    share = best_score / total_score if total_score > 0.0 else 0.0
    margin_ratio = margin / best_score if best_score > 0.0 else 0.0
    conf = round(min(0.99, max(0.35, 0.30 + 0.38 * share + 0.34 * margin_ratio)), 4)

    return SegmentLanguageSpan(
        start=start,
        end=end,
        language=best_lang,
        confidence=conf,
        is_short=False,
        is_poor_ocr=False,
        char_count=char_count,
        alpha_token_count=effective_token_count,
        scores=scores,
    )


def _build_warnings(
    *,
    language: str,
    is_mixed: bool,
    is_unknown: bool,
    is_short: bool,
    is_poor_ocr: bool,
    secondary_languages: tuple[str, ...],
    any_poor_ocr_segment: bool,
    fallback_reason: str | None,
) -> tuple[str, ...]:
    """Generate actionable English extraction-scope warnings without refusing."""
    warnings: list[str] = []

    if fallback_reason is not None:
        warnings.append(f"Language detector fallback used: {fallback_reason}.")

    if is_unknown:
        reasons: list[str] = []
        if is_poor_ocr:
            reasons.append("poor OCR quality (see #679)")
        if is_short:
            reasons.append("insufficient prose length or IoC-only content")
        reason_text = ", ".join(reasons) if reasons else "ambiguous lexical signal"
        warnings.append(
            f"Document language could not be reliably determined ({reason_text}). "
            "CTIParsor extraction, NER, and rules are qualified for English only; "
            "review extracted objects manually."
        )
    elif is_mixed:
        langs = ", ".join(secondary_languages)
        warnings.append(
            f"Mixed-language report detected ({langs}). "
            "CTIParsor extraction, NER, and rules are qualified for English only; "
            "non-English segments are not guaranteed to extract accurately and require review."
        )
    elif language not in SUPPORTED_QUALIFIED_LANGUAGES:
        warnings.append(
            f"Detected language '{language}' is outside CTIParsor's qualified English scope ('en'). "
            "Extraction continues without refusal, but NER and rule quality are not promised for "
            "non-English reports; review extracted objects manually."
        )
    elif secondary_languages:
        local_langs = ", ".join(secondary_languages)
        warnings.append(
            f"English report contains local non-English segment(s) ({local_langs}). "
            "CTIParsor extraction, NER, and rules are qualified for English only; "
            "inspect the flagged spans during review."
        )

    if any_poor_ocr_segment and not (is_unknown and is_poor_ocr):
        warnings.append(
            "One or more segments show poor OCR quality (see #679), which may degrade both "
            "language detection and downstream entity extraction."
        )

    return tuple(warnings)


def detect_language(
    text: str,
    *,
    detector_backend: str = "builtin",
    min_chars: int = 40,
    min_alpha_tokens: int = 6,
    mixed_threshold: float = 0.20,
) -> LanguageDetectionResult:
    """Detect the document and per-segment languages of ``text`` without mutating it.

    Args:
        text: Input report text.  Never modified; every segment span references
            exact ``(start, end)`` character offsets into this string.
        detector_backend: Built-in backend (``"builtin"``, ``"stopword_only"``,
            or ``"script_only"``) or an optional external backend name.  If an
            optional backend is unavailable, execution cleanly falls back to
            :data:`DEFAULT_METHOD`.
        min_chars: Minimum alphabetic character count for reliable Latin-script
            classification.
        min_alpha_tokens: Minimum alphabetic token count for reliable
            classification.
        mixed_threshold: Minimum share of classified alphabetic characters
            required for each language when classifying a document as
            ``"mixed"`` (at least two languages must meet this threshold).

    Returns:
        A frozen :class:`LanguageDetectionResult` with global classification,
        exact segment spans, language shares, and actionable English warnings.
        ``refused`` is always ``False``.
    """
    fallback_used = False
    fallback_reason: str | None = None
    if detector_backend in _BUILTIN_BACKENDS:
        method = _BUILTIN_BACKENDS[detector_backend]
    else:
        method = DEFAULT_METHOD
        fallback_used = True
        fallback_reason = f"optional backend {detector_backend!r} unavailable; fell back to {DEFAULT_METHOD}"

    raw_segments = _split_segments(text)
    spans = tuple(
        _classify_segment(
            text,
            start,
            end,
            kind,
            method=method,
            min_chars=min_chars,
            min_alpha_tokens=min_alpha_tokens,
        )
        for start, end, kind in raw_segments
    )

    known_weights: dict[str, int] = {}
    known_conf_sum: dict[str, float] = {}
    for span in spans:
        if span.language != UNKNOWN_LANGUAGE and span.char_count > 0:
            known_weights[span.language] = known_weights.get(span.language, 0) + span.char_count
            known_conf_sum[span.language] = (
                known_conf_sum.get(span.language, 0.0) + span.confidence * span.char_count
            )

    total_chars = sum(span.char_count for span in spans)
    total_tokens = sum(span.alpha_token_count for span in spans)
    any_poor_ocr = any(span.is_poor_ocr for span in spans)
    poor_ocr_chars = sum(span.char_count for span in spans if span.is_poor_ocr)
    total_known_chars = sum(known_weights.values())

    if total_known_chars == 0:
        is_poor_ocr = any_poor_ocr and (poor_ocr_chars > 0 or total_chars == 0)
        is_short = not is_poor_ocr and (total_chars < min_chars or total_tokens < min_alpha_tokens)
        if not spans:
            is_short = True
            conf = 0.0
        else:
            conf = round(min(0.30, max(span.confidence for span in spans)), 4)

        warnings = _build_warnings(
            language=UNKNOWN_LANGUAGE,
            is_mixed=False,
            is_unknown=True,
            is_short=is_short,
            is_poor_ocr=is_poor_ocr,
            secondary_languages=(),
            any_poor_ocr_segment=any_poor_ocr,
            fallback_reason=fallback_reason,
        )
        return LanguageDetectionResult(
            language=UNKNOWN_LANGUAGE,
            confidence=conf,
            method=method,
            is_mixed=False,
            is_unknown=True,
            is_short=is_short,
            is_poor_ocr=is_poor_ocr,
            secondary_languages=(),
            language_shares={},
            segments=spans,
            warnings=warnings,
            refused=False,
            fallback_used=fallback_used,
            fallback_reason=fallback_reason,
        )

    ordered_langs = sorted(known_weights.items(), key=lambda kv: (-kv[1], kv[0]))
    language_shares: dict[str, float] = {
        lang: round(weight / total_known_chars, 4) for lang, weight in ordered_langs
    }

    langs_above_threshold = [lang for lang, share in language_shares.items() if share >= mixed_threshold]
    if len(langs_above_threshold) >= 2:
        language = MIXED_LANGUAGE
        is_mixed = True
        secondary_languages = tuple(language_shares.keys())
        weighted_conf = sum(known_conf_sum.values()) / total_known_chars
        conf = round(min(0.99, weighted_conf), 4)
    else:
        language = ordered_langs[0][0]
        is_mixed = False
        secondary_languages = tuple(lang for lang, _ in ordered_langs[1:])
        dom_weight = known_weights[language]
        conf = round(min(0.99, known_conf_sum[language] / dom_weight), 4)

    warnings = _build_warnings(
        language=language,
        is_mixed=is_mixed,
        is_unknown=False,
        is_short=False,
        is_poor_ocr=False,
        secondary_languages=secondary_languages,
        any_poor_ocr_segment=any_poor_ocr,
        fallback_reason=fallback_reason,
    )
    return LanguageDetectionResult(
        language=language,
        confidence=conf,
        method=method,
        is_mixed=is_mixed,
        is_unknown=False,
        is_short=False,
        is_poor_ocr=False,
        secondary_languages=secondary_languages,
        language_shares=language_shares,
        segments=spans,
        warnings=warnings,
        refused=False,
        fallback_used=fallback_used,
        fallback_reason=fallback_reason,
    )
