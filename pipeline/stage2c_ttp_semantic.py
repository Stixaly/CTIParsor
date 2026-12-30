"""
Stage 2c — Semantic TTP Detection.

Uses sentence-transformers to find MITRE ATT&CK techniques referenced in a
document *without relying on exact name or ID matches*.

How it works:
  1. Split the document into candidate sentences likely to describe adversary behaviour
     (filtered by a keyword allowlist — reduces noise and cost).
  2. Embed each candidate sentence with the configured model.
  3. Compare against pre-computed embeddings of all 1,531 MITRE technique descriptions.
  4. Return techniques whose cosine similarity exceeds the confidence threshold.

Embedding model (configurable via TTP_EMBEDDING_MODEL in .env):
  Default: all-MiniLM-L6-v2 (80 MB, general English, 384-dim)
  Recommended: ehsanaghaei/SecureBERT-Plus (500 MB, security-domain, 768-dim)
    → +8-12% TTP F1 on cybersecurity text  [CTiKG — Windsor 2025 — ADR-004 P1-A]
  After changing TTP_EMBEDDING_MODEL, rebuild cache:
    python scripts/build_indexes.py --only embeddings

Confidence tiers (Arazzi et al. 2023 §8 — ATHRNN, TTPpredictor findings).
Thresholds are MODEL-SPECIFIC (different embedders have different cosine
distributions) and resolved at runtime by _thresholds(); the values below are
the all-MiniLM-L6-v2 defaults:
  score ≥ high (0.62)         → high confidence   — wins over the LLM in Stage 3c
  score in [medium, high)     → medium confidence — kept only when the LLM does
                                not cover it; never overrides the LLM
  score < medium (0.48)       → discard
A 2nd technique matched to the SAME sentence is dropped unless it is within
TTP_TOP2_MARGIN of the top match (kills the dominant false-positive source).

The pre-computed embedding cache (pipeline/data/mitre_embeddings.npy + _meta.json)
is built by running:  python scripts/build_indexes.py

Outputs feed directly into all_entities in worker.py, complementing:
  Stage 2  — regex IoC extraction
  Stage 2b — MITRE gazetteer named entity matching
  Stage 2d — CyNER cybersecurity NER
  Stage 2e — GLiNER zero-shot NER
  Stage 3  — LLM enrichment (relationships, campaign, novel TTPs)
"""
from __future__ import annotations

import functools
import json
import os
import re
import string
import threading
from contextvars import ContextVar
from pathlib import Path

from models.schemas import EntityType, RawEntity
from pipeline import attack_data
from pipeline.env_flags import (
    bounded_number,
    env_bool,
    env_bounded_float,
    env_bounded_int,
    number_bound_problem,
)
from pipeline.partial_reads import PartialRead, partial_read
from pipeline.regex_safety import PY_WHITESPACE, compile_pattern

_SKIP_HEAVY = env_bool("SKIP_HEAVY_MODELS")

# Initialize logging
from api.logging_config import get_logger

logger = get_logger(__name__)

# ── Model configuration (ADR-004 P1-A) ────────────────────────────────────────
# Override via TTP_EMBEDDING_MODEL= in .env
# Changing the model requires rebuilding the embedding cache:
#   python scripts/build_indexes.py --only embeddings
_TTP_EMBEDDING_MODEL = os.getenv("TTP_EMBEDDING_MODEL", "all-MiniLM-L6-v2")
_LEGACY_MODEL = "all-MiniLM-L6-v2"   # model used before ADR-004 (backward compat)

# Pre-computed cache paths
_DATA_DIR      = Path(__file__).parent / "data"
_EMB_PATH      = _DATA_DIR / "mitre_embeddings.npy"
_META_PATH     = _DATA_DIR / "mitre_embeddings_meta.json"
_MANIFEST_PATH = _DATA_DIR / "mitre_embeddings_manifest.json"

# ── Confidence thresholds for semantic cosine similarity (ADR-004 P1-A) ────────
# Different embedding models produce different cosine-similarity distributions,
# so a single hardcoded threshold miscalibrates whenever TTP_EMBEDDING_MODEL
# changes.  Thresholds are resolved per-model (see _thresholds()).  Calibrate a
# new model with the ATE benchmark and add a row here:
#   python tests/eval_pipeline.py --benchmark ate --stage 2c --verbose
_MODEL_THRESHOLDS: dict[str, tuple[float, float]] = {
    # model id                       (high, medium)
    "all-MiniLM-L6-v2":              (0.62, 0.48),
    # SecureBERT-Plus packs security text into a tighter, higher-similarity band,
    # so the same precision needs higher cut-points (calibrate via Phase D).
    "ehsanaghaei/SecureBERT-Plus":   (0.70, 0.58),
}
_DEFAULT_THRESHOLDS = (0.62, 0.48)

# A candidate sentence's top-1 match is only accepted alongside its top-2 match
# when the two are within this cosine margin of each other.  Beyond the margin
# the 2nd match is a weaker neighbour dragged in by the embedding and is dropped
# — this is the single biggest semantic false-positive source (ADR precision §2).
_TOP2_MARGIN = env_bounded_float("TTP_TOP2_MARGIN", default=0.05)


def _base_thresholds() -> tuple[float, float]:
    """
    The (high, medium) cosine thresholds before the env overrides: the per-model
    default table, then the thresholds recorded in the embedding manifest.
    """
    high, medium = _MODEL_THRESHOLDS.get(_active_model_name(), _DEFAULT_THRESHOLDS)

    manifest_path = attack_data.resolve(_MANIFEST_PATH)
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            t = manifest.get("thresholds")
            # Thresholds calibrated for another model's cosine distribution do not
            # apply to the model in use: only the default table's do.
            if (manifest.get("model", _LEGACY_MODEL) == _active_model_name()
                    and isinstance(t, dict) and "high" in t and "medium" in t):
                high, medium = float(t["high"]), float(t["medium"])
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            logger.warning(f"[Stage 2c] {manifest_path.name} unreadable ({exc}); "
                           f"default thresholds {high}/{medium}")
    return high, medium


_THRESHOLD_ENV = ("TTP_HIGH_THRESHOLD", "TTP_MEDIUM_THRESHOLD")


def _threshold_problems(default: tuple[float, float]) -> list[str]:
    """One sentence per TTP_HIGH_THRESHOLD / TTP_MEDIUM_THRESHOLD set to a value
    that is not a finite number in [0, 1] (#1246 — `float("nan")` used to succeed,
    and `score < nan` is always false, so every sentence emitted its best
    candidate): the default it leaves in place is the one named."""
    problems = []
    for name, applied in zip(_THRESHOLD_ENV, default, strict=True):
        raw = os.getenv(name)
        if raw and raw.strip():
            problem = number_bound_problem(name, raw)
            if problem:
                problems.append(f"{name}={raw!r} {problem}, the default {applied} applies")
    return problems


def threshold_warnings() -> list[str]:
    """The sentences _thresholds() warns about (#996), computed on each call: a
    stage reason carries them even when the warning was logged earlier."""
    return _threshold_problems(_base_thresholds())


# The warnings already logged in this process: each is logged once.
_logged_threshold_warnings: set[str] = set()


def _thresholds() -> tuple[float, float]:
    """
    Resolve (high, medium) cosine thresholds for the active embedding model.

    Resolution order (lowest → highest priority):
      1. per-model default table (_MODEL_THRESHOLDS)
      2. thresholds recorded in the embedding manifest (written by build_indexes
         for the model the cache was actually built/calibrated with)
      3. TTP_HIGH_THRESHOLD / TTP_MEDIUM_THRESHOLD env overrides (operator tuning)
    A non-numeric override is ignored, with one warning per process (#996); so
    is one that is not finite or outside [0, 1] — "nan" included (#1246).
    """
    base = _base_thresholds()
    for sentence in _threshold_problems(base):
        if sentence not in _logged_threshold_warnings:
            _logged_threshold_warnings.add(sentence)
            logger.warning(f"[Stage 2c] {sentence}")

    high, medium = base
    for index, name in enumerate(_THRESHOLD_ENV):
        raw = os.getenv(name)
        if raw and raw.strip():
            value, problem = bounded_number(name, raw.strip())
            if problem is None and value is not None:
                if index == 0:
                    high = float(value)
                else:
                    medium = float(value)
            # else: _threshold_problems has named it above (warned once)
    return high, medium


def high_confidence_threshold() -> float:
    """The high-confidence cut-point for the active model.

    Exposed so Stage 3c can tell a *high-confidence* semantic match (which should
    win over an LLM guess) apart from a *medium-confidence* candidate (which must
    not block or override the LLM)."""
    return _thresholds()[0]


# Taxonomies the semantic matcher is allowed to return, as domain values found in
# mitre_embeddings_meta.json.  ATT&CK-only by default: CAPEC describes abstract
# attack patterns rather than observed adversary behaviour, so its entries mostly
# shadow the ATT&CK technique that belongs in the bundle.
_DEFAULT_SEMANTIC_DOMAINS = "enterprise-attack,mobile-attack,ics-attack"


def _enabled_domains() -> set[str] | None:
    """Domains the semantic corpus is restricted to, or None for no restriction.

    ``TTP_SEMANTIC_DOMAINS=all`` (or an empty value) disables filtering and
    restores the full corpus including CAPEC.
    """
    raw = os.getenv("TTP_SEMANTIC_DOMAINS", _DEFAULT_SEMANTIC_DOMAINS).strip()
    if not raw or raw.lower() == "all":
        return None
    return {d.strip().lower() for d in raw.split(",") if d.strip()}

# Maximum number of TTP-keyword-filtered candidate sentences to embed.
# The cosine similarity matrix is O(n × 1531 techniques); at 800 candidates
# that's 1.2 M float operations — ~4× slower than the 200-candidate cap with
# minimal recall loss (the marginal 201st candidate scores below threshold).
# Strided sampling (every Kth sentence) ensures coverage across the full doc.
# Override via TTP_MAX_CANDIDATES= in .env.
_MAX_CANDIDATES = env_bounded_int("TTP_MAX_CANDIDATES", default=200)

# What the last _apply_candidate_cap() call read under that cap: a PartialRead
# when the cap cut, None when every candidate was kept (#940, ADR-0110).
_cap_read: ContextVar[PartialRead | None] = ContextVar("stage2c_cap_read", default=None)


def candidate_cap_partial_read() -> PartialRead | None:
    """The TTP_MAX_CANDIDATES cut of the last candidate selection, or None."""
    return _cap_read.get()

# Sentences must contain at least one of these tokens to be considered
# TTP candidates — avoids embedding every sentence in the document.
_TTP_KEYWORDS = frozenset({
    # Adversary actions
    "exploit", "exploited", "exploiting", "leveraged", "leveraging",
    "deployed", "deploying", "executed", "executing", "download", "downloaded",
    "upload", "uploaded", "inject", "injected", "persistence", "persist",
    "escalat", "lateral", "exfiltrat", "credential", "privilege",
    "reconnaissance", "enumerat", "dump", "harvest", "steal", "stole",
    "bypass", "evad", "obfuscat", "encrypt", "decrypt", "tunnel",
    "phishing", "spearphish", "spear-phish", "brute", "spray",
    "command and control", "c2", "c&c", "beacon", "callback",
    # Technique nouns
    "backdoor", "keylogger", "rootkit", "dropper", "loader",
    "shellcode", "payload", "implant", "webshell", "web shell",
    "supply chain", "watering hole", "drive-by", "man-in-the-middle",
    "man in the middle", "sql injection", "xss", "cross-site",
    "privilege escalation", "process inject", "dll inject",
    "registry", "scheduled task", "cron", "startup", "autorun",
    "mimikatz", "powershell", "wmi", "lsass", "ntds",
    "pass-the-hash", "pass the hash", "golden ticket", "kerberoast",
    "living off the land", "lolbin", "lolbas",
})

# All ATT&CK entities (techniques, tactics, sub-techniques) are typed TTP — they
# all map to the STIX 2.1 `attack-pattern` SDO, which is the only spec object for
# this concept ("technique"/"tactic" are not STIX object types).  The tactic vs
# technique distinction is preserved losslessly in the entity's mitre_id
# (TA#### = tactic, T#### = technique), which Stage 4 uses for ATT&CK URL routing.
def _etype_from_id(mitre_id: str) -> EntityType:
    return EntityType.TTP


# Hard-wrap unwrapping (ADR-0023 Phase 2).
_BULLET_CHARS = ("-", "*", "\u2022", "\u2013", "\u2014")
# PY_WHITESPACE, not `\s`, here and in the caption pattern: RE2's `\s` is ASCII
# only, and a PDF writes "1.\xa0Sent" and "Table\xa03".
_LIST_NUMBER = compile_pattern(r"^[0-9]+[.)][" + PY_WHITESPACE + "]")

# Pre-compiled patterns for text processing
_CRLF_RE = compile_pattern(r"\r\n|\r")
_NEWLINES_RE = compile_pattern(r"\n+")
_SENTENCE_SPLIT_RE = compile_pattern(r'(?<=[.!?])\s+|\n{1,}|;\s+')


def _unwrap_hard_linebreaks(text: str) -> str:
    """Join hard line breaks from PDF extraction before sentence splitting.

    Reconstructs paragraphs by joining lines the PDF layout engine wrapped,
    while preserving genuine sentence boundaries and list items.
    """
    if not isinstance(text, str):
        return ""
    text = _CRLF_RE.sub("\n", text)
    parts = _NEWLINES_RE.split(text)
    if not parts:
        return text
    out: list[str] = [parts[0]]
    # A newline inside a PDF paragraph is a hard wrap, not a sentence boundary,
    # and the run length says nothing about which it is: the ingested corpus
    # carries 237 "\n\n" runs against 2 single "\n", because every wrapped PDF
    # line arrives doubled.  Decide on content alone -- join unless the previous
    # segment actually ended a sentence, or the next one opens a list item.
    # Splitting on every newline instead produced fragments like "AI across
    # state-aligned operations -" and left only 27% of segments ending in
    # sentence punctuation; this rule brings that to 81%.
    for nxt in parts[1:]:
        prev = out[-1].rstrip()
        nxt_s = nxt.lstrip()
        ends_sentence = bool(prev) and prev[-1] in ".!?:;"
        starts_list = (
            nxt_s.startswith(_BULLET_CHARS)
            or bool(_LIST_NUMBER.match(nxt_s))
        )
        if prev and nxt_s and not ends_sentence and not starts_list:
            out[-1] = prev + " " + nxt_s
        else:
            out.append(nxt)
    return "\n".join(out)


def _unwrap_enabled() -> bool:
    """True unless TTP_UNWRAP_LINES disables hard-wrap joining.

    Read on every call rather than at import so a benchmark run can price the
    unwrapping against the un-unwrapped baseline without reloading the module.
    """
    return env_bool("TTP_UNWRAP_LINES", default=True)


def _keyword_gate_enabled() -> bool:
    """True unless TTP_KEYWORD_GATE disables the keyword allow-list."""
    # Measurement escape hatch (ADR-0023 Phase 2).  The keyword allow-list decides
    # which sentences are embedded at all and discards ~84% of them on real
    # reports, so its cost has to be priceable against a baseline rather than
    # assumed.  Production default is on.
    return env_bool("TTP_KEYWORD_GATE", default=True)


def _has_ttp_keyword(sentence: str) -> bool:
    """True when *sentence* carries a TTP-suggestive keyword.

    Returns True for every sentence when the gate is disabled, and False for a
    non-str input (the caller may hand us raw values from external documents).
    """
    if not isinstance(sentence, str):
        return False
    if not _keyword_gate_enabled():
        return True
    s = sentence.lower()
    return any(kw in s for kw in _TTP_KEYWORDS)


# _ADVISORY_VERBS contains base-form imperative verbs that open mitigation or
# recommendation sentences in CTI reports.  Matching is exact-word, not a
# stem or prefix match, and that is intentional and load-bearing: past-tense
# narrative such as "deployed", "used", or "enforced" by the adversary must
# NOT accidentally match, so only the bare base form is listed here.
_ADVISORY_VERBS: frozenset[str] = frozenset({
    "adopt", "allowlist", "apply", "audit", "avoid", "backup", "block",
    "blocklist", "configure", "conduct", "consider", "deploy", "disable",
    "disallow", "disconnect", "educate", "enable", "encrypt", "ensure",
    "enforce", "establish", "harden", "implement", "investigate", "isolate",
    "limit", "maintain", "mandate", "minimize", "monitor", "notify", "patch",
    "perform", "prevent", "prohibit", "protect", "quarantine", "remediate",
    "remove", "report", "require", "reset", "restrict", "review", "revoke",
    "rotate", "secure", "segment", "train", "update", "upgrade", "use",
    "utilize", "validate", "verify", "whitelist",
})

# Matches a PDF table caption dumped as flat text: the literal word "Table"
# (capital T only, NOT case-insensitive -- a capital "Table N" is a caption,
# but lowercase "table" can appear in genuine malware descriptions like "hash
# table" or "routing table" and must not be excluded) followed by whitespace
# and one or more digits, as a whole word.
_TABLE_CAPTION_PATTERN = compile_pattern(r"\bTable[" + PY_WHITESPACE + r"]+[0-9]+\b", re.ASCII)

_ASCII_LETTERS = frozenset(string.ascii_letters)


def _strip_non_letters(token: str) -> str:
    """`token` without the non-letters at either end (leading punctuation like
    "(Enforce", trailing like "Restrict," or "Restrict:"), so it compares to
    _ADVISORY_VERBS cleanly.  A loop, not `^[^a-zA-Z]+|[^a-zA-Z]+$`: on a long
    run of punctuation backtracking `re` (no re2) tries the second branch from
    every position of the run."""
    start, end = 0, len(token)
    while start < end and token[start] not in _ASCII_LETTERS:
        start += 1
    while end > start and token[end - 1] not in _ASCII_LETTERS:
        end -= 1
    return token[start:end]


def _advisory_gate_enabled() -> bool:
    """True unless TTP_ADVISORY_GATE disables the mitigation/table-caption exclusion gate."""
    return env_bool("TTP_ADVISORY_GATE", default=True)


def _is_advisory_noise(sentence: str) -> bool:
    """True when *sentence* reads as mitigation/recommendation advice or a
    table caption rather than observed adversary behaviour, and should be
    EXCLUDED from Stage 2c candidates.

    Returns False for every sentence when the gate is disabled, and False for a
    non-str input (never excludes on bad input -- exclusion is a precision
    optimisation, not a safety gate)."""
    if not isinstance(sentence, str):
        return False
    if not _advisory_gate_enabled():
        return False
    if _TABLE_CAPTION_PATTERN.search(sentence):
        return True
    tokens = sentence.split()[:8]
    for token, following in zip(tokens, tokens[1:] + [""], strict=False):
        stripped = _strip_non_letters(token)
        if not stripped:
            continue
        if following == "of":            # "Use of stolen credentials enabled ...": a noun, not advice (#1669)
            continue
        if stripped[0].isupper() and stripped.lower() in _ADVISORY_VERBS:
            return True
    # The check is limited to capitalised tokens in the first 8 words because
    # that is what discriminates a genuine imperative mitigation clause
    # ("Restrict administrative utilities...", including the case where a
    # heading like "Active Directory & Credential Hardening" got concatenated
    # onto the next line by the PDF line-unwrapper so the real verb is a few
    # words in, not sentence-initial) from a lowercase verb appearing naturally
    # inside past-tense adversary narrative ("The actor was able to enable RDP
    # access using stolen credentials" must NOT be excluded).
    return False


def _split_candidate_sentences(text: str) -> list[str]:
    """
    Sentence splitter for the variety of CTI report formats.

    PDF-extracted text arrives hard-wrapped, so unless TTP_UNWRAP_LINES disables
    it the wraps are joined first (see _unwrap_hard_linebreaks); without that
    step every wrapped line became its own "sentence" and only 27% of segments
    ended in sentence punctuation.  Splits on '. ', newline and '; ', keeping
    segments longer than 20 chars.
    """
    if not isinstance(text, str):
        return []

    if _unwrap_enabled():
        text = _unwrap_hard_linebreaks(text)
    else:
        text = _CRLF_RE.sub('\n', text)

    raw = _SENTENCE_SPLIT_RE.split(text)
    return [s.strip() for s in raw if len(s.strip()) > 20]


def _apply_candidate_cap(candidates: list[str]) -> list[str]:
    """Strided-sample *candidates* down to _MAX_CANDIDATES.

    A stride rather than a head slice so all sections of a long document stay
    represented instead of just its opening pages.  Kept as one function so the
    production path and sentence_gate_stats can never disagree about what was
    dropped.  When the cap cuts, the stage report says so (#940)."""
    _cap_read.set(None)
    if len(candidates) > _MAX_CANDIDATES:
        n = len(candidates)
        _cap_read.set(partial_read(
            "ttp_max_candidates", "Stage 2c candidate cap", "candidate sentences",
            read=_MAX_CANDIDATES, total=n, limit=_MAX_CANDIDATES,
            env="TTP_MAX_CANDIDATES"))
        return [candidates[i * n // _MAX_CANDIDATES] for i in range(_MAX_CANDIDATES)]
    return candidates


def _select_candidates(text: str) -> list[str]:
    """The sentences Stage 2c will actually embed, after all three recall gates."""
    return _apply_candidate_cap(
        [
            s
            for s in _split_candidate_sentences(text)
            if _has_ttp_keyword(s) and not _is_advisory_noise(s)
        ]
    )


def sentence_gate_stats(text: str) -> dict[str, int]:
    """Count how many sentences survive each Stage 2c gate. Loads no model.

    All three gates discard sentences before a single embedding is computed,
    which caps recall in a way no threshold or encoder change can recover.
    Measured on the project's real reports the keyword gate drops ~84% of
    sentences and the candidate cap drops none, so the three are not
    interchangeable and are reported separately.
    """
    sentences = _split_candidate_sentences(text)
    kept_by_keyword = [s for s in sentences if _has_ttp_keyword(s)]
    kept_by_advisory = [s for s in kept_by_keyword if not _is_advisory_noise(s)]
    scored = _apply_candidate_cap(kept_by_advisory)
    return {
        "sentences_total":     len(sentences),
        "kept_by_keyword":     len(kept_by_keyword),
        "kept_by_advisory":    len(kept_by_advisory),
        "scored":              len(scored),
        "dropped_by_keyword":  len(sentences) - len(kept_by_keyword),
        "dropped_by_advisory": len(kept_by_keyword) - len(kept_by_advisory),
        "dropped_by_cap":      len(kept_by_advisory) - len(scored),
    }


def semantic_topk_ids(text: str, k: int = 25) -> set[str]:
    """Union of the top-k MITRE IDs over every candidate sentence.

    Measurement only: this is the retrieval ceiling that caps every downstream
    stage, reported the way RCPO reports it.  The production detector is
    detect_ttps_semantic; this function deliberately ignores the confidence
    thresholds and the top-2 margin so that the ceiling is measured independently
    of the gates applied under it.
    """
    if k < 1:
        k = 1

    model = _load_model()
    corpus = _load_corpus()
    if model is None or corpus is None:
        return set()

    candidates = _select_candidates(text)
    if not candidates:
        return set()

    try:
        import numpy as np
        from sentence_transformers import util

        corpus_embeddings, meta = corpus
        query_embeddings = model.encode(
            candidates,
            batch_size=32,
            convert_to_numpy=True,
            show_progress_bar=False,
        )
        scores = util.cos_sim(query_embeddings, corpus_embeddings).numpy()

        top_ids: set[str] = set()
        for sent_idx in range(len(candidates)):
            for idx in np.argsort(scores[sent_idx])[::-1][:k]:
                top_ids.add(meta[idx]["id"])
        return top_ids

    except Exception as e:
        logger.error(f"Semantic top-k scoring error: {e}")
        return set()


# ── Lazy-loaded model and cached embeddings ───────────────────────────────────

# The model _load_model() loaded: the configured one, or the legacy one after a
# fallback.  None until a model is loaded (#389).
_active_model: str | None = None


def _active_model_name() -> str:
    """The embedding model in use: the one _load_model() loaded, else the configured one."""
    return _active_model or _TTP_EMBEDDING_MODEL


def _open_model(model_id: str):
    """The sentence-transformer model `model_id`: from the local cache without a request to
    the Hub (as Stages 2d and 2e do), downloaded only when it is not there (#713), and then
    checked when the manifest pins it."""
    from sentence_transformers import SentenceTransformer
    try:
        return SentenceTransformer(model_id, local_files_only=True)
    except Exception as exc:
        logger.debug(f"{model_id} not loadable from local cache ({type(exc).__name__}: {exc})")
        from pipeline.model_pins import fetch
        if fetch(model_id):
            return SentenceTransformer(model_id, local_files_only=True)
        return SentenceTransformer(model_id)


@functools.lru_cache(maxsize=1)
def _load_model():
    """
    Load the sentence-transformer model (cached in memory after first call).

    Tries the configured model (TTP_EMBEDDING_MODEL) first; falls back to the
    legacy all-MiniLM-L6-v2 if the primary model cannot be downloaded/loaded.
    Returns None when SKIP_HEAVY_MODELS=1.
    """
    global _active_model
    if _SKIP_HEAVY:
        return None

    # Suppress the verbose "BertModel LOAD REPORT / UNEXPECTED key" table and
    # weight-materialisation progress bars that transformers prints at WARNING level.
    try:
        from transformers import logging as _hf_log
        _hf_log.set_verbosity_error()
    except ImportError:
        pass

    try:
        model = _open_model(_TTP_EMBEDDING_MODEL)
        _active_model = _TTP_EMBEDDING_MODEL
        logger.info(f"Loaded embedding model: {_TTP_EMBEDDING_MODEL}")
        return model
    except Exception as e:
        if _TTP_EMBEDDING_MODEL != _LEGACY_MODEL:
            logger.warning(f"Primary model '{_TTP_EMBEDDING_MODEL}' unavailable: {e}")
            logger.info(f"Falling back to {_LEGACY_MODEL}")
            try:
                model = _open_model(_LEGACY_MODEL)
                _active_model = _LEGACY_MODEL
                return model
            except Exception as e2:
                logger.error(f"Fallback also failed: {e2}")
        else:
            logger.error(f"Could not load SentenceTransformer: {e}")
        return None


def _cache_model() -> str | None:
    """The model the embedding cache was built with: the manifest's, or the legacy
    one when the manifest is absent (built before ADR-004) or unreadable.  None
    when there is no cache (the embeddings or their metadata are missing)."""
    if not attack_data.resolve(_EMB_PATH).exists() or not attack_data.resolve(_META_PATH).exists():
        return None
    manifest_path = attack_data.resolve(_MANIFEST_PATH)
    if not manifest_path.exists():
        return _LEGACY_MODEL
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        return manifest.get("model", _LEGACY_MODEL)
    except (OSError, ValueError, AttributeError) as exc:
        # Read as a pre-manifest cache: the model check then decides.
        logger.warning(f"Embedding manifest unreadable, cache taken as built with "
                       f"'{_LEGACY_MODEL}': {type(exc).__name__}: {exc}")
        return _LEGACY_MODEL


def embedding_status() -> dict:
    """What this process uses for Stage 2c, without loading anything: the model
    requested, the one actually loaded (None before a load), whether that is a
    fallback, the model the cache was built with and the thresholds applied."""
    loaded = _active_model
    high, medium = _thresholds()
    return {
        "requested": _TTP_EMBEDDING_MODEL,
        "loaded": loaded,
        "fallback": loaded is not None and loaded != _TTP_EMBEDDING_MODEL,
        "cache_model": (cache := _cache_model()),
        "cache_matches": cache is not None and cache == (loaded or _TTP_EMBEDDING_MODEL),
        "thresholds": {"high": high, "medium": medium},
    }


def _load_corpus() -> tuple | None:
    """
    The semantic corpus for the model in use and the enabled domains (see
    _load_corpus_for).  Not cached itself: TTP_SEMANTIC_DOMAINS is read on every
    call, so a change of it in the same process takes effect (#389).  Call
    _load_model() first: a fallback to the legacy model changes which cache
    matches.  None when the corpus cannot be used; last_error() says why (#996).
    """
    enabled = _enabled_domains()
    try:
        return _load_corpus_for(frozenset(enabled) if enabled is not None else None, _active_model_name())
    except _CorpusUnusable as e:
        _errors.reason = str(e)
        return None


class _CorpusUnusable(Exception):
    """The semantic corpus cannot be used; str(e) is the reason (#996)."""


# Why the last Stage 2c call on this thread could not score (see last_error()).
_errors = threading.local()


@functools.lru_cache(maxsize=1)
def _load_corpus_for(enabled: frozenset[str] | None, model: str) -> tuple:
    """
    Returns (embeddings_numpy, meta_list) where:
      embeddings has shape (N, D)  — D = 384 for MiniLM, 768 for SecureBERT+
      meta_list[i] = {'id': ..., 'name': ..., 'domain': ..., ...}

    `enabled` is the domain restriction (None for none) and `model` the
    embedding model in use: the cache is keyed on both (#389).

    Validates the cache against the manifest (mitre_embeddings_manifest.json) to
    detect when the embedding model has changed and a rebuild is needed.
    Raises _CorpusUnusable for a missing, mismatched or unreadable cache: lru_cache
    keeps no exception, so a failed load is made again on the next call (#996).
    """
    emb_path = attack_data.resolve(_EMB_PATH)
    meta_path = attack_data.resolve(_META_PATH)
    if not emb_path.exists() or not meta_path.exists():
        logger.warning("Embedding cache not found — run: python scripts/build_indexes.py")
        raise _CorpusUnusable("embedding cache not found (python scripts/build_indexes.py)")

    # ── Manifest check — detect stale cache after model change ──────────────
    cache_model = _cache_model()

    if cache_model != model:
        logger.warning(
            f"Embedding cache was built with '{cache_model}' "
            f"but the model in use is '{model}'. "
            f"Rebuild with: python scripts/build_indexes.py --only embeddings"
        )
        raise _CorpusUnusable(f"embedding cache built for {cache_model}, model in use {model}")

    try:
        import numpy as np
        embeddings = np.load(str(emb_path))
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except Exception as e:
        logger.error(f"Could not load embedding cache: {e}")
        raise _CorpusUnusable(f"could not load embedding cache: {type(e).__name__}: {e}") from e

    # ── Restrict the corpus to the enabled taxonomies ───────────────────────
    # The cache mixes ATT&CK (Enterprise/Mobile/ICS) with CAPEC, and CAPEC is
    # ~40% of it.  CAPEC catalogues *abstract* attack patterns while a CTI report
    # describes *observed adversary behaviour*, so a CAPEC row usually competes
    # with — and sometimes outranks — the ATT&CK technique that actually belongs
    # in the bundle, producing near-duplicate pairs (CAPEC-163 "Spear Phishing"
    # beside T1566.001 "Spearphishing Attachment").  ATT&CK-only by default;
    # set TTP_SEMANTIC_DOMAINS to re-enable CAPEC or narrow further.
    if enabled is not None:
        total = len(meta)
        keep = [i for i, m in enumerate(meta) if m.get("domain") in enabled]
        if not keep:
            logger.warning(
                "TTP_SEMANTIC_DOMAINS=%s matched no corpus entries — using the "
                "full corpus.", ",".join(sorted(enabled)),
            )
        elif len(keep) < total:
            embeddings = embeddings[keep]
            meta = [meta[i] for i in keep]
            logger.info(
                "[Stage 2c] semantic corpus restricted to %s (%d of %d entries)",
                ",".join(sorted(enabled)), len(meta), total,
            )
    return embeddings, meta


# ── Public API ────────────────────────────────────────────────────────────────

def semantic_available() -> bool:
    """Return True if the sentence-transformers library is installed and the
    embedding cache exists for the currently configured model.
    Always returns False when SKIP_HEAVY_MODELS=1."""
    if _SKIP_HEAVY:
        return False
    try:
        from sentence_transformers import SentenceTransformer  # noqa: F401
        emb_path = attack_data.resolve(_EMB_PATH)
        meta_path = attack_data.resolve(_META_PATH)
        manifest_path = attack_data.resolve(_MANIFEST_PATH)
        if not emb_path.exists() or not meta_path.exists():
            return False
        # Quick manifest check (no full load)
        if manifest_path.exists():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if manifest.get("model", _LEGACY_MODEL) != _TTP_EMBEDDING_MODEL:
                    return False
            except (OSError, ValueError, AttributeError) as exc:
                logger.warning(f"[Stage 2c] {manifest_path.name} unreadable ({exc}); "
                               "assuming the embeddings match the configured model")
        return True
    except ImportError:
        return False


def last_error() -> str | None:
    """Why the last detect_ttps_semantic() call on this thread returned [] without
    scoring: a scoring error or an unusable corpus.  None when it scored (#996).
    Reset at the start of each call."""
    return getattr(_errors, "reason", None)


def clear_last_error() -> None:
    """Forget the last error before a new run reads last_error() (#996): the value
    is per thread, and a run must never read one left by an earlier document."""
    _errors.reason = None


def detect_ttps_semantic(text: str, top_k_per_sentence: int = 1) -> list[RawEntity]:
    """
    Scan *text* for MITRE ATT&CK techniques using semantic sentence similarity.

    Each candidate sentence is compared against 1,531 pre-embedded technique
    descriptions.  Matches above the confidence threshold are returned as
    RawEntity objects with:
      entity_type = TTP (→ STIX attack-pattern; tactic/technique kept in mitre_id)
      mitre_id    = canonical ATT&CK ID (e.g. "T1566.001")
      source      = "semantic"
      confidence  = cosine similarity score (clamped to [0, 1])

    Duplicates (same mitre_id) are deduplicated keeping the highest score.
    A scoring or corpus error also returns [], and last_error() says so (#996).
    """
    _errors.reason = None
    # #940: reset first, so an early return below (no model or corpus) never
    # leaves a previous call's candidate-cap cut readable.
    _cap_read.set(None)
    model = _load_model()
    corpus = _load_corpus()

    if model is None and _errors.reason is None and not _SKIP_HEAVY:
        # No model by choice (SKIP_HEAVY_MODELS) is not one; otherwise it is a failure.
        _errors.reason = f"embedding model {_TTP_EMBEDDING_MODEL} could not be loaded"
    if model is None or corpus is None:
        return []

    corpus_embeddings, meta = corpus

    # Both recall gates (keyword allow-list, candidate cap) live in
    # _select_candidates so sentence_gate_stats measures exactly what runs here.
    candidates = _select_candidates(text)

    if not candidates:
        return []

    try:
        import numpy as np
        from sentence_transformers import util

        # Encode all candidate sentences in one batch
        query_embeddings = model.encode(
            candidates,
            batch_size=32,
            convert_to_numpy=True,
            show_progress_bar=False,
        )

        # Cosine similarity: shape (len(candidates), len(corpus))
        scores = util.cos_sim(query_embeddings, corpus_embeddings).numpy()

        _high_thresh, _medium_thresh = _thresholds()

        # Collect best matches per technique (dedup by mitre_id)
        best: dict[str, tuple[float, str]] = {}  # mitre_id → (score, evidence_sentence)

        for sent_idx, sent in enumerate(candidates):
            # Top-k matches for this sentence, best first.
            top_indices = np.argsort(scores[sent_idx])[::-1][:top_k_per_sentence]
            top1_score = float(scores[sent_idx][top_indices[0]]) if len(top_indices) else 0.0
            for rank, idx in enumerate(top_indices):
                score = float(scores[sent_idx][idx])
                if score < _medium_thresh:
                    break  # sorted descending, no point continuing
                # Margin gate: a 2nd/3rd match for the SAME sentence is only kept
                # when it is within _TOP2_MARGIN of the top match.  A weaker
                # neighbour further down is the embedding's nearest-but-wrong
                # technique and is the dominant semantic false-positive source.
                if rank > 0 and (top1_score - score) > _TOP2_MARGIN:
                    break
                entry = meta[idx]
                mid = entry["id"]
                if mid not in best or score > best[mid][0]:
                    best[mid] = (score, sent)

    except Exception as e:
        logger.error(f"Semantic scoring error: {e}")
        _errors.reason = f"{type(e).__name__}: {e}"
        return []

    # Build an O(1) lookup from MITRE ID → meta entry once (avoids O(n²) scan)
    meta_by_id: dict[str, dict] = {m["id"]: m for m in meta}

    # Convert to RawEntity
    results: list[RawEntity] = []
    for mid, (score, evidence) in best.items():
        entry = meta_by_id.get(mid)
        if not entry:
            continue

        etype = _etype_from_id(mid)
        # Clamp to [0, 1] and round for DB storage
        confidence = round(min(1.0, max(0.0, score)), 4)

        results.append(RawEntity(
            value=entry["name"],
            entity_type=etype,
            context=evidence[:200],    # evidence sentence as context
            confidence=confidence,
            mitre_id=mid,
            source="semantic",
        ))

    # Sort by confidence descending
    results.sort(key=lambda x: x.confidence, reverse=True)
    return results


# ---------------------------------------------------------------------------
# ExtractionStage class wrapper (pipeline.base)
# ---------------------------------------------------------------------------

from pipeline.base import BaseExtractionStage  # noqa: E402


class SemanticTTPStage(BaseExtractionStage):
    """Stage-2c semantic TTP detector as an ExtractionStage implementation."""

    name = "semantic_ttp"

    def __init__(self, config=None) -> None:
        pass

    def available(self) -> bool:
        """True when the semantic TTP model can run."""
        return semantic_available()

    def extract(self, text: str) -> list[RawEntity]:
        """Return the TTPs that the semantic detector finds in the text."""
        return detect_ttps_semantic(text)
