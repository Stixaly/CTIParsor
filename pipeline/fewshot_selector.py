"""Pure-stdlib few-shot example selector, control arms, and leakage guard (#956).

Provides an offline, deterministic framework for comparing few-shot selection
strategies without modifying runtime LLM prompts in ``pipeline/stage3_llm.py``:

- ``proximity``: TF-IDF cosine similarity retrieval with multi-report diversity
  capping (CTINexus-style retrieval).
- ``random_control``: deterministic seeded random selection with the same
  diversity cap.
- ``type_overlap_control``: Jaccard overlap on ``entity_types``, isolating the
  entity-type overlap hypothesis (*From Retrieval to Reasoning*) from semantic
  text proximity.
- ``explicit_guidelines``: zero examples paired with explicit annotation rules
  refined from training-set errors.
- ``proximity_plus_guidelines``: hybrid arm combining proximity-selected
  examples with explicit annotation guidelines.

Follows the 2026-11-16 update to #956: evaluates ``k in (1, 2, 4)`` instead of
``(2, 4, 8)``, places the closest example LAST by default
(``ascending_proximity``), tracks exact passage-token displacement without ever
truncating instructions, and enforces a fail-closed ADR-0060 SHA-256 leakage
guard restricted to ``annoctr_train``.
"""
from __future__ import annotations

import hashlib
import math
import random
import re
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

#: Default candidate shot counts evaluated per #956 (2026-11-16 update).
DEFAULT_K_GRID: tuple[int, ...] = (1, 2, 4)

#: Default example ordering placing the closest example last (CTINexus).
DEFAULT_ORDERING: str = "ascending_proximity"

#: Supported example orderings.
ORDERINGS: tuple[str, ...] = ("ascending_proximity", "descending_proximity")

#: Supported experimental and control arms for #956.
ARMS: tuple[str, ...] = (
    "proximity",
    "random_control",
    "type_overlap_control",
    "explicit_guidelines",
    "proximity_plus_guidelines",
)

#: Only training-split documents may populate a few-shot example bank (ADR-0060).
ALLOWED_SOURCE_SPLITS: frozenset[str] = frozenset({"annoctr_train"})

#: Canonical negative example kinds supported by #956 fixtures.
CANONICAL_NEGATIVE_KINDS: frozenset[str] = frozenset({"comparison_only", "empty_extraction"})

_ESTIMATE_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")
_TFIDF_TOKEN_RE = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class FewShotExample:
    """Single candidate few-shot demonstration from an allowed training split."""

    example_id: str
    report_id: str
    document_sha256: str
    source_split: str
    passage: str
    expected_output: str
    entity_types: tuple[str, ...]
    is_negative: bool = False
    negative_kind: str | None = None

    def __post_init__(self) -> None:
        """Validate basic invariants on negative-example annotations."""
        if not self.is_negative and self.negative_kind is not None:
            raise ValueError(
                f"Example {self.example_id!r} sets negative_kind={self.negative_kind!r} "
                "but is_negative is False"
            )
        if self.is_negative and (self.negative_kind is None or not self.negative_kind.strip()):
            raise ValueError(
                f"Negative example {self.example_id!r} must specify a non-empty negative_kind"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this example."""
        return {
            "example_id": self.example_id,
            "report_id": self.report_id,
            "document_sha256": self.document_sha256,
            "source_split": self.source_split,
            "passage": self.passage,
            "expected_output": self.expected_output,
            "entity_types": list(self.entity_types),
            "is_negative": self.is_negative,
            "negative_kind": self.negative_kind,
        }


@dataclass(frozen=True)
class SelectionRequest:
    """Parameters controlling a single few-shot selection and budget run."""

    target_passage: str
    target_entity_types: tuple[str, ...]
    arm: str
    k: int
    ordering: str = DEFAULT_ORDERING
    max_prompt_tokens: int = 4096
    instruction_tokens: int = 512
    reserved_output_tokens: int = 512
    max_per_report: int = 1
    seed: int = 956

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this request."""
        return {
            "target_passage": self.target_passage,
            "target_entity_types": list(self.target_entity_types),
            "arm": self.arm,
            "k": self.k,
            "ordering": self.ordering,
            "max_prompt_tokens": self.max_prompt_tokens,
            "instruction_tokens": self.instruction_tokens,
            "reserved_output_tokens": self.reserved_output_tokens,
            "max_per_report": self.max_per_report,
            "seed": self.seed,
        }


@dataclass(frozen=True)
class BudgetAccounting:
    """Prompt-token budget accounting showing displaced target-passage tokens.

    Instructions and reserved output tokens are never truncated.
    ``displaced_passage_tokens`` counts how many target-passage tokens that
    would have fit inside ``max_prompt_tokens - instruction_tokens -
    reserved_output_tokens`` are pushed out by guidelines and selected examples.
    """

    max_prompt_tokens: int
    instruction_tokens: int
    reserved_output_tokens: int
    guidelines_tokens: int
    examples_tokens: int
    remaining_passage_tokens: int
    passage_tokens_full: int
    displaced_passage_tokens: int
    passage_truncated: bool

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of the budget."""
        return {
            "max_prompt_tokens": self.max_prompt_tokens,
            "instruction_tokens": self.instruction_tokens,
            "reserved_output_tokens": self.reserved_output_tokens,
            "guidelines_tokens": self.guidelines_tokens,
            "examples_tokens": self.examples_tokens,
            "remaining_passage_tokens": self.remaining_passage_tokens,
            "passage_tokens_full": self.passage_tokens_full,
            "displaced_passage_tokens": self.displaced_passage_tokens,
            "passage_truncated": self.passage_truncated,
        }


@dataclass(frozen=True)
class SelectionResult:
    """Result of selecting few-shot examples and accounting for prompt budget."""

    arm: str
    k: int
    ordering: str
    selected_examples: tuple[FewShotExample, ...]
    guidelines_text: str
    budget: BudgetAccounting
    leakage_checked: bool
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this result."""
        return {
            "arm": self.arm,
            "k": self.k,
            "ordering": self.ordering,
            "selected_examples": [example.to_dict() for example in self.selected_examples],
            "guidelines_text": self.guidelines_text,
            "budget": self.budget.to_dict(),
            "leakage_checked": self.leakage_checked,
            "warnings": list(self.warnings),
        }


def validate_example_bank_leakage(
    examples: Sequence[FewShotExample],
    forbidden_document_sha256s: Iterable[str],
) -> None:
    """Enforce the ADR-0060 split and SHA-256 document-leakage guard.

    Raises ``ValueError`` if any example comes from a split outside
    ``ALLOWED_SOURCE_SPLITS``, carries an empty SHA-256 digest, or matches any
    normalized lowercase digest in ``forbidden_document_sha256s`` (such as
    AnnoCTR ``dev``/``test`` or in-house evaluation document hashes).
    """
    forbidden = {
        digest.strip().lower()
        for digest in forbidden_document_sha256s
        if digest and digest.strip()
    }
    allowed_label = ", ".join(sorted(ALLOWED_SOURCE_SPLITS))
    for example in examples:
        if example.source_split not in ALLOWED_SOURCE_SPLITS:
            raise ValueError(
                f"ADR-0060 leakage guard rejected example {example.example_id!r} "
                f"(report={example.report_id!r}): source_split={example.source_split!r} "
                f"is not in allowed splits ({allowed_label})"
            )
        digest = example.document_sha256.strip().lower()
        if not digest:
            raise ValueError(
                f"ADR-0060 leakage guard rejected example {example.example_id!r} "
                f"(report={example.report_id!r}): document_sha256 is empty"
            )
        if digest in forbidden:
            raise ValueError(
                f"ADR-0060 leakage guard rejected example {example.example_id!r} "
                f"(report={example.report_id!r}): document_sha256={digest!r} matches "
                "a forbidden evaluation document fingerprint"
            )


def estimate_tokens(text: str) -> int:
    """Estimate token count using a deterministic whitespace/punctuation heuristic.

    Splits alphanumeric/underscore runs and individual punctuation symbols. This
    is a pure-stdlib approximation for comparative budget accounting, **not** a
    model-specific BPE or SentencePiece tokenizer.
    """
    if not text or not text.strip():
        return 0
    return len(_ESTIMATE_TOKEN_RE.findall(text))


def _format_example_text(example: FewShotExample) -> str:
    """Render a few-shot example consistently for token-budget estimation."""
    header = f"Example ({example.negative_kind})" if example.is_negative else "Example"
    types_label = ", ".join(example.entity_types) if example.entity_types else "none"
    return (
        f"{header} [{types_label}]\n"
        f"Passage:\n{example.passage}\n"
        f"Expected output:\n{example.expected_output}"
    )


def _tokenize_for_tfidf(text: str) -> list[str]:
    """Tokenize text into lowercase alphanumeric terms for TF-IDF similarity."""
    return _TFIDF_TOKEN_RE.findall(text.lower())


def _tfidf_cosine_scores(target_passage: str, examples: Sequence[FewShotExample]) -> dict[str, float]:
    """Compute smoothed TF-IDF cosine similarity between target and each example."""
    if not examples:
        return {}
    target_tokens = _tokenize_for_tfidf(target_passage)
    doc_tokens = [target_tokens, *(_tokenize_for_tfidf(ex.passage) for ex in examples)]
    n_docs = len(doc_tokens)

    df: Counter[str] = Counter()
    for tokens in doc_tokens:
        df.update(set(tokens))
    idf = {term: math.log((1.0 + n_docs) / (1.0 + freq)) + 1.0 for term, freq in df.items()}

    def _vector(tokens: list[str]) -> tuple[dict[str, float], float]:
        counts = Counter(tokens)
        vec = {term: float(freq) * idf[term] for term, freq in counts.items()}
        norm = math.sqrt(sum(weight * weight for weight in vec.values()))
        return vec, norm

    target_vec, target_norm = _vector(target_tokens)
    scores: dict[str, float] = {}
    for example, ex_tokens in zip(examples, doc_tokens[1:], strict=True):
        ex_vec, ex_norm = _vector(ex_tokens)
        if target_norm == 0.0 or ex_norm == 0.0:
            scores[example.example_id] = 0.0
            continue
        dot = sum(weight * ex_vec.get(term, 0.0) for term, weight in target_vec.items())
        scores[example.example_id] = dot / (target_norm * ex_norm)
    return scores


def _type_overlap_scores(
    target_entity_types: Sequence[str],
    examples: Sequence[FewShotExample],
) -> dict[str, float]:
    """Compute Jaccard overlap on normalized entity types for each example."""
    target_types = {etype.strip().lower() for etype in target_entity_types if etype.strip()}
    scores: dict[str, float] = {}
    for example in examples:
        ex_types = {etype.strip().lower() for etype in example.entity_types if etype.strip()}
        union = target_types | ex_types
        scores[example.example_id] = (len(target_types & ex_types) / len(union)) if union else 0.0
    return scores


def _apply_diversity_cap(
    ordered_candidates: Sequence[FewShotExample],
    k: int,
    max_per_report: int,
) -> list[FewShotExample]:
    """Take up to ``k`` candidates while respecting ``max_per_report``."""
    selected: list[FewShotExample] = []
    report_counts: Counter[str] = Counter()
    for example in ordered_candidates:
        if len(selected) >= k:
            break
        if report_counts[example.report_id] >= max_per_report:
            continue
        selected.append(example)
        report_counts[example.report_id] += 1
    return selected


def _validate_request(request: SelectionRequest) -> None:
    """Validate selection parameters and non-truncation budget constraints."""
    if request.arm not in ARMS:
        raise ValueError(f"Unsupported arm {request.arm!r}; expected one of {ARMS}")
    if request.ordering not in ORDERINGS:
        raise ValueError(f"Unsupported ordering {request.ordering!r}; expected one of {ORDERINGS}")
    if request.k < 0:
        raise ValueError(f"k must be >= 0, got {request.k}")
    if request.max_per_report < 1:
        raise ValueError(f"max_per_report must be >= 1, got {request.max_per_report}")
    if request.max_prompt_tokens < 0:
        raise ValueError(f"max_prompt_tokens must be >= 0, got {request.max_prompt_tokens}")
    if request.instruction_tokens < 0:
        raise ValueError(f"instruction_tokens must be >= 0, got {request.instruction_tokens}")
    if request.reserved_output_tokens < 0:
        raise ValueError(
            f"reserved_output_tokens must be >= 0, got {request.reserved_output_tokens}"
        )
    if request.instruction_tokens + request.reserved_output_tokens > request.max_prompt_tokens:
        raise ValueError(
            "instruction_tokens + reserved_output_tokens "
            f"({request.instruction_tokens + request.reserved_output_tokens}) exceeds "
            f"max_prompt_tokens ({request.max_prompt_tokens}); instructions are never truncated"
        )


def _compute_budget(
    request: SelectionRequest,
    selected_examples: Sequence[FewShotExample],
    guidelines_text: str,
) -> tuple[BudgetAccounting, list[str]]:
    """Compute token budget accounting without ever truncating instructions."""
    warnings: list[str] = []
    base_available = (
        request.max_prompt_tokens - request.instruction_tokens - request.reserved_output_tokens
    )
    guidelines_tokens = estimate_tokens(guidelines_text)
    examples_tokens = sum(estimate_tokens(_format_example_text(ex)) for ex in selected_examples)
    remaining_raw = base_available - guidelines_tokens - examples_tokens
    remaining_passage_tokens = max(0, remaining_raw)
    if remaining_raw < 0:
        warnings.append(
            f"Examples and guidelines ({guidelines_tokens + examples_tokens} tokens) exceed "
            f"the non-instruction budget ({base_available} tokens) by {-remaining_raw} tokens; "
            "instructions and reserved output tokens were not truncated."
        )

    passage_tokens_full = estimate_tokens(request.target_passage)
    fit_without_extras = min(passage_tokens_full, base_available)
    fit_with_extras = min(passage_tokens_full, remaining_passage_tokens)
    displaced_passage_tokens = max(0, fit_without_extras - fit_with_extras)
    passage_truncated = passage_tokens_full > remaining_passage_tokens

    budget = BudgetAccounting(
        max_prompt_tokens=request.max_prompt_tokens,
        instruction_tokens=request.instruction_tokens,
        reserved_output_tokens=request.reserved_output_tokens,
        guidelines_tokens=guidelines_tokens,
        examples_tokens=examples_tokens,
        remaining_passage_tokens=remaining_passage_tokens,
        passage_tokens_full=passage_tokens_full,
        displaced_passage_tokens=displaced_passage_tokens,
        passage_truncated=passage_truncated,
    )
    return budget, warnings


def select_fewshot_examples(
    bank: Sequence[FewShotExample],
    request: SelectionRequest,
    *,
    forbidden_document_sha256s: Iterable[str],
    explicit_guidelines: str = "",
) -> SelectionResult:
    """Select few-shot examples for one experimental arm with leakage protection.

    Always executes ``validate_example_bank_leakage`` first (fail-closed),
    even for the zero-example ``explicit_guidelines`` arm. Applies the
    configured ``max_per_report`` diversity cap, orders selected examples per
    ``request.ordering`` (``ascending_proximity`` places the closest example
    last), and accounts for displaced target-passage tokens without ever
    truncating instructions.
    """
    validate_example_bank_leakage(bank, forbidden_document_sha256s)
    _validate_request(request)

    warnings: list[str] = []
    guidelines_text = ""
    tfidf_scores = _tfidf_cosine_scores(request.target_passage, bank)

    if request.arm == "explicit_guidelines":
        guidelines_text = explicit_guidelines
        selected: list[FewShotExample] = []
        if request.k != 0:
            warnings.append(
                f"Arm 'explicit_guidelines' selects 0 examples regardless of requested k={request.k}."
            )
        if not guidelines_text.strip():
            warnings.append("Arm 'explicit_guidelines' received empty explicit_guidelines text.")
        ordering_scores = tfidf_scores
    else:
        if request.arm in {"proximity", "proximity_plus_guidelines"}:
            ranked = sorted(
                bank,
                key=lambda ex: (-tfidf_scores[ex.example_id], ex.example_id),
            )
            ordering_scores = tfidf_scores
            if request.arm == "proximity_plus_guidelines":
                guidelines_text = explicit_guidelines
                if not guidelines_text.strip():
                    warnings.append(
                        "Arm 'proximity_plus_guidelines' received empty explicit_guidelines text."
                    )
        elif request.arm == "type_overlap_control":
            type_scores = _type_overlap_scores(request.target_entity_types, bank)
            ranked = sorted(
                bank,
                key=lambda ex: (-type_scores[ex.example_id], ex.example_id),
            )
            ordering_scores = type_scores
        else:
            # random_control: sort by example_id first so shuffling depends solely on seed.
            rng = random.Random(request.seed)  # noqa: S311 — seeded evaluation control, not crypto
            ranked = sorted(bank, key=lambda ex: ex.example_id)
            rng.shuffle(ranked)
            ordering_scores = tfidf_scores

        selected = _apply_diversity_cap(ranked, request.k, request.max_per_report)
        if len(selected) < request.k:
            warnings.append(
                f"Requested k={request.k} examples with max_per_report={request.max_per_report}, "
                f"but only {len(selected)} eligible examples were available."
            )

    if request.ordering == "ascending_proximity":
        ordered = tuple(
            sorted(selected, key=lambda ex: (ordering_scores[ex.example_id], ex.example_id))
        )
    else:
        ordered = tuple(
            sorted(selected, key=lambda ex: (-ordering_scores[ex.example_id], ex.example_id))
        )

    budget, budget_warnings = _compute_budget(request, ordered, guidelines_text)
    warnings.extend(budget_warnings)

    return SelectionResult(
        arm=request.arm,
        k=request.k,
        ordering=request.ordering,
        selected_examples=ordered,
        guidelines_text=guidelines_text,
        budget=budget,
        leakage_checked=True,
        warnings=tuple(warnings),
    )


def _sha256_text(label: str) -> str:
    """Return a deterministic lowercase SHA-256 hex digest for a synthetic label."""
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def default_synthetic_fewshot_fixture() -> dict[str, Any]:
    """Build a curated offline synthetic AnnoCTR-train-style few-shot fixture.

    Returns a dictionary containing:

    - ``target_passage`` (``str``): synthetic multi-sentence CTI target text.
    - ``target_entity_types`` (``tuple[str, ...]``): target entity types for the
      ``type_overlap_control`` arm.
    - ``explicit_guidelines`` (``str``): concise annotation rules refined from
      typical training errors.
    - ``examples`` (``tuple[FewShotExample, ...]``): 8 synthetic
      ``annoctr_train`` examples spanning 7 distinct reports (two share
      ``train-rpt-01`` to exercise ``max_per_report`` diversity capping),
      including positive, ``comparison_only``, and ``empty_extraction`` cases.
    - ``forbidden_document_sha256s`` (``frozenset[str]``): synthetic SHA-256
      fingerprints representing AnnoCTR ``dev``, ``test``, and in-house eval
      reports.
    - ``leaked_dev_example`` (``FewShotExample``): disguised ``annoctr_train``
      example carrying a forbidden ``dev`` SHA-256 digest for leakage-guard
      verification.
    """
    forbidden_dev_hash = _sha256_text("synthetic:annoctr_dev:report-001")
    forbidden_test_hash = _sha256_text("synthetic:annoctr_test:report-002")
    forbidden_inhouse_hash = _sha256_text("synthetic:inhouse_eval:report-003")

    examples = (
        FewShotExample(
            example_id="ex-01",
            report_id="train-rpt-01",
            document_sha256=_sha256_text("synthetic:annoctr_train:train-rpt-01"),
            source_split="annoctr_train",
            passage=(
                "The phishing attachment invoked encoded PowerShell commands to download "
                "a Cobalt Strike beacon and establish HTTPS command-and-control traffic "
                "to the actor staging server."
            ),
            expected_output=(
                '{"entities": [{"type": "attack-pattern", "text": "T1566.001"}, '
                '{"type": "tool", "text": "PowerShell"}, '
                '{"type": "malware", "text": "Cobalt Strike"}, '
                '{"type": "attack-pattern", "text": "T1071.001"}]}'
            ),
            entity_types=("attack-pattern", "tool", "malware", "indicator"),
        ),
        FewShotExample(
            example_id="ex-02",
            report_id="train-rpt-01",
            document_sha256=_sha256_text("synthetic:annoctr_train:train-rpt-01"),
            source_split="annoctr_train",
            passage=(
                "After the PowerShell loader staged its payload in memory, the beacon "
                "checked in over HTTPS every thirty seconds using a forged browser "
                "user-agent string to blend with corporate traffic."
            ),
            expected_output=(
                '{"entities": [{"type": "tool", "text": "PowerShell"}, '
                '{"type": "malware", "text": "Cobalt Strike beacon"}, '
                '{"type": "attack-pattern", "text": "T1071.001"}]}'
            ),
            entity_types=("tool", "malware", "attack-pattern"),
        ),
        FewShotExample(
            example_id="ex-03",
            report_id="train-rpt-02",
            document_sha256=_sha256_text("synthetic:annoctr_train:train-rpt-02"),
            source_split="annoctr_train",
            passage=(
                "Operators abused PsExec and WMI to move laterally across domain "
                "controllers, dumping LSASS credentials before deploying the loader "
                "service on compromised endpoints."
            ),
            expected_output=(
                '{"entities": [{"type": "tool", "text": "PsExec"}, '
                '{"type": "tool", "text": "WMI"}, '
                '{"type": "attack-pattern", "text": "T1003.001"}]}'
            ),
            entity_types=("tool", "attack-pattern"),
        ),
        FewShotExample(
            example_id="ex-04",
            report_id="train-rpt-03",
            document_sha256=_sha256_text("synthetic:annoctr_train:train-rpt-03"),
            source_split="annoctr_train",
            passage=(
                "Analysts tracked APT-Synthetic deploying a spearphishing lure containing "
                "a malicious macro that pulled a remote payload and beaconed to a known "
                "command-and-control domain."
            ),
            expected_output=(
                '{"entities": [{"type": "threat-actor", "text": "APT-Synthetic"}, '
                '{"type": "attack-pattern", "text": "T1566.001"}, '
                '{"type": "indicator", "text": "c2-domain.example"}]}'
            ),
            entity_types=("threat-actor", "malware", "tool", "attack-pattern", "indicator"),
        ),
        FewShotExample(
            example_id="ex-05",
            report_id="train-rpt-04",
            document_sha256=_sha256_text("synthetic:annoctr_train:train-rpt-04"),
            source_split="annoctr_train",
            passage=(
                "The Linux ELF implant registered a cron persistence job and exfiltrated "
                "SSH configuration archives via an encrypted SOCKS tunnel."
            ),
            expected_output=(
                '{"entities": [{"type": "attack-pattern", "text": "T1053.003"}, '
                '{"type": "attack-pattern", "text": "T1041"}]}'
            ),
            entity_types=("attack-pattern", "malware"),
        ),
        FewShotExample(
            example_id="ex-06",
            report_id="train-rpt-05",
            document_sha256=_sha256_text("synthetic:annoctr_train:train-rpt-05"),
            source_split="annoctr_train",
            passage=(
                "Unlike older ransomware families documented in prior industry reports, "
                "this incident showed no evidence of disk encryption or double extortion "
                "and is referenced solely for historical comparison."
            ),
            expected_output='{"entities": [], "reason": "comparison_only"}',
            entity_types=(),
            is_negative=True,
            negative_kind="comparison_only",
        ),
        FewShotExample(
            example_id="ex-07",
            report_id="train-rpt-06",
            document_sha256=_sha256_text("synthetic:annoctr_train:train-rpt-06"),
            source_split="annoctr_train",
            passage=(
                "Defenders are advised to enable multi-factor authentication, rotate "
                "service account passwords quarterly, and verify offline backups during "
                "scheduled maintenance windows."
            ),
            expected_output='{"entities": [], "reason": "empty_extraction"}',
            entity_types=(),
            is_negative=True,
            negative_kind="empty_extraction",
        ),
        FewShotExample(
            example_id="ex-08",
            report_id="train-rpt-07",
            document_sha256=_sha256_text("synthetic:annoctr_train:train-rpt-07"),
            source_split="annoctr_train",
            passage=(
                "The intrusion team relied on a staged scriptlet executed via mshta to "
                "retrieve encrypted shellcode, matching the same operational tempo seen "
                "in earlier credential harvesting waves."
            ),
            expected_output=(
                '{"entities": [{"type": "attack-pattern", "text": "T1218.005"}, '
                '{"type": "tool", "text": "mshta"}]}'
            ),
            entity_types=("threat-actor", "malware", "tool", "attack-pattern", "indicator"),
        ),
    )

    target_passage = (
        "An initial phishing document launched an encoded PowerShell loader that "
        "fetched a second-stage beacon and communicated over HTTPS with an external "
        "command-and-control server. Analysts noted that the loader resembles an "
        "older publicly known utility only in packaging, without attributing it to "
        "that earlier campaign. Subsequent host logs captured lateral movement "
        "checks and registry persistence setup before network containment halted "
        "additional outbound traffic from the compromised workstation."
    )

    explicit_guidelines = (
        "Annotation rules (derived from training-split error review):\n"
        "1. Extract only actors, malware, tools, techniques, and indicators claimed "
        "to participate in the described intrusion.\n"
        "2. Do not extract entities mentioned solely for historical comparison or "
        "attribution caveats (negative kind: comparison_only).\n"
        "3. Return an empty extraction for generic defensive advice, patching "
        "checklists, or marketing text (negative kind: empty_extraction).\n"
        "4. Prefer specific ATT&CK sub-technique IDs only when the passage explicitly "
        "supports the sub-technique mechanism."
    )

    leaked_dev_example = FewShotExample(
        example_id="ex-leak-dev-01",
        report_id="dev-rpt-01",
        document_sha256=forbidden_dev_hash,
        source_split="annoctr_train",
        passage="Disguised development-split passage that must be blocked by SHA-256.",
        expected_output='{"entities": []}',
        entity_types=(),
    )

    return {
        "target_passage": target_passage,
        "target_entity_types": ("threat-actor", "malware", "tool", "attack-pattern", "indicator"),
        "explicit_guidelines": explicit_guidelines,
        "examples": examples,
        "forbidden_document_sha256s": frozenset(
            {forbidden_dev_hash, forbidden_test_hash, forbidden_inhouse_hash}
        ),
        "leaked_dev_example": leaked_dev_example,
    }
