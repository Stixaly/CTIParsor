# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Offline evaluation harness for Sigma rule synthesis governance (#938).

This pure-stdlib module performs three deterministic, read-only checks to inform
the maintenance decision on ``pipeline/detection/synth_sigma.py`` (ADR-0016):

1. An AST call-site audit verifying whether ``synthesize_sigma`` has any
   production callers outside ``tests/``, ``evaluation/``, and its own
   definition, along with exact line counts.
2. Validation of synthetic or externally supplied Sigma draft scenarios against
   ADR-0016 and ADR-0067/0070 OpenCTI import-safety, explicit opt-in trigger,
   provenance, telemetry-untested disclosure, and accepted-only bundle gates.
3. A transparent, weighted decision rubric comparing Option A
   (``wire_experimental_opt_in``) against Option B (``retire_dead_module``).

No pipeline, API, database, network, or LLM code is imported or executed.
"""
from __future__ import annotations

import ast
import json
import random
import re
import uuid
import warnings
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

TARGET_MODULE = "pipeline/detection/synth_sigma.py"
TARGET_MODULE_DOTTED = "pipeline.detection.synth_sigma"
TARGET_SYMBOL = "synthesize_sigma"

OPTION_WIRE = "wire_experimental_opt_in"
OPTION_RETIRE = "retire_dead_module"

TRIGGER_EXPLICIT = "explicit_analyst_opt_in"
TRIGGER_AUTOMATIC = "automatic"

REVIEW_ACCEPTED = "accepted"
REVIEW_PENDING = "pending"
REVIEW_REJECTED = "rejected"
REVIEW_DRAFT = "draft"

REQUIRED_SIGMA_FIELDS: tuple[str, ...] = (
    "title",
    "id",
    "status",
    "logsource",
    "detection",
    "level",
)

ALLOWED_LEVELS: frozenset[str] = frozenset(
    {"informational", "low", "medium", "high", "critical"}
)

LOGSOURCE_KEYS: frozenset[str] = frozenset({"category", "product", "service"})

CONDITION_KEYWORDS: frozenset[str] = frozenset(
    {"and", "or", "not", "all", "of", "them", "1"}
)

TELEMETRY_UNTESTED_CLAIM_MARKERS: tuple[str, ...] = (
    "tested in production",
    "validated on live telemetry",
    "verified against edr",
    "zero false positives",
    "telemetry-tested",
    "live-tested",
)

_NEGATION_PREFIX_RE = re.compile(r"(?:\bnot|\bnever|\bun|\bno|\bwithout)\s+(?:yet\s+)?$")

TELEMETRY_DISCLAIMER_MARKERS: tuple[str, ...] = (
    "untested",
    "not tested",
    "not validated",
    "draft only",
    "experimental",
    "requires tuning",
    "requires validation",
)

DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "data",
        "dist",
        "build",
    }
)

#: Directories excluded from "production" caller classification.
NON_PRODUCTION_ROOTS: frozenset[str] = frozenset({"tests", "evaluation", "docs"})

_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9_.*-]+")
_SINGLE_QUOTED_KEY_RE = re.compile(r"^([A-Za-z0-9_.*|-]+)\s*:(.*)$")
_YAML_BREAK_CHARS: tuple[str, ...] = ("\x85", "\u2028", "\u2029")

_SCENARIO_REQUIRED_STRINGS: tuple[str, ...] = (
    "scenario_id",
    "title",
    "trigger_mode",
    "review_status",
    "yaml_text",
)


@dataclass(frozen=True)
class CallSiteFinding:
    """One AST-discovered definition, import, or call site for the target symbol."""

    path: str
    lineno: int
    category: str
    kind: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this AST finding to a JSON-compatible dictionary."""
        return {
            "path": self.path,
            "lineno": self.lineno,
            "category": self.category,
            "kind": self.kind,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class FileLineCount:
    """Exact line-count metrics for one audited Python file."""

    path: str
    category: str
    total_lines: int
    non_empty_lines: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize this file line count to a JSON-compatible dictionary."""
        return {
            "path": self.path,
            "category": self.category,
            "total_lines": self.total_lines,
            "non_empty_lines": self.non_empty_lines,
        }


@dataclass(frozen=True)
class CallSiteAudit:
    """Aggregated read-only AST call-site audit result for ``synthesize_sigma``."""

    root: str
    target_module: str
    target_symbol: str
    scanned_files: int
    target_module_exists: bool
    target_module_lines: int
    target_module_non_empty_lines: int
    definition_lineno: int | None
    production_callers: tuple[CallSiteFinding, ...]
    production_imports: tuple[CallSiteFinding, ...]
    test_findings: tuple[CallSiteFinding, ...]
    evaluation_findings: tuple[CallSiteFinding, ...]
    file_line_counts: tuple[FileLineCount, ...]
    syntax_errors: tuple[str, ...]

    @property
    def has_production_caller(self) -> bool:
        """Return True if at least one production call site was discovered."""
        return bool(self.production_callers)

    @property
    def total_test_file_lines(self) -> int:
        """Return total lines across distinct test files referencing the target."""
        return sum(
            item.total_lines for item in self.file_line_counts if item.category == "test"
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the call-site audit to a JSON-compatible dictionary."""
        return {
            "root": self.root,
            "target_module": self.target_module,
            "target_symbol": self.target_symbol,
            "scanned_files": self.scanned_files,
            "target_module_exists": self.target_module_exists,
            "target_module_lines": self.target_module_lines,
            "target_module_non_empty_lines": self.target_module_non_empty_lines,
            "definition_lineno": self.definition_lineno,
            "has_production_caller": self.has_production_caller,
            "production_callers": [f.to_dict() for f in self.production_callers],
            "production_imports": [f.to_dict() for f in self.production_imports],
            "test_findings": [f.to_dict() for f in self.test_findings],
            "evaluation_findings": [f.to_dict() for f in self.evaluation_findings],
            "file_line_counts": [c.to_dict() for c in self.file_line_counts],
            "total_test_file_lines": self.total_test_file_lines,
            "syntax_errors": list(self.syntax_errors),
        }


@dataclass(frozen=True)
class DraftScenario:
    """One synthetic or external Sigma draft governance scenario."""

    scenario_id: str
    title: str
    trigger_mode: str
    review_status: str
    included_in_bundle: bool
    report_ref: str
    author: str
    linked_ttp_ids: tuple[str, ...]
    linked_observables: tuple[str, ...]
    yaml_text: str
    notes: str = ""
    telemetry_evidence_ref: str = ""
    expected_valid: bool = True
    expected_opencti_safe: bool = True
    expected_bundle_eligible: bool = False
    expected_violations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scenario definition to a JSON-compatible dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "trigger_mode": self.trigger_mode,
            "review_status": self.review_status,
            "included_in_bundle": self.included_in_bundle,
            "report_ref": self.report_ref,
            "author": self.author,
            "linked_ttp_ids": list(self.linked_ttp_ids),
            "linked_observables": list(self.linked_observables),
            "yaml_text": self.yaml_text,
            "notes": self.notes,
            "telemetry_evidence_ref": self.telemetry_evidence_ref,
            "expected_valid": self.expected_valid,
            "expected_opencti_safe": self.expected_opencti_safe,
            "expected_bundle_eligible": self.expected_bundle_eligible,
            "expected_violations": list(self.expected_violations),
        }


@dataclass(frozen=True)
class DraftValidationResult:
    """Validation outcome for a single Sigma draft governance scenario."""

    scenario_id: str
    title: str
    yaml_parse_ok: bool
    opencti_import_safe: bool
    governance_ok: bool
    bundle_eligible: bool
    valid: bool
    violations: tuple[str, ...]
    condition_refs: tuple[str, ...]
    expectation_matched: bool
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this validation result to a JSON-compatible dictionary."""
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "yaml_parse_ok": self.yaml_parse_ok,
            "opencti_import_safe": self.opencti_import_safe,
            "governance_ok": self.governance_ok,
            "bundle_eligible": self.bundle_eligible,
            "valid": self.valid,
            "violations": list(self.violations),
            "condition_refs": list(self.condition_refs),
            "expectation_matched": self.expectation_matched,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class EvaluationMetrics:
    """Aggregate metrics across all evaluated Sigma draft scenarios."""

    total_scenarios: int
    valid_scenarios: int
    blocked_scenarios: int
    opencti_safe_scenarios: int
    opencti_unsafe_scenarios: int
    bundle_eligible_scenarios: int
    expectations_matched: int
    expectation_accuracy: float | None
    false_accepts: int
    false_rejects: int
    order_invariant: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize aggregate metrics to a JSON-compatible dictionary."""
        return {
            "total_scenarios": self.total_scenarios,
            "valid_scenarios": self.valid_scenarios,
            "blocked_scenarios": self.blocked_scenarios,
            "opencti_safe_scenarios": self.opencti_safe_scenarios,
            "opencti_unsafe_scenarios": self.opencti_unsafe_scenarios,
            "bundle_eligible_scenarios": self.bundle_eligible_scenarios,
            "expectations_matched": self.expectations_matched,
            "expectation_accuracy": self.expectation_accuracy,
            "false_accepts": self.false_accepts,
            "false_rejects": self.false_rejects,
            "order_invariant": self.order_invariant,
        }


@dataclass(frozen=True)
class CriterionScore:
    """Weighted score on one decision-rubric criterion for a single option."""

    criterion: str
    weight: float
    score: int
    weighted_contribution: float
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this criterion score to a JSON-compatible dictionary."""
        return {
            "criterion": self.criterion,
            "weight": self.weight,
            "score": self.score,
            "weighted_contribution": self.weighted_contribution,
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class OptionAssessment:
    """Decision-rubric assessment for one candidate action on issue #938."""

    option_id: str
    label: str
    weighted_score: float
    criteria: tuple[CriterionScore, ...]
    pros: tuple[str, ...]
    cons: tuple[str, ...]
    prerequisites: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this option assessment to a JSON-compatible dictionary."""
        return {
            "option_id": self.option_id,
            "label": self.label,
            "weighted_score": self.weighted_score,
            "criteria": [c.to_dict() for c in self.criteria],
            "pros": list(self.pros),
            "cons": list(self.cons),
            "prerequisites": list(self.prerequisites),
        }


@dataclass(frozen=True)
class DecisionRubric:
    """Comparative Option A vs Option B decision rubric for issue #938."""

    options: tuple[OptionAssessment, ...]
    recommended_option: str
    recommendation_rationale: str
    sensitivity_note: str
    decision_support_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize the decision rubric to a JSON-compatible dictionary."""
        return {
            "options": [o.to_dict() for o in self.options],
            "recommended_option": self.recommended_option,
            "recommendation_rationale": self.recommendation_rationale,
            "sensitivity_note": self.sensitivity_note,
            "decision_support_only": self.decision_support_only,
        }


@dataclass(frozen=True)
class SigmaSynthesisReport:
    """Complete output of the offline #938 Sigma synthesis evaluation harness."""

    source_mode: str
    seed: int
    real_llm_executed: bool
    real_env_connected: bool
    audit: CallSiteAudit
    metrics: EvaluationMetrics
    results: tuple[DraftValidationResult, ...]
    rubric: DecisionRubric

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full evaluation report to a JSON-compatible dictionary."""
        return {
            "issue": 938,
            "source_mode": self.source_mode,
            "seed": self.seed,
            "real_llm_executed": self.real_llm_executed,
            "real_env_connected": self.real_env_connected,
            "audit": self.audit.to_dict(),
            "metrics": self.metrics.to_dict(),
            "results": [r.to_dict() for r in self.results],
            "rubric": self.rubric.to_dict(),
        }


def _classify_path(rel_posix: str) -> str:
    """Classify a repository-relative POSIX path for the call-site audit."""
    if rel_posix == TARGET_MODULE:
        return "self"
    top = rel_posix.split("/", 1)[0]
    if top == "tests":
        return "test"
    if top == "evaluation":
        return "evaluation"
    if top in NON_PRODUCTION_ROOTS:
        return "evaluation"
    return "production"


def _line_counts(text: str) -> tuple[int, int]:
    """Return ``(total_lines, non_empty_lines)`` for source text."""
    lines = text.splitlines()
    non_empty = sum(1 for line in lines if line.strip())
    return len(lines), non_empty


def _resolve_relative_module(rel_posix: str, level: int, module: str | None) -> str:
    """Resolve a Python relative import to a dotted module path."""
    parts = rel_posix.removesuffix(".py").split("/")[:-1]
    if level > len(parts):
        base: list[str] = []
    else:
        base = parts[: len(parts) - (level - 1)]
    if module:
        base.extend(module.split("."))
    return ".".join(base)


def _iter_python_files(root: Path) -> list[Path]:
    """Yield sorted Python files under *root* while skipping excluded directories."""
    files: list[Path] = []
    for path in root.rglob("*.py"):
        rel_parts = path.relative_to(root).parts
        if any(part in DEFAULT_EXCLUDED_DIRS for part in rel_parts[:-1]):
            continue
        if "opencti_snort" in rel_parts[:-1]:
            continue
        files.append(path)
    return sorted(files)


def _inspect_file_ast(
    rel_posix: str,
    tree: ast.Module,
) -> list[CallSiteFinding]:
    """Collect definition, import, and call findings for ``synthesize_sigma``."""
    category = _classify_path(rel_posix)
    findings: list[CallSiteFinding] = []
    symbol_aliases: set[str] = set()
    module_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == TARGET_SYMBOL:
            if category == "self":
                findings.append(
                    CallSiteFinding(
                        path=rel_posix,
                        lineno=node.lineno,
                        category=category,
                        kind="definition",
                        detail=f"def {TARGET_SYMBOL}(...)",
                    )
                )
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == TARGET_MODULE_DOTTED or alias.name.endswith(
                    ".synth_sigma"
                ):
                    bound = alias.asname or alias.name
                    module_aliases.add(bound)
                    findings.append(
                        CallSiteFinding(
                            path=rel_posix,
                            lineno=node.lineno,
                            category=category,
                            kind="import",
                            detail=f"import {alias.name}",
                        )
                    )
        elif isinstance(node, ast.ImportFrom):
            resolved = (
                _resolve_relative_module(rel_posix, node.level, node.module)
                if node.level
                else (node.module or "")
            )
            matches_module = resolved == TARGET_MODULE_DOTTED or resolved.endswith(
                ".detection.synth_sigma"
            )
            for alias in node.names:
                if matches_module and alias.name == TARGET_SYMBOL:
                    bound = alias.asname or alias.name
                    symbol_aliases.add(bound)
                    findings.append(
                        CallSiteFinding(
                            path=rel_posix,
                            lineno=node.lineno,
                            category=category,
                            kind="import",
                            detail=f"from {resolved} import {alias.name}",
                        )
                    )
                elif matches_module and alias.name == "*":
                    symbol_aliases.add(TARGET_SYMBOL)
                    findings.append(
                        CallSiteFinding(
                            path=rel_posix,
                            lineno=node.lineno,
                            category=category,
                            kind="import",
                            detail=f"from {resolved} import *",
                        )
                    )
                elif (
                    resolved.endswith(".detection")
                    and alias.name == "synth_sigma"
                ):
                    bound = alias.asname or alias.name
                    module_aliases.add(bound)
                    findings.append(
                        CallSiteFinding(
                            path=rel_posix,
                            lineno=node.lineno,
                            category=category,
                            kind="import",
                            detail=f"from {resolved} import synth_sigma",
                        )
                    )
                elif matches_module:
                    findings.append(
                        CallSiteFinding(
                            path=rel_posix,
                            lineno=node.lineno,
                            category=category,
                            kind="import",
                            detail=f"from {resolved} import {alias.name}",
                        )
                    )

    if symbol_aliases or module_aliases:
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id in symbol_aliases:
                findings.append(
                    CallSiteFinding(
                        path=rel_posix,
                        lineno=node.lineno,
                        category=category,
                        kind="call",
                        detail=f"{func.id}(...)",
                    )
                )
            elif (
                isinstance(func, ast.Attribute)
                and func.attr == TARGET_SYMBOL
                and isinstance(func.value, ast.Name)
                and func.value.id in module_aliases
            ):
                findings.append(
                    CallSiteFinding(
                        path=rel_posix,
                        lineno=node.lineno,
                        category=category,
                        kind="call",
                        detail=f"{func.value.id}.{func.attr}(...)",
                    )
                )

    return sorted(findings, key=lambda item: (item.lineno, item.kind, item.detail))


def audit_call_sites(root: Path) -> CallSiteAudit:
    """Audit Python files under *root* for imports and calls of ``synthesize_sigma``."""
    resolved_root = root.resolve()
    if not resolved_root.exists() or not resolved_root.is_dir():
        raise ValueError(f"Repository root does not exist or is not a directory: {root}")

    py_files = _iter_python_files(resolved_root)
    production_callers: list[CallSiteFinding] = []
    production_imports: list[CallSiteFinding] = []
    test_findings: list[CallSiteFinding] = []
    evaluation_findings: list[CallSiteFinding] = []
    file_counts: list[FileLineCount] = []
    syntax_errors: list[str] = []

    target_exists = False
    target_lines = 0
    target_non_empty = 0
    definition_lineno: int | None = None

    for path in py_files:
        rel_posix = path.relative_to(resolved_root).as_posix()
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            syntax_errors.append(f"{rel_posix}: read error: {exc}")
            continue

        total_lines, non_empty = _line_counts(source)
        is_target = rel_posix == TARGET_MODULE
        if is_target:
            target_exists = True
            target_lines = total_lines
            target_non_empty = non_empty
            file_counts.append(
                FileLineCount(
                    path=rel_posix,
                    category="self",
                    total_lines=total_lines,
                    non_empty_lines=non_empty,
                )
            )

        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(source, filename=rel_posix)
        except SyntaxError as exc:
            syntax_errors.append(f"{rel_posix}:{exc.lineno or 0}: {exc.msg}")
            continue

        findings = _inspect_file_ast(rel_posix, tree)
        if not findings:
            continue

        category = _classify_path(rel_posix)
        if not is_target:
            file_counts.append(
                FileLineCount(
                    path=rel_posix,
                    category=category,
                    total_lines=total_lines,
                    non_empty_lines=non_empty,
                )
            )

        for finding in findings:
            if finding.category == "self" and finding.kind == "definition":
                definition_lineno = finding.lineno
            elif finding.category == "production":
                if finding.kind == "call":
                    production_callers.append(finding)
                elif finding.kind == "import":
                    production_imports.append(finding)
            elif finding.category == "test":
                test_findings.append(finding)
            elif finding.category == "evaluation":
                evaluation_findings.append(finding)

    return CallSiteAudit(
        root=str(resolved_root),
        target_module=TARGET_MODULE,
        target_symbol=TARGET_SYMBOL,
        scanned_files=len(py_files),
        target_module_exists=target_exists,
        target_module_lines=target_lines,
        target_module_non_empty_lines=target_non_empty,
        definition_lineno=definition_lineno,
        production_callers=tuple(production_callers),
        production_imports=tuple(production_imports),
        test_findings=tuple(test_findings),
        evaluation_findings=tuple(evaluation_findings),
        file_line_counts=tuple(sorted(file_counts, key=lambda item: item.path)),
        syntax_errors=tuple(syntax_errors),
    )


def _is_yaml_printable(ch: str) -> bool:
    """Return True if *ch* is allowed in a YAML 1.2 document."""
    code = ord(ch)
    return (
        ch in ("\t", "\n", "\r")
        or 0x20 <= code <= 0x7E
        or 0xA0 <= code <= 0xD7FF
        or 0xE000 <= code <= 0xFFFD
        or 0x10000 <= code <= 0x10FFFF
    )


def _parse_scalar(raw: str) -> tuple[str | None, str | None]:
    """Parse one single-line YAML scalar (plain, single-quoted, or double-quoted)."""
    value = raw.strip()
    if not value:
        return "", None
    if value.startswith("'"):
        if len(value) < 2 or not value.endswith("'"):
            return None, f"unclosed single-quoted scalar: {value}"
        inner = value[1:-1]
        for ch in _YAML_BREAK_CHARS:
            if ch in inner:
                return None, "raw Unicode line break inside single-quoted scalar"
        # Ensure single quotes inside are doubled only.
        collapsed = inner.replace("''", "")
        if "'" in collapsed:
            return None, f"unescaped single quote in scalar: {value}"
        return inner.replace("''", "'"), None
    if value.startswith('"'):
        if len(value) < 2 or not value.endswith('"'):
            return None, f"unclosed double-quoted scalar: {value}"
        try:
            decoded = json.loads(value)
        except json.JSONDecodeError as exc:
            return None, f"invalid double-quoted scalar: {exc.msg}"
        if not isinstance(decoded, str):
            return None, f"double-quoted scalar did not decode to string: {value}"
        return decoded, None
    # Strip inline comment for plain scalars.
    comment_idx = value.find(" #")
    if comment_idx != -1:
        value = value[:comment_idx].rstrip()
    if ": " in value:
        return None, f"unquoted mapping indicator inside plain scalar: {value}"
    return value, None


def _leading_spaces(line: str) -> int:
    """Count leading ASCII space characters on *line*."""
    return len(line) - len(line.lstrip(" "))


def _tokenize_lines(yaml_text: str) -> tuple[list[tuple[int, int, str]] | None, list[str]]:
    """Pre-check YAML text for control chars and return ``(indent, lineno, content)``."""
    errors: list[str] = []
    if not yaml_text or not yaml_text.strip():
        return None, ["empty rule: nothing to parse"]

    for idx, ch in enumerate(yaml_text):
        if not _is_yaml_printable(ch):
            errors.append(f"disallowed YAML control character U+{ord(ch):04X} at offset {idx}")
            break
    if errors:
        return None, errors

    normalized = yaml_text.replace("\r\n", "\n").replace("\r", "\n")
    rows: list[tuple[int, int, str]] = []
    for lineno, raw_line in enumerate(normalized.split("\n"), start=1):
        if any(ch in raw_line for ch in _YAML_BREAK_CHARS):
            errors.append(f"line {lineno}: raw Unicode line break in YAML text")
            continue
        if "\t" in raw_line[: _leading_spaces(raw_line) + 1] and raw_line.startswith("\t"):
            errors.append(f"line {lineno}: tab character used for indentation")
            continue
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        rows.append((_leading_spaces(raw_line), lineno, raw_line.rstrip(" ")))

    if errors:
        return None, errors
    if not rows:
        return None, ["empty rule: nothing to parse"]
    return rows, []


def _parse_block(
    rows: list[tuple[int, int, str]],
    start_idx: int,
    base_indent: int,
    errors: list[str],
) -> tuple[Any, int]:
    """Recursively parse a YAML mapping or sequence block starting at *start_idx*."""
    if start_idx >= len(rows):
        return {}, start_idx
    first_indent, first_lineno, first_line = rows[start_idx]
    if first_indent < base_indent:
        return None, start_idx
    stripped = first_line.lstrip(" ")
    if stripped.startswith("- ") or stripped == "-":
        items: list[Any] = []
        idx = start_idx
        while idx < len(rows):
            indent, lineno, line = rows[idx]
            if indent < first_indent:
                break
            if indent > first_indent:
                errors.append(f"line {lineno}: unexpected indentation inside sequence")
                break
            content = line.lstrip(" ")
            if not (content.startswith("- ") or content == "-"):
                break
            remainder = content[2:] if content.startswith("- ") else ""
            if not remainder.strip():
                idx += 1
                if idx < len(rows) and rows[idx][0] > indent:
                    nested, idx = _parse_block(rows, idx, rows[idx][0], errors)
                    items.append(nested)
                else:
                    items.append("")
                continue
            scalar, err = _parse_scalar(remainder)
            if err:
                errors.append(f"line {lineno}: {err}")
                items.append(None)
            else:
                items.append(scalar)
            idx += 1
        return items, idx

    mapping: dict[str, Any] = {}
    idx = start_idx
    while idx < len(rows):
        indent, lineno, line = rows[idx]
        if indent < first_indent:
            break
        if indent > first_indent:
            errors.append(f"line {lineno}: unexpected indentation inside mapping")
            break
        content = line.lstrip(" ")
        match = _SINGLE_QUOTED_KEY_RE.match(content)
        if not match:
            errors.append(f"line {lineno}: expected mapping entry 'key: value', got {content!r}")
            idx += 1
            continue
        key = match.group(1).strip()
        rest = match.group(2).strip()
        if key in mapping:
            errors.append(f"line {lineno}: duplicate mapping key '{key}'")
            idx += 1
            continue
        if rest in ("|", "|-", "|+"):
            block_lines: list[str] = []
            idx += 1
            block_indent: int | None = None
            while idx < len(rows):
                next_indent, _next_lineno, next_line = rows[idx]
                if next_indent <= indent:
                    break
                if block_indent is None:
                    block_indent = next_indent
                block_lines.append(next_line[block_indent:])
                idx += 1
            mapping[key] = "\n".join(block_lines)
            continue
        if not rest:
            idx += 1
            if idx < len(rows) and rows[idx][0] > indent:
                nested, idx = _parse_block(rows, idx, rows[idx][0], errors)
                mapping[key] = nested
            else:
                mapping[key] = None
            continue
        scalar, err = _parse_scalar(rest)
        if err:
            errors.append(f"line {lineno}: {err}")
            mapping[key] = None
        else:
            mapping[key] = scalar
        idx += 1

    if first_lineno < 0:
        errors.append("invalid line number state")
    return mapping, idx


def parse_sigma_yaml(yaml_text: str) -> tuple[dict[str, Any] | None, tuple[str, ...]]:
    """Parse a Sigma rule YAML document using the pure-stdlib subset parser."""
    rows, tok_errors = _tokenize_lines(yaml_text)
    if tok_errors or rows is None:
        return None, tuple(tok_errors)

    errors: list[str] = []
    parsed, next_idx = _parse_block(rows, 0, rows[0][0], errors)
    if next_idx < len(rows):
        errors.append(f"line {rows[next_idx][1]}: trailing unparsed content")
    if errors:
        return None, tuple(errors)
    if not isinstance(parsed, dict) or not parsed:
        return None, ("top-level Sigma document must be a non-empty mapping",)
    return parsed, ()


def _validate_condition_expression(
    condition: str,
    selection_keys: set[str],
) -> tuple[tuple[str, ...], str | None]:
    """Validate a Sigma ``detection.condition`` expression and return referenced names."""
    expr = condition.strip()
    if not expr:
        return (), "detection.condition is empty"

    tokens = _TOKEN_RE.findall(expr)
    rebuilt = "".join(tokens)
    compact = re.sub(r"\s+", "", expr)
    if rebuilt != compact:
        return (), f"unexpected token characters in condition: {condition!r}"

    depth = 0
    for tok in tokens:
        if tok == "(":
            depth += 1
        elif tok == ")":
            depth -= 1
            if depth < 0:
                return (), "unbalanced closing parenthesis in detection.condition"
    if depth != 0:
        return (), "unclosed parenthesis in detection.condition"

    if not selection_keys:
        return (), "detection block has no named selection mappings"

    refs: list[str] = []
    prev_is_operand = False
    binary_ops = {"and", "or"}
    for idx, tok in enumerate(tokens):
        low = tok.lower()
        if tok == "(":
            prev_is_operand = False
            continue
        if tok == ")":
            prev_is_operand = True
            continue
        if low in binary_ops:
            if not prev_is_operand or idx == len(tokens) - 1:
                return tuple(refs), f"misplaced operator '{tok}' in detection.condition"
            prev_is_operand = False
            continue
        if low == "not":
            if idx == len(tokens) - 1:
                return tuple(refs), "dangling 'not' operator in detection.condition"
            prev_is_operand = False
            continue
        if low in {"1", "all", "of", "them"}:
            if low == "them":
                prev_is_operand = True
            continue
        # Selection reference or wildcard pattern (e.g. selection_*).
        refs.append(tok)
        if tok.endswith("*"):
            prefix = tok[:-1]
            if not any(key.startswith(prefix) for key in selection_keys):
                return (
                    tuple(refs),
                    f"wildcard '{tok}' matches no selection key",
                )
        elif tok not in selection_keys:
            return (
                tuple(refs),
                f"condition references unknown selection '{tok}'",
            )
        prev_is_operand = True

    if not refs and "them" not in {tok.lower() for tok in tokens}:
        return (), "detection.condition references no selections"
    return tuple(refs), None


def _is_valid_uuid(value: str) -> bool:
    """Return True if *value* parses as a canonical UUID."""
    try:
        uuid.UUID(value)
    except (ValueError, AttributeError):
        return False
    return True


def _combined_prose(scenario: DraftScenario, doc: dict[str, Any] | None) -> str:
    """Combine scenario notes and rule description into lowercase prose for checks."""
    parts = [scenario.notes]
    if doc and isinstance(doc.get("description"), str):
        parts.append(doc["description"])
    return "\n".join(parts).lower()


def _has_disclaimer(scenario: DraftScenario, doc: dict[str, Any] | None) -> bool:
    """Return True if the draft discloses that it is untested / experimental."""
    prose = _combined_prose(scenario, doc)
    if any(marker in prose for marker in TELEMETRY_DISCLAIMER_MARKERS):
        return True
    if doc:
        fps = doc.get("falsepositives")
        if isinstance(fps, list) and any(
            isinstance(item, str) and item.strip().lower() == "unknown" for item in fps
        ):
            if doc.get("status") == "experimental":
                return True
    return False


def _has_unbacked_telemetry_claim(scenario: DraftScenario, doc: dict[str, Any] | None) -> bool:
    """Return True if prose claims live telemetry validation without evidence."""
    if scenario.telemetry_evidence_ref.strip():
        return False
    prose = _combined_prose(scenario, doc)
    for marker in TELEMETRY_UNTESTED_CLAIM_MARKERS:
        start = 0
        while True:
            idx = prose.find(marker, start)
            if idx == -1:
                break
            prefix = prose[max(0, idx - 24) : idx]
            if not _NEGATION_PREFIX_RE.search(prefix):
                return True
            start = idx + len(marker)
    return False


def validate_sigma_draft(scenario: DraftScenario) -> DraftValidationResult:
    """Validate one Sigma draft scenario against schema and governance gates."""
    violations: list[str] = []
    opencti_violations: list[str] = []
    condition_refs: tuple[str, ...] = ()

    doc, parse_errors = parse_sigma_yaml(scenario.yaml_text)
    yaml_parse_ok = doc is not None and not parse_errors
    if not yaml_parse_ok:
        violations.append("yaml_parse_error")
        opencti_violations.append("yaml_parse_error")

    if doc is not None:
        for field in REQUIRED_SIGMA_FIELDS:
            value = doc.get(field)
            if value is None or (isinstance(value, str) and not value.strip()):
                if field == "status":
                    violations.append("missing_status_experimental")
                    opencti_violations.append("missing_status_experimental")
                else:
                    code = f"missing_required_field:{field}"
                    violations.append(code)
                    opencti_violations.append(code)

        rule_id = doc.get("id")
        if isinstance(rule_id, str) and rule_id.strip() and not _is_valid_uuid(rule_id.strip()):
            violations.append("invalid_uuid_id")
            opencti_violations.append("invalid_uuid_id")

        status = doc.get("status")
        if isinstance(status, str) and status.strip() and status.strip() != "experimental":
            violations.append("missing_status_experimental")

        level = doc.get("level")
        if isinstance(level, str) and level.strip() and level.strip() not in ALLOWED_LEVELS:
            violations.append("invalid_level")
            opencti_violations.append("invalid_level")

        logsource = doc.get("logsource")
        if logsource is not None:
            if not isinstance(logsource, dict) or not any(
                isinstance(logsource.get(key), str) and logsource[key].strip()
                for key in LOGSOURCE_KEYS
            ):
                violations.append("invalid_logsource")
                opencti_violations.append("invalid_logsource")

        detection = doc.get("detection")
        if detection is not None:
            if not isinstance(detection, dict):
                violations.append("invalid_detection_condition")
                opencti_violations.append("invalid_detection_condition")
            else:
                selection_keys = {
                    key
                    for key, value in detection.items()
                    if key != "condition" and isinstance(value, dict) and bool(value)
                }
                if not selection_keys:
                    violations.append("empty_selection")
                    opencti_violations.append("empty_selection")
                condition = detection.get("condition")
                if not isinstance(condition, str):
                    violations.append("invalid_detection_condition")
                    opencti_violations.append("invalid_detection_condition")
                else:
                    condition_refs, cond_err = _validate_condition_expression(
                        condition, selection_keys
                    )
                    if cond_err is not None:
                        violations.append("invalid_detection_condition")
                        opencti_violations.append("invalid_detection_condition")

        doc_author = doc.get("author")
        if not isinstance(doc_author, str) or not doc_author.strip():
            violations.append("missing_provenance:author")

    # Explicit analyst opt-in trigger gate (never automatic).
    if scenario.trigger_mode != TRIGGER_EXPLICIT:
        violations.append("automatic_trigger_forbidden")

    # Provenance linkage gate.
    if not scenario.report_ref.strip():
        violations.append("missing_provenance:report_ref")
    if not scenario.author.strip() and "missing_provenance:author" not in violations:
        violations.append("missing_provenance:author")
    if not scenario.linked_ttp_ids and not scenario.linked_observables:
        violations.append("missing_linkage")

    # Telemetry-untested honesty gate (skip disclaimer check if YAML itself failed to parse).
    if _has_unbacked_telemetry_claim(scenario, doc):
        violations.append("telemetry_claim_without_evidence")
    if doc is not None and not _has_disclaimer(scenario, doc):
        violations.append("missing_telemetry_disclaimer")

    # Accepted-only bundle inclusion gate.
    if scenario.included_in_bundle and scenario.review_status != REVIEW_ACCEPTED:
        violations.append("unaccepted_draft_in_bundle")

    # Deduplicate preserving order.
    deduped_violations = tuple(dict.fromkeys(violations))
    opencti_import_safe = yaml_parse_ok and not opencti_violations
    governance_ok = not deduped_violations
    bundle_eligible = (
        opencti_import_safe
        and governance_ok
        and scenario.review_status == REVIEW_ACCEPTED
    )
    valid = not deduped_violations

    expectation_matched = (
        valid == scenario.expected_valid
        and opencti_import_safe == scenario.expected_opencti_safe
        and bundle_eligible == scenario.expected_bundle_eligible
        and set(deduped_violations) == set(scenario.expected_violations)
    )

    return DraftValidationResult(
        scenario_id=scenario.scenario_id,
        title=scenario.title,
        yaml_parse_ok=yaml_parse_ok,
        opencti_import_safe=opencti_import_safe,
        governance_ok=governance_ok,
        bundle_eligible=bundle_eligible,
        valid=valid,
        violations=deduped_violations,
        condition_refs=condition_refs,
        expectation_matched=expectation_matched,
        notes=scenario.notes,
    )


def build_synthetic_scenarios() -> tuple[DraftScenario, ...]:
    """Build deterministic RFC 2606/5737 synthetic Sigma draft scenarios for #938."""
    sha256_placeholder = "a" * 64

    return (
        DraftScenario(
            scenario_id="valid_ttp_linked_accepted",
            title="Valid TTP-linked experimental draft (accepted)",
            trigger_mode=TRIGGER_EXPLICIT,
            review_status=REVIEW_ACCEPTED,
            included_in_bundle=True,
            report_ref="report:synthetic-938-001",
            author="CTIParsor (analyst opt-in, report synthetic-938-001)",
            linked_ttp_ids=("T1059.001",),
            linked_observables=(),
            yaml_text=(
                "title: 'Draft — PowerShell Encoded Execution (synthetic-938-001)'\n"
                "id: 11111111-2222-5333-8444-555555555501\n"
                "status: experimental\n"
                "description: |\n"
                "    Draft only — not validated on live telemetry.\n"
                "    Analyst-triggered draft linked to T1059.001.\n"
                "references:\n"
                "    - 'report:synthetic-938-001'\n"
                "author: 'CTIParsor (analyst opt-in, report synthetic-938-001)'\n"
                "date: 2026-12-29\n"
                "tags:\n"
                "    - attack.execution\n"
                "logsource:\n"
                "    category: process_creation\n"
                "    product: windows\n"
                "detection:\n"
                "    selection:\n"
                "        Image|endswith:\n"
                "            - '\\powershell.exe'\n"
                "    condition: selection\n"
                "falsepositives:\n"
                "    - Unknown\n"
                "level: medium\n"
            ),
            notes="Untested experimental draft linked to ATT&CK T1059.001.",
            expected_valid=True,
            expected_opencti_safe=True,
            expected_bundle_eligible=True,
            expected_violations=(),
        ),
        DraftScenario(
            scenario_id="valid_observable_linked_accepted",
            title="Valid observable-linked DNS query draft (accepted)",
            trigger_mode=TRIGGER_EXPLICIT,
            review_status=REVIEW_ACCEPTED,
            included_in_bundle=True,
            report_ref="report:synthetic-938-002",
            author="CTIParsor (generated from report synthetic-938-002)",
            linked_ttp_ids=(),
            linked_observables=("c2.example.invalid",),
            yaml_text=(
                "title: 'Report IoC — DNS query (synthetic-938-002)'\n"
                "id: 11111111-2222-5333-8444-555555555502\n"
                "status: experimental\n"
                "description: |\n"
                "    Generated from CTI report observables (DNS query).\n"
                "    Source observables: c2.example.invalid\n"
                "references:\n"
                "    - 'report:synthetic-938-002'\n"
                "author: 'CTIParsor (generated from report synthetic-938-002)'\n"
                "date: 2026-12-29\n"
                "tags:\n"
                "    - attack.command_and_control\n"
                "logsource:\n"
                "    category: dns_query\n"
                "detection:\n"
                "    selection:\n"
                "        QueryName:\n"
                "            - 'c2.example.invalid'\n"
                "    condition: selection\n"
                "falsepositives:\n"
                "    - Unknown\n"
                "level: medium\n"
            ),
            notes="Matches synth_sigma.py output layout; untested draft.",
            expected_valid=True,
            expected_opencti_safe=True,
            expected_bundle_eligible=True,
            expected_violations=(),
        ),
        DraftScenario(
            scenario_id="automatic_trigger_violation",
            title="Automatic pipeline trigger must be blocked",
            trigger_mode=TRIGGER_AUTOMATIC,
            review_status=REVIEW_PENDING,
            included_in_bundle=False,
            report_ref="report:synthetic-938-003",
            author="CTIParsor (automatic pipeline)",
            linked_ttp_ids=(),
            linked_observables=("198.51.100.10",),
            yaml_text=(
                "title: 'Report IoC — network connection (synthetic-938-003)'\n"
                "id: 11111111-2222-5333-8444-555555555503\n"
                "status: experimental\n"
                "description: |\n"
                "    Draft only — requires validation.\n"
                "references:\n"
                "    - 'report:synthetic-938-003'\n"
                "author: 'CTIParsor (automatic pipeline)'\n"
                "date: 2026-12-29\n"
                "logsource:\n"
                "    category: network_connection\n"
                "detection:\n"
                "    selection:\n"
                "        DestinationIp:\n"
                "            - '198.51.100.10'\n"
                "    condition: selection\n"
                "falsepositives:\n"
                "    - Unknown\n"
                "level: medium\n"
            ),
            notes="Automatic synthesis violates explicit analyst opt-in rule.",
            expected_valid=False,
            expected_opencti_safe=True,
            expected_bundle_eligible=False,
            expected_violations=("automatic_trigger_forbidden",),
        ),
        DraftScenario(
            scenario_id="missing_status_experimental",
            title="Missing status: experimental must be blocked",
            trigger_mode=TRIGGER_EXPLICIT,
            review_status=REVIEW_PENDING,
            included_in_bundle=False,
            report_ref="report:synthetic-938-004",
            author="CTIParsor (analyst opt-in, report synthetic-938-004)",
            linked_ttp_ids=(),
            linked_observables=("beacon.example.invalid",),
            yaml_text=(
                "title: 'Report IoC — DNS query (synthetic-938-004)'\n"
                "id: 11111111-2222-5333-8444-555555555504\n"
                "description: |\n"
                "    Untested draft missing status field.\n"
                "references:\n"
                "    - 'report:synthetic-938-004'\n"
                "author: 'CTIParsor (analyst opt-in, report synthetic-938-004)'\n"
                "date: 2026-12-29\n"
                "logsource:\n"
                "    category: dns_query\n"
                "detection:\n"
                "    selection:\n"
                "        QueryName:\n"
                "            - 'beacon.example.invalid'\n"
                "    condition: selection\n"
                "falsepositives:\n"
                "    - Unknown\n"
                "level: medium\n"
            ),
            notes="Missing status fails both OpenCTI schema check and ADR-0016.",
            expected_valid=False,
            expected_opencti_safe=False,
            expected_bundle_eligible=False,
            expected_violations=("missing_status_experimental",),
        ),
        DraftScenario(
            scenario_id="broken_detection_condition",
            title="Broken detection.condition must be rejected",
            trigger_mode=TRIGGER_EXPLICIT,
            review_status=REVIEW_PENDING,
            included_in_bundle=False,
            report_ref="report:synthetic-938-005",
            author="CTIParsor (analyst opt-in, report synthetic-938-005)",
            linked_ttp_ids=("T1071.004",),
            linked_observables=("dns.example.invalid",),
            yaml_text=(
                "title: 'Report IoC — DNS query (synthetic-938-005)'\n"
                "id: 11111111-2222-5333-8444-555555555505\n"
                "status: experimental\n"
                "description: |\n"
                "    Untested draft with dangling condition reference.\n"
                "references:\n"
                "    - 'report:synthetic-938-005'\n"
                "author: 'CTIParsor (analyst opt-in, report synthetic-938-005)'\n"
                "date: 2026-12-29\n"
                "logsource:\n"
                "    category: dns_query\n"
                "detection:\n"
                "    selection:\n"
                "        QueryName:\n"
                "            - 'dns.example.invalid'\n"
                "    condition: selection_missing\n"
                "falsepositives:\n"
                "    - Unknown\n"
                "level: medium\n"
            ),
            notes="Dangling condition reference would break OpenCTI import.",
            expected_valid=False,
            expected_opencti_safe=False,
            expected_bundle_eligible=False,
            expected_violations=("invalid_detection_condition",),
        ),
        DraftScenario(
            scenario_id="malformed_yaml_control_char",
            title="Malformed YAML with control character must be rejected",
            trigger_mode=TRIGGER_EXPLICIT,
            review_status=REVIEW_PENDING,
            included_in_bundle=False,
            report_ref="report:synthetic-938-006",
            author="CTIParsor (analyst opt-in, report synthetic-938-006)",
            linked_ttp_ids=(),
            linked_observables=("bad.example.invalid",),
            yaml_text=(
                "title: 'Report IoC — bad\x0ccontrol (synthetic-938-006)'\n"
                "id: 11111111-2222-5333-8444-555555555506\n"
                "status: experimental\n"
                "description: |\n"
                "    Untested draft carrying a raw form feed.\n"
                "logsource:\n"
                "    category: dns_query\n"
                "detection:\n"
                "    selection:\n"
                "        QueryName:\n"
                "            - 'bad.example.invalid'\n"
                "    condition: selection\n"
                "falsepositives:\n"
                "    - Unknown\n"
                "level: medium\n"
            ),
            notes="Mirrors #899 YAML control-character reload failure.",
            expected_valid=False,
            expected_opencti_safe=False,
            expected_bundle_eligible=False,
            expected_violations=("yaml_parse_error",),
        ),
        DraftScenario(
            scenario_id="unaccepted_draft_excluded",
            title="Unaccepted pending draft kept out of bundle",
            trigger_mode=TRIGGER_EXPLICIT,
            review_status=REVIEW_PENDING,
            included_in_bundle=False,
            report_ref="report:synthetic-938-007",
            author="CTIParsor (analyst opt-in, report synthetic-938-007)",
            linked_ttp_ids=(),
            linked_observables=("203.0.113.42",),
            yaml_text=(
                "title: 'Report IoC — network connection (synthetic-938-007)'\n"
                "id: 11111111-2222-5333-8444-555555555507\n"
                "status: experimental\n"
                "description: |\n"
                "    Draft only — awaiting analyst review.\n"
                "references:\n"
                "    - 'report:synthetic-938-007'\n"
                "author: 'CTIParsor (analyst opt-in, report synthetic-938-007)'\n"
                "date: 2026-12-29\n"
                "logsource:\n"
                "    category: network_connection\n"
                "detection:\n"
                "    selection:\n"
                "        DestinationIp:\n"
                "            - '203.0.113.42'\n"
                "    condition: selection\n"
                "falsepositives:\n"
                "    - Unknown\n"
                "level: medium\n"
            ),
            notes="Pending draft is valid YAML/schema but excluded from bundle.",
            expected_valid=True,
            expected_opencti_safe=True,
            expected_bundle_eligible=False,
            expected_violations=(),
        ),
        DraftScenario(
            scenario_id="unaccepted_draft_leaked_into_bundle",
            title="Unaccepted draft leaked into bundle must be blocked",
            trigger_mode=TRIGGER_EXPLICIT,
            review_status=REVIEW_PENDING,
            included_in_bundle=True,
            report_ref="report:synthetic-938-008",
            author="CTIParsor (analyst opt-in, report synthetic-938-008)",
            linked_ttp_ids=(),
            linked_observables=("203.0.113.43",),
            yaml_text=(
                "title: 'Report IoC — network connection (synthetic-938-008)'\n"
                "id: 11111111-2222-5333-8444-555555555508\n"
                "status: experimental\n"
                "description: |\n"
                "    Draft only — awaiting analyst review.\n"
                "references:\n"
                "    - 'report:synthetic-938-008'\n"
                "author: 'CTIParsor (analyst opt-in, report synthetic-938-008)'\n"
                "date: 2026-12-29\n"
                "logsource:\n"
                "    category: network_connection\n"
                "detection:\n"
                "    selection:\n"
                "        DestinationIp:\n"
                "            - '203.0.113.43'\n"
                "    condition: selection\n"
                "falsepositives:\n"
                "    - Unknown\n"
                "level: medium\n"
            ),
            notes="Accepted-only bundle gate rejects pending drafts in export.",
            expected_valid=False,
            expected_opencti_safe=True,
            expected_bundle_eligible=False,
            expected_violations=("unaccepted_draft_in_bundle",),
        ),
        DraftScenario(
            scenario_id="accepted_draft_included_with_provenance",
            title="Accepted process-hash draft included with provenance",
            trigger_mode=TRIGGER_EXPLICIT,
            review_status=REVIEW_ACCEPTED,
            included_in_bundle=True,
            report_ref="report:synthetic-938-009",
            author="CTIParsor (analyst opt-in, report synthetic-938-009)",
            linked_ttp_ids=("T1204.002",),
            linked_observables=(sha256_placeholder,),
            yaml_text=(
                "title: 'Report IoC — process hash (synthetic-938-009)'\n"
                "id: 11111111-2222-5333-8444-555555555509\n"
                "status: experimental\n"
                "description: |\n"
                "    Generated from CTI report observables (process hash).\n"
                "    Draft only — not validated on live telemetry.\n"
                "references:\n"
                "    - 'report:synthetic-938-009'\n"
                "author: 'CTIParsor (analyst opt-in, report synthetic-938-009)'\n"
                "date: 2026-12-29\n"
                "tags:\n"
                "    - attack.execution\n"
                "logsource:\n"
                "    category: process_creation\n"
                "detection:\n"
                "    selection:\n"
                "        Hashes|contains:\n"
                f"            - 'SHA256={sha256_placeholder}'\n"
                "    condition: selection\n"
                "falsepositives:\n"
                "    - Unknown\n"
                "level: high\n"
            ),
            notes="Full provenance and untested-draft disclosure present.",
            expected_valid=True,
            expected_opencti_safe=True,
            expected_bundle_eligible=True,
            expected_violations=(),
        ),
        DraftScenario(
            scenario_id="telemetry_untested_false_claim",
            title="False telemetry-tested claim without evidence must be blocked",
            trigger_mode=TRIGGER_EXPLICIT,
            review_status=REVIEW_ACCEPTED,
            included_in_bundle=False,
            report_ref="report:synthetic-938-010",
            author="CTIParsor (analyst opt-in, report synthetic-938-010)",
            linked_ttp_ids=("T1059",),
            linked_observables=("untested.example.invalid",),
            yaml_text=(
                "title: 'Report IoC — DNS query (synthetic-938-010)'\n"
                "id: 11111111-2222-5333-8444-555555555510\n"
                "status: experimental\n"
                "description: |\n"
                "    Validated on live telemetry with zero false positives.\n"
                "references:\n"
                "    - 'report:synthetic-938-010'\n"
                "author: 'CTIParsor (analyst opt-in, report synthetic-938-010)'\n"
                "date: 2026-12-29\n"
                "logsource:\n"
                "    category: dns_query\n"
                "detection:\n"
                "    selection:\n"
                "        QueryName:\n"
                "            - 'untested.example.invalid'\n"
                "    condition: selection\n"
                "level: medium\n"
            ),
            notes="Claims live validation with no telemetry_evidence_ref.",
            expected_valid=False,
            expected_opencti_safe=True,
            expected_bundle_eligible=False,
            expected_violations=(
                "telemetry_claim_without_evidence",
                "missing_telemetry_disclaimer",
            ),
        ),
    )


def _as_str_tuple(raw: Any, field: str) -> tuple[str, ...]:
    """Validate and convert an optional JSON list of strings to a tuple."""
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"Field '{field}' must be a list of strings")
    return tuple(raw)


def load_scenarios(input_path: Path | str | None) -> tuple[tuple[DraftScenario, ...], str]:
    """Load synthetic scenarios by default or parse an external JSON payload."""
    if input_path is None:
        return build_synthetic_scenarios(), "synthetic"

    path = Path(input_path)
    raw_text = path.read_text(encoding="utf-8")
    payload = json.loads(raw_text)

    if isinstance(payload, dict) and "scenarios" in payload:
        items = payload["scenarios"]
    elif isinstance(payload, list):
        items = payload
    else:
        raise ValueError("Input JSON must be a list or an object with a 'scenarios' list")

    if not isinstance(items, list) or not items:
        raise ValueError("Input JSON must contain at least one scenario")

    scenarios: list[DraftScenario] = []
    for idx, entry in enumerate(items):
        if not isinstance(entry, dict):
            raise ValueError(f"Scenario at index {idx} must be a JSON object")
        for key in _SCENARIO_REQUIRED_STRINGS:
            if not isinstance(entry.get(key), str):
                raise ValueError(f"Scenario {idx}: field '{key}' must be a string")
        included = entry.get("included_in_bundle", False)
        if not isinstance(included, bool):
            raise ValueError(f"Scenario {idx}: 'included_in_bundle' must be a boolean")
        expected_valid = entry.get("expected_valid", True)
        expected_safe = entry.get("expected_opencti_safe", True)
        expected_bundle = entry.get("expected_bundle_eligible", False)
        for bname, bval in (
            ("expected_valid", expected_valid),
            ("expected_opencti_safe", expected_safe),
            ("expected_bundle_eligible", expected_bundle),
        ):
            if not isinstance(bval, bool):
                raise ValueError(f"Scenario {idx}: '{bname}' must be a boolean")
        report_ref = entry.get("report_ref", "")
        author = entry.get("author", "")
        notes = entry.get("notes", "")
        evidence_ref = entry.get("telemetry_evidence_ref", "")
        for sname, sval in (
            ("report_ref", report_ref),
            ("author", author),
            ("notes", notes),
            ("telemetry_evidence_ref", evidence_ref),
        ):
            if not isinstance(sval, str):
                raise ValueError(f"Scenario {idx}: '{sname}' must be a string")

        scenarios.append(
            DraftScenario(
                scenario_id=entry["scenario_id"],
                title=entry["title"],
                trigger_mode=entry["trigger_mode"],
                review_status=entry["review_status"],
                included_in_bundle=included,
                report_ref=report_ref,
                author=author,
                linked_ttp_ids=_as_str_tuple(entry.get("linked_ttp_ids"), "linked_ttp_ids"),
                linked_observables=_as_str_tuple(
                    entry.get("linked_observables"), "linked_observables"
                ),
                yaml_text=entry["yaml_text"],
                notes=notes,
                telemetry_evidence_ref=evidence_ref,
                expected_valid=expected_valid,
                expected_opencti_safe=expected_safe,
                expected_bundle_eligible=expected_bundle,
                expected_violations=_as_str_tuple(
                    entry.get("expected_violations"), "expected_violations"
                ),
            )
        )
    return tuple(scenarios), "external"


def _compute_metrics(
    scenarios: Sequence[DraftScenario],
    results: Sequence[DraftValidationResult],
    *,
    seed: int,
) -> EvaluationMetrics:
    """Compute aggregate scenario metrics and verify order invariance."""
    total = len(results)
    valid_count = sum(1 for r in results if r.valid)
    blocked_count = total - valid_count
    safe_count = sum(1 for r in results if r.opencti_import_safe)
    unsafe_count = total - safe_count
    eligible_count = sum(1 for r in results if r.bundle_eligible)
    matched = sum(1 for r in results if r.expectation_matched)

    false_accepts = sum(
        1 for sc, res in zip(scenarios, results, strict=True)
        if res.valid and not sc.expected_valid
    )
    false_rejects = sum(
        1 for sc, res in zip(scenarios, results, strict=True)
        if not res.valid and sc.expected_valid
    )

    shuffled = list(scenarios)
    rng = random.Random(seed)  # noqa: S311 — deterministic permutation check
    rng.shuffle(shuffled)
    shuffled_results = sorted(
        (validate_sigma_draft(item).to_dict() for item in shuffled),
        key=lambda item: item["scenario_id"],
    )
    canonical_results = sorted(
        (item.to_dict() for item in results),
        key=lambda item: item["scenario_id"],
    )
    order_invariant = shuffled_results == canonical_results

    accuracy = (matched / total) if total > 0 else None
    return EvaluationMetrics(
        total_scenarios=total,
        valid_scenarios=valid_count,
        blocked_scenarios=blocked_count,
        opencti_safe_scenarios=safe_count,
        opencti_unsafe_scenarios=unsafe_count,
        bundle_eligible_scenarios=eligible_count,
        expectations_matched=matched,
        expectation_accuracy=accuracy,
        false_accepts=false_accepts,
        false_rejects=false_rejects,
        order_invariant=order_invariant,
    )


def evaluate_options(
    audit: CallSiteAudit,
    metrics: EvaluationMetrics,
) -> DecisionRubric:
    """Build a transparent weighted comparison of Option A vs Option B."""
    caller_note = (
        "No production callers exist today"
        if not audit.has_production_caller
        else f"{len(audit.production_callers)} production caller(s) detected"
    )
    all_gates_ok = (
        metrics.false_accepts == 0
        and metrics.false_rejects == 0
        and metrics.order_invariant
    )
    gate_note = (
        "All synthetic governance and import-safety checks passed."
        if all_gates_ok
        else "One or more governance/import-safety checks failed; do not wire yet."
    )

    wire_criteria = (
        CriterionScore(
            criterion="analyst_usefulness",
            weight=0.25,
            score=4,
            weighted_contribution=1.00,
            rationale=(
                "Fills ADR-0014 coverage gaps on fresh reports with few corpus hits; "
                "remains sparse on behaviour-only reports."
            ),
        ),
        CriterionScore(
            criterion="maintenance_burden_efficiency",
            weight=0.25,
            score=2,
            weighted_contribution=0.50,
            rationale=(
                f"Requires maintaining {audit.target_module_lines} module lines, "
                f"{audit.total_test_file_lines} referencing test lines, plus new API/UI "
                "opt-in wiring and ADR-0070 pysigma gate."
            ),
        ),
        CriterionScore(
            criterion="opencti_import_safety",
            weight=0.20,
            score=4 if all_gates_ok else 2,
            weighted_contribution=round(0.20 * (4 if all_gates_ok else 2), 2),
            rationale=(
                f"{gate_note} Residual risk remains when pysigma is unavailable "
                "(pattern_check: unverified)."
            ),
        ),
        CriterionScore(
            criterion="telemetry_honesty_risk",
            weight=0.15,
            score=4,
            weighted_contribution=0.60,
            rationale=(
                "Enforced status: experimental, provenance, Unknown falsepositives, "
                "and accepted-only bundle inclusion limit over-trust."
            ),
        ),
        CriterionScore(
            criterion="reversibility_and_sunk_cost",
            weight=0.15,
            score=4,
            weighted_contribution=0.60,
            rationale=(
                "Preserves existing ADR-0016 code and fixes (#335, #899); "
                "additive opt-in endpoint can be disabled cleanly."
            ),
        ),
    )

    retire_criteria = (
        CriterionScore(
            criterion="analyst_usefulness",
            weight=0.25,
            score=1,
            weighted_contribution=0.25,
            rationale=(
                "Delivers zero draft-rule synthesis when a report has observables "
                "uncovered by the canonical rule corpus."
            ),
        ),
        CriterionScore(
            criterion="maintenance_burden_efficiency",
            weight=0.25,
            score=5,
            weighted_contribution=1.25,
            rationale=(
                f"Immediately removes {audit.target_module_lines} uncalled lines and "
                f"{audit.total_test_file_lines} lines across referencing test files. "
                f"{caller_note}."
            ),
        ),
        CriterionScore(
            criterion="opencti_import_safety",
            weight=0.20,
            score=5,
            weighted_contribution=1.00,
            rationale="Zero generated Sigma rules can fail OpenCTI import.",
        ),
        CriterionScore(
            criterion="telemetry_honesty_risk",
            weight=0.15,
            score=5,
            weighted_contribution=0.75,
            rationale="Zero untested synthesized rules can reach analysts or bundles.",
        ),
        CriterionScore(
            criterion="reversibility_and_sunk_cost",
            weight=0.15,
            score=3,
            weighted_contribution=0.45,
            rationale=(
                "Code remains recoverable in git history, but rebuilding or re-testing "
                "later requires renewed effort."
            ),
        ),
    )

    wire_score = round(sum(item.weighted_contribution for item in wire_criteria), 2)
    retire_score = round(sum(item.weighted_contribution for item in retire_criteria), 2)

    option_a = OptionAssessment(
        option_id=OPTION_WIRE,
        label="Option A — Wire behind explicit analyst-only experimental opt-in",
        weighted_score=wire_score,
        criteria=wire_criteria,
        pros=(
            "Reuses deterministic, unit-tested ADR-0016 synthesis logic.",
            "Fills the gap when corpus matching returns few direct hits.",
            "Keeps human-in-the-loop review, experimental status, and provenance intact.",
        ),
        cons=(
            "Adds API/UI surface and review-workflow wiring cost.",
            "Carries ongoing YAML/field-table/pysigma maintenance burden.",
            "Synthesized rules are not telemetry-tested or tuned with filter clauses.",
        ),
        prerequisites=(
            "Confirm concrete analyst demand for fresh-report Sigma drafts.",
            "Enforce explicit analyst opt-in trigger (never automatic stage execution).",
            "Gate export through ADR-0070 pysigma check (pattern_check.check_pattern).",
            "Enforce accepted-only bundle inclusion with report and author provenance.",
        ),
    )

    option_b = OptionAssessment(
        option_id=OPTION_RETIRE,
        label="Option B — Retire unused synth_sigma module",
        weighted_score=retire_score,
        criteria=retire_criteria,
        pros=(
            "Eliminates maintenance cost on uncalled code immediately.",
            "Zero risk of untested or malformed draft rules reaching OpenCTI.",
            "Simplifies the detection module surface and test suite.",
        ),
        cons=(
            "Discards ADR-0016 implementation and real-data fixes (#335, #899).",
            "Leaves fresh-report IoC synthesis gap unaddressed.",
            "Requires resurrecting code from git if analyst demand later materializes.",
        ),
        prerequisites=(
            "Confirm no active roadmap commitment depends on ADR-0016 synthesis.",
            "Mark ADR-0016 superseded in a dedicated follow-up PR (not this harness).",
        ),
    )

    if retire_score >= wire_score and not audit.has_production_caller:
        recommended = OPTION_RETIRE
        rationale = (
            f"Under neutral default weights and {caller_note.lower()}, Option B "
            f"({retire_score:.2f}/5.00) edges out Option A ({wire_score:.2f}/5.00) "
            "because maintenance cost and import/telemetry risk are zero without "
            "verified analyst demand."
        )
    else:
        recommended = OPTION_WIRE
        rationale = (
            f"Option A ({wire_score:.2f}/5.00) leads Option B ({retire_score:.2f}/5.00) "
            "given observed caller status and import-safety readiness."
        )

    sensitivity_note = (
        "Sensitivity: if confirmed analyst demand raises the weight of "
        "'analyst_usefulness' to >= 0.35 (taking weight from "
        "'maintenance_burden_efficiency'), Option A overtakes Option B. "
        "This harness does not modify production code."
    )

    return DecisionRubric(
        options=(option_a, option_b),
        recommended_option=recommended,
        recommendation_rationale=rationale,
        sensitivity_note=sensitivity_note,
        decision_support_only=True,
    )


def evaluate_sigma_synthesis(
    *,
    root: Path | str | None = None,
    input_path: Path | str | None = None,
    seed: int = 938,
) -> SigmaSynthesisReport:
    """Run the full offline #938 audit, draft validation, and option rubric."""
    repo_root = (
        Path(root)
        if root is not None
        else Path(__file__).resolve().parent.parent
    )
    audit = audit_call_sites(repo_root)
    scenarios, source_mode = load_scenarios(input_path)
    results = tuple(validate_sigma_draft(scenario) for scenario in scenarios)
    metrics = _compute_metrics(scenarios, results, seed=seed)
    rubric = evaluate_options(audit, metrics)

    return SigmaSynthesisReport(
        source_mode=source_mode,
        seed=seed,
        real_llm_executed=False,
        real_env_connected=False,
        audit=audit,
        metrics=metrics,
        results=results,
        rubric=rubric,
    )


def _format_rate(value: float | None) -> str:
    """Format a rate as a percentage string or ``not_measurable``."""
    if value is None:
        return "not_measurable"
    return f"{value * 100:.1f}%"


def render_markdown_report(report: SigmaSynthesisReport) -> str:
    """Render a *SigmaSynthesisReport* as a concise Markdown summary."""
    audit = report.audit
    metrics = report.metrics
    lines: list[str] = [
        "# Offline Sigma Synthesis Evaluation (#938)",
        "",
        f"- Source mode: `{report.source_mode}`",
        f"- Seed: `{report.seed}`",
        f"- `real_llm_executed`: `{report.real_llm_executed}`",
        f"- `real_env_connected`: `{report.real_env_connected}`",
        "",
        "## 1. Read-Only AST Call-Site Audit",
        "",
        f"- Target: `{audit.target_module}` (`{audit.target_symbol}`)",
        f"- Scanned Python files: `{audit.scanned_files}`",
        f"- Target exists: `{audit.target_module_exists}`",
        f"- Target lines: `{audit.target_module_lines}` total / "
        f"`{audit.target_module_non_empty_lines}` non-empty",
        f"- Definition line: `{audit.definition_lineno}`",
        f"- Production callers: `{len(audit.production_callers)}`",
        f"- Production imports: `{len(audit.production_imports)}`",
        f"- Test AST findings: `{len(audit.test_findings)}` "
        f"(`{audit.total_test_file_lines}` total lines across referencing test files)",
        f"- Evaluation AST findings: `{len(audit.evaluation_findings)}`",
        "",
    ]

    if audit.file_line_counts:
        lines.extend(
            [
                "| File | Category | Total lines | Non-empty lines |",
                "|---|---|---:|---:|",
            ]
        )
        for item in audit.file_line_counts:
            lines.append(
                f"| `{item.path}` | `{item.category}` | {item.total_lines} | "
                f"{item.non_empty_lines} |"
            )
        lines.append("")

    if audit.production_callers:
        lines.append("Production callers found:")
        for finding in audit.production_callers:
            lines.append(f"- `{finding.path}:{finding.lineno}` — `{finding.detail}`")
        lines.append("")

    if audit.syntax_errors:
        lines.append(f"Syntax/read errors skipped: `{len(audit.syntax_errors)}`")
        lines.append("")

    lines.extend(
        [
            "## 2. Draft Validation & Governance Checks",
            "",
            f"- Scenarios evaluated: `{metrics.total_scenarios}`",
            f"- Valid / blocked: `{metrics.valid_scenarios}` / `{metrics.blocked_scenarios}`",
            f"- OpenCTI import-safe / unsafe: `{metrics.opencti_safe_scenarios}` / "
            f"`{metrics.opencti_unsafe_scenarios}`",
            f"- Bundle-eligible (accepted + valid): `{metrics.bundle_eligible_scenarios}`",
            f"- Expectations matched: `{metrics.expectations_matched}` / "
            f"`{metrics.total_scenarios}` ({_format_rate(metrics.expectation_accuracy)})",
            f"- False accepts / false rejects: `{metrics.false_accepts}` / "
            f"`{metrics.false_rejects}`",
            f"- Order invariant: `{metrics.order_invariant}`",
            "",
            "| Scenario | YAML | OpenCTI safe | Bundle eligible | Valid | Violations | Match |",
            "|---|---|---|---|---|---|---|",
        ]
    )

    for res in report.results:
        viol_text = ", ".join(f"`{v}`" for v in res.violations) if res.violations else "none"
        lines.append(
            f"| `{res.scenario_id}` | `{res.yaml_parse_ok}` | "
            f"`{res.opencti_import_safe}` | `{res.bundle_eligible}` | "
            f"`{res.valid}` | {viol_text} | `{res.expectation_matched}` |"
        )

    lines.extend(
        [
            "",
            "## 3. Option A vs Option B Decision Rubric",
            "",
            f"- Decision-support only: `{report.rubric.decision_support_only}`",
            f"- Recommended under neutral weights: `{report.rubric.recommended_option}`",
            f"- Rationale: {report.rubric.recommendation_rationale}",
            f"- {report.rubric.sensitivity_note}",
            "",
            "| Option | Weighted score (out of 5.00) |",
            "|---|---:|",
        ]
    )
    for opt in report.rubric.options:
        lines.append(f"| {opt.label} | {opt.weighted_score:.2f} |")
    lines.append("")

    for opt in report.rubric.options:
        lines.extend(
            [
                f"### {opt.label}",
                "",
                "| Criterion | Weight | Score | Weighted | Rationale |",
                "|---|---:|---:|---:|---|",
            ]
        )
        for crit in opt.criteria:
            lines.append(
                f"| `{crit.criterion}` | {crit.weight:.2f} | {crit.score} | "
                f"{crit.weighted_contribution:.2f} | {crit.rationale} |"
            )
        lines.append("")

    return "\n".join(lines)


__all__: list[str] = [
    "ALLOWED_LEVELS",
    "CallSiteAudit",
    "CallSiteFinding",
    "CriterionScore",
    "DecisionRubric",
    "DraftScenario",
    "DraftValidationResult",
    "EvaluationMetrics",
    "FileLineCount",
    "OPTION_RETIRE",
    "OPTION_WIRE",
    "OptionAssessment",
    "REQUIRED_SIGMA_FIELDS",
    "REVIEW_ACCEPTED",
    "REVIEW_DRAFT",
    "REVIEW_PENDING",
    "REVIEW_REJECTED",
    "SigmaSynthesisReport",
    "TARGET_MODULE",
    "TARGET_SYMBOL",
    "TRIGGER_AUTOMATIC",
    "TRIGGER_EXPLICIT",
    "audit_call_sites",
    "build_synthetic_scenarios",
    "evaluate_options",
    "evaluate_sigma_synthesis",
    "load_scenarios",
    "parse_sigma_yaml",
    "render_markdown_report",
    "validate_sigma_draft",
]


def iter_finding_paths(findings: Iterable[CallSiteFinding]) -> tuple[str, ...]:
    """Return sorted unique file paths appearing in *findings*."""
    return tuple(sorted({item.path for item in findings}))
