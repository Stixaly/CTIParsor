# SPDX-FileCopyrightText: CTIParsor contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""AST-based static coupling audit between ``pipeline/`` and ``api/`` (#1154).

Scans Python source files in ``pipeline/`` and ``api/`` without importing them,
classifies every ``pipeline/`` -> ``api/`` edge into the three refactoring lots
of issue #1154, distinguishes module-level, function-local, and
``TYPE_CHECKING`` imports, detects direct and multi-hop cross-boundary cycles,
and provides a monotonic baseline ratchet via :func:`check_no_new_coupling`.
"""
from __future__ import annotations

import ast
import json
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset({"opencti_snort", "__pycache__"})

LOT_1 = "lot1_logging"
LOT_2 = "lot2_neutral_helpers"
LOT_3 = "lot3_db_and_runtime"
ALL_LOTS: tuple[str, ...] = (LOT_1, LOT_2, LOT_3)

LOT_LABELS: dict[str, str] = {
    LOT_1: "Lot 1 (low-risk logging)",
    LOT_2: "Lot 2 (neutral types/helpers)",
    LOT_3: "Lot 3 (DB access / runtime coupling)",
}

SCOPE_MODULE = "module"
SCOPE_FUNCTION = "function"
SCOPE_TYPE_CHECKING = "type_checking"
ALL_SCOPES: tuple[str, ...] = (SCOPE_MODULE, SCOPE_FUNCTION, SCOPE_TYPE_CHECKING)

LOT_2_TARGETS: frozenset[tuple[str, str]] = frozenset(
    {
        ("api.db_backend", "DBConnection"),
        ("api.db", "now_iso"),
    }
)


@dataclass(frozen=True)
class ImportEdge:
    """One resolved cross-boundary import edge discovered by AST inspection."""

    source_file: str
    source_module: str
    target_module: str
    symbol: str | None
    alias: str | None
    lineno: int
    scope: str
    import_kind: str
    lot: str | None = None

    def canonical_key(self) -> tuple[str, str, str, str]:
        """Return the line-independent ratchet key ``(source, target, symbol, scope)``."""
        return (self.source_module, self.target_module, self.symbol or "*", self.scope)

    def edge_id(self) -> str:
        """Return the stable serialized identifier used by the baseline ratchet."""
        sym = self.symbol or "*"
        return f"{self.source_module}->{self.target_module}:{sym}[{self.scope}]"

    def to_dict(self) -> dict[str, Any]:
        """Serialize this import edge as a JSON-compatible dictionary."""
        return {
            "source_file": self.source_file,
            "source_module": self.source_module,
            "target_module": self.target_module,
            "symbol": self.symbol,
            "alias": self.alias,
            "lineno": self.lineno,
            "scope": self.scope,
            "import_kind": self.import_kind,
            "lot": self.lot,
            "edge_id": self.edge_id(),
        }


@dataclass(frozen=True)
class ModuleHub:
    """Summary entry for a high-degree module in the cross-boundary import graph."""

    module: str
    count: int
    direction: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this module hub summary as a JSON-compatible dictionary."""
        return {
            "module": self.module,
            "count": self.count,
            "direction": self.direction,
        }


@dataclass(frozen=True)
class RatchetResult:
    """Outcome of comparing current ``pipeline/`` -> ``api/`` edges to a baseline."""

    ok: bool
    baseline_count: int
    current_count: int
    added: tuple[str, ...]
    removed: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this ratchet evaluation as a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "baseline_count": self.baseline_count,
            "current_count": self.current_count,
            "added": list(self.added),
            "removed": list(self.removed),
        }


@dataclass(frozen=True)
class CouplingReport:
    """Complete read-only snapshot of ``pipeline/`` <-> ``api/`` static coupling."""

    root: str
    pipeline_module_count: int
    api_module_count: int
    pipeline_to_api_edges: tuple[ImportEdge, ...]
    api_to_pipeline_edges: tuple[ImportEdge, ...]
    pipeline_files_importing_api: tuple[str, ...]
    api_files_importing_pipeline: tuple[str, ...]
    lot_counts: dict[str, int]
    lot_file_counts: dict[str, int]
    scope_counts_p2a: dict[str, int]
    scope_counts_a2p: dict[str, int]
    top_pipeline_sources: tuple[ModuleHub, ...]
    top_api_targets: tuple[ModuleHub, ...]
    top_api_sources: tuple[ModuleHub, ...]
    top_pipeline_targets: tuple[ModuleHub, ...]
    direct_cycles: tuple[tuple[str, str], ...]
    cross_boundary_sccs: tuple[tuple[str, ...], ...]
    reverse_logging_edges: tuple[ImportEdge, ...]
    baseline_edges: tuple[str, ...]
    parse_errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the full coupling report as a JSON-compatible dictionary."""
        return {
            "root": self.root,
            "summary": {
                "pipeline_module_count": self.pipeline_module_count,
                "api_module_count": self.api_module_count,
                "pipeline_to_api_edge_count": len(self.pipeline_to_api_edges),
                "pipeline_to_api_unique_edge_count": len(self.baseline_edges),
                "pipeline_files_importing_api_count": len(self.pipeline_files_importing_api),
                "api_to_pipeline_edge_count": len(self.api_to_pipeline_edges),
                "api_files_importing_pipeline_count": len(self.api_files_importing_pipeline),
                "direct_cycle_count": len(self.direct_cycles),
                "cross_boundary_scc_count": len(self.cross_boundary_sccs),
                "reverse_logging_edge_count": len(self.reverse_logging_edges),
                "dynamic_import_count": sum(
                    1
                    for edge in (*self.pipeline_to_api_edges, *self.api_to_pipeline_edges)
                    if edge.import_kind == "dynamic"
                ),
                "parse_error_count": len(self.parse_errors),
            },
            "lot_counts": dict(self.lot_counts),
            "lot_file_counts": dict(self.lot_file_counts),
            "scope_counts": {
                "pipeline_to_api": dict(self.scope_counts_p2a),
                "api_to_pipeline": dict(self.scope_counts_a2p),
            },
            "top_hubs": {
                "pipeline_sources": [hub.to_dict() for hub in self.top_pipeline_sources],
                "api_targets": [hub.to_dict() for hub in self.top_api_targets],
                "api_sources": [hub.to_dict() for hub in self.top_api_sources],
                "pipeline_targets": [hub.to_dict() for hub in self.top_pipeline_targets],
            },
            "cycles": {
                "direct_cycles": [list(pair) for pair in self.direct_cycles],
                "cross_boundary_sccs": [list(scc) for scc in self.cross_boundary_sccs],
            },
            "reverse_logging_edges": [edge.to_dict() for edge in self.reverse_logging_edges],
            "pipeline_files_importing_api": list(self.pipeline_files_importing_api),
            "api_files_importing_pipeline": list(self.api_files_importing_pipeline),
            "baseline_edges": list(self.baseline_edges),
            "pipeline_to_api_edges": [edge.to_dict() for edge in self.pipeline_to_api_edges],
            "api_to_pipeline_edges": [edge.to_dict() for edge in self.api_to_pipeline_edges],
            "parse_errors": list(self.parse_errors),
        }


def classify_lot(target_module: str, symbol: str | None) -> str:
    """Classify a ``pipeline/`` -> ``api/`` import edge into its refactoring lot.

    - ``lot1_logging``: imports from ``api.logging_config`` (or its submodules).
    - ``lot2_neutral_helpers``: neutral type/helper imports (``DBConnection``
      from ``api.db_backend``, ``now_iso`` from ``api.db``).
    - ``lot3_db_and_runtime``: DB access, runtime state, or any other ``api.*``
      import.
    """
    if target_module == "api.logging_config" or target_module.startswith("api.logging_config."):
        return LOT_1
    if symbol is not None and (target_module, symbol) in LOT_2_TARGETS:
        return LOT_2
    return LOT_3


def is_type_checking_guard(test: ast.expr) -> bool | None:
    """Return whether an ``if`` condition guards a ``TYPE_CHECKING`` block.

    Returns ``True`` for ``TYPE_CHECKING`` or ``<mod>.TYPE_CHECKING``,
    ``False`` for a negated form (``not TYPE_CHECKING``), and ``None`` when
    the condition is unrelated to ``TYPE_CHECKING``.
    """
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = is_type_checking_guard(test.operand)
        return None if inner is None else not inner
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    return None


def _module_name_for_path(root: Path, path: Path) -> tuple[str, bool]:
    """Convert a Python file path under ``root`` into ``(module_name, is_package_init)``."""
    parts = list(path.relative_to(root).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        return ".".join(parts[:-1]), True
    return ".".join(parts), False


def _collect_sources(
    root: Path,
    package: str,
    excluded_dirs: frozenset[str],
) -> list[Path]:
    """Return sorted ``.py`` source files under ``root/package``, skipping excluded dirs."""
    pkg_dir = root / package
    if not pkg_dir.is_dir():
        return []
    files: list[Path] = []
    for path in sorted(pkg_dir.rglob("*.py")):
        rel_dirs = set(path.relative_to(pkg_dir).parts[:-1])
        if rel_dirs & excluded_dirs:
            continue
        files.append(path)
    return files


def _matches_package(module_name: str, target_package: str) -> bool:
    """Return ``True`` if ``module_name`` is ``target_package`` or a submodule of it."""
    return module_name == target_package or module_name.startswith(f"{target_package}.")


def _resolve_relative_module(
    source_module: str,
    is_package_init: bool,
    module: str | None,
    level: int,
) -> str | None:
    """Resolve a relative ``ast.ImportFrom`` target against ``source_module``."""
    if level <= 0:
        return module
    package_parts = source_module.split(".") if is_package_init else source_module.split(".")[:-1]
    ascend = level - 1
    if ascend > len(package_parts):
        return None
    base_parts = package_parts[: len(package_parts) - ascend]
    if module:
        base_parts.extend(module.split("."))
    return ".".join(base_parts) if base_parts else None


def _scope_name(in_function: bool, in_type_checking: bool) -> str:
    """Map AST traversal flags to the canonical scope label."""
    if in_type_checking:
        return SCOPE_TYPE_CHECKING
    if in_function:
        return SCOPE_FUNCTION
    return SCOPE_MODULE


def _dynamic_import_target(node: ast.Call) -> str | None:
    """Return the literal module name of an ``import_module``/``__import__`` call."""
    if not node.args:
        return None
    first = node.args[0]
    if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
        return None
    func = node.func
    func_name = ""
    if isinstance(func, ast.Name):
        func_name = func.id
    elif isinstance(func, ast.Attribute):
        func_name = func.attr
    if func_name in ("import_module", "__import__"):
        return first.value
    return None


def _walk_imports(
    node: ast.AST,
    *,
    source_file: str,
    source_module: str,
    is_package_init: bool,
    target_package: str,
    known_modules: frozenset[str],
    in_function: bool,
    in_type_checking: bool,
    classify: bool,
    edges: list[ImportEdge],
) -> None:
    """Recursively collect cross-boundary imports while tracking lexical scope."""
    if isinstance(node, ast.If):
        guard = is_type_checking_guard(node.test)
        if guard is not None:
            body_tc = True if guard else in_type_checking
            else_tc = in_type_checking if guard else True
            for stmt in node.body:
                _walk_imports(
                    stmt,
                    source_file=source_file,
                    source_module=source_module,
                    is_package_init=is_package_init,
                    target_package=target_package,
                    known_modules=known_modules,
                    in_function=in_function,
                    in_type_checking=body_tc,
                    classify=classify,
                    edges=edges,
                )
            for stmt in node.orelse:
                _walk_imports(
                    stmt,
                    source_file=source_file,
                    source_module=source_module,
                    is_package_init=is_package_init,
                    target_package=target_package,
                    known_modules=known_modules,
                    in_function=in_function,
                    in_type_checking=else_tc,
                    classify=classify,
                    edges=edges,
                )
            return

    scope = _scope_name(in_function, in_type_checking)

    if isinstance(node, ast.Import):
        for alias in node.names:
            if _matches_package(alias.name, target_package):
                lot = classify_lot(alias.name, None) if classify else None
                edges.append(
                    ImportEdge(
                        source_file=source_file,
                        source_module=source_module,
                        target_module=alias.name,
                        symbol=None,
                        alias=alias.asname,
                        lineno=node.lineno,
                        scope=scope,
                        import_kind="import",
                        lot=lot,
                    )
                )
        return

    if isinstance(node, ast.ImportFrom):
        resolved = _resolve_relative_module(source_module, is_package_init, node.module, node.level)
        if resolved and _matches_package(resolved, target_package):
            for alias in node.names:
                candidate = f"{resolved}.{alias.name}"
                if alias.name != "*" and candidate in known_modules:
                    target_mod = candidate
                    symbol: str | None = None
                else:
                    target_mod = resolved
                    symbol = alias.name
                lot = classify_lot(target_mod, symbol) if classify else None
                edges.append(
                    ImportEdge(
                        source_file=source_file,
                        source_module=source_module,
                        target_module=target_mod,
                        symbol=symbol,
                        alias=alias.asname,
                        lineno=node.lineno,
                        scope=scope,
                        import_kind="from",
                        lot=lot,
                    )
                )
        return

    if isinstance(node, ast.Call):
        dyn_target = _dynamic_import_target(node)
        if dyn_target and _matches_package(dyn_target, target_package):
            lot = classify_lot(dyn_target, None) if classify else None
            edges.append(
                ImportEdge(
                    source_file=source_file,
                    source_module=source_module,
                    target_module=dyn_target,
                    symbol=None,
                    alias=None,
                    lineno=node.lineno,
                    scope=scope,
                    import_kind="dynamic",
                    lot=lot,
                )
            )

    next_func = in_function or isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    for child in ast.iter_child_nodes(node):
        _walk_imports(
            child,
            source_file=source_file,
            source_module=source_module,
            is_package_init=is_package_init,
            target_package=target_package,
            known_modules=known_modules,
            in_function=next_func,
            in_type_checking=in_type_checking,
            classify=classify,
            edges=edges,
        )


def _tarjan_sccs(adjacency: dict[str, set[str]]) -> tuple[tuple[str, ...], ...]:
    """Compute nontrivial strongly connected components deterministically using Tarjan's algorithm."""
    nodes = sorted(set(adjacency) | {dst for dsts in adjacency.values() for dst in dsts})
    index_counter = 0
    indices: dict[str, int] = {}
    lowlinks: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    sccs: list[tuple[str, ...]] = []

    def strongconnect(node: str) -> None:
        nonlocal index_counter
        indices[node] = index_counter
        lowlinks[node] = index_counter
        index_counter += 1
        stack.append(node)
        on_stack.add(node)

        for neighbor in sorted(adjacency.get(node, ())):
            if neighbor not in indices:
                strongconnect(neighbor)
                lowlinks[node] = min(lowlinks[node], lowlinks[neighbor])
            elif neighbor in on_stack:
                lowlinks[node] = min(lowlinks[node], indices[neighbor])

        if lowlinks[node] == indices[node]:
            component: list[str] = []
            while True:
                member = stack.pop()
                on_stack.remove(member)
                component.append(member)
                if member == node:
                    break
            if len(component) >= 2:
                sccs.append(tuple(sorted(component)))

    for node in nodes:
        if node not in indices:
            strongconnect(node)

    return tuple(sorted(sccs))


def _top_hubs(counter: Counter[str], direction: str, top_n: int) -> tuple[ModuleHub, ...]:
    """Return the top ``top_n`` modules sorted by descending count then name."""
    ordered = sorted(counter.items(), key=lambda item: (-item[1], item[0]))
    return tuple(ModuleHub(module=mod, count=cnt, direction=direction) for mod, cnt in ordered[:top_n])


def scan_repository(
    root: Path,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
    top_n: int = 10,
) -> CouplingReport:
    """Scan ``pipeline/`` and ``api/`` under ``root`` and return a :class:`CouplingReport`."""
    resolved_root = root.resolve()
    if not resolved_root.is_dir():
        raise ValueError(f"Repository root is not a directory: {resolved_root}")
    if top_n <= 0:
        raise ValueError(f"top_n must be positive, got {top_n}")

    pipeline_files = _collect_sources(resolved_root, "pipeline", excluded_dirs)
    api_files = _collect_sources(resolved_root, "api", excluded_dirs)

    known_pipeline = frozenset(_module_name_for_path(resolved_root, path)[0] for path in pipeline_files)
    known_api = frozenset(_module_name_for_path(resolved_root, path)[0] for path in api_files)

    p2a_edges: list[ImportEdge] = []
    a2p_edges: list[ImportEdge] = []
    parse_errors: list[str] = []

    for path in pipeline_files:
        rel_path = path.relative_to(resolved_root).as_posix()
        mod_name, is_init = _module_name_for_path(resolved_root, path)
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel_path)
        except (OSError, SyntaxError, UnicodeDecodeError) as exc:
            parse_errors.append(f"{rel_path}: {exc}")
            continue
        _walk_imports(
            tree,
            source_file=rel_path,
            source_module=mod_name,
            is_package_init=is_init,
            target_package="api",
            known_modules=known_api,
            in_function=False,
            in_type_checking=False,
            classify=True,
            edges=p2a_edges,
        )

    for path in api_files:
        rel_path = path.relative_to(resolved_root).as_posix()
        mod_name, is_init = _module_name_for_path(resolved_root, path)
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel_path)
        except (OSError, SyntaxError, UnicodeDecodeError) as exc:
            parse_errors.append(f"{rel_path}: {exc}")
            continue
        _walk_imports(
            tree,
            source_file=rel_path,
            source_module=mod_name,
            is_package_init=is_init,
            target_package="pipeline",
            known_modules=known_pipeline,
            in_function=False,
            in_type_checking=False,
            classify=False,
            edges=a2p_edges,
        )

    p2a_edges.sort(key=lambda e: (e.source_file, e.lineno, e.target_module, e.symbol or ""))
    a2p_edges.sort(key=lambda e: (e.source_file, e.lineno, e.target_module, e.symbol or ""))

    lot_counts: dict[str, int] = {lot: 0 for lot in ALL_LOTS}
    lot_files: dict[str, set[str]] = {lot: set() for lot in ALL_LOTS}
    scope_counts_p2a: dict[str, int] = {scope: 0 for scope in ALL_SCOPES}
    scope_counts_a2p: dict[str, int] = {scope: 0 for scope in ALL_SCOPES}

    p_sources: Counter[str] = Counter()
    a_targets: Counter[str] = Counter()
    a_sources: Counter[str] = Counter()
    p_targets: Counter[str] = Counter()
    adjacency: dict[str, set[str]] = defaultdict(set)

    for edge in p2a_edges:
        if edge.lot is not None:
            lot_counts[edge.lot] += 1
            lot_files[edge.lot].add(edge.source_file)
        scope_counts_p2a[edge.scope] += 1
        p_sources[edge.source_module] += 1
        a_targets[edge.target_module] += 1
        adjacency[edge.source_module].add(edge.target_module)

    for edge in a2p_edges:
        scope_counts_a2p[edge.scope] += 1
        a_sources[edge.source_module] += 1
        p_targets[edge.target_module] += 1
        adjacency[edge.source_module].add(edge.target_module)

    p2a_pairs = {(edge.source_module, edge.target_module) for edge in p2a_edges}
    a2p_pairs = {(edge.source_module, edge.target_module) for edge in a2p_edges}
    direct_cycles = tuple(sorted((p_mod, a_mod) for p_mod, a_mod in p2a_pairs if (a_mod, p_mod) in a2p_pairs))
    cross_boundary_sccs = _tarjan_sccs(adjacency)

    reverse_logging_edges = tuple(
        edge
        for edge in a2p_edges
        if edge.source_module == "api.logging_config" or edge.source_module.startswith("api.logging_config.")
    )

    baseline_edges = tuple(sorted({edge.edge_id() for edge in p2a_edges}))

    return CouplingReport(
        root=str(resolved_root),
        pipeline_module_count=len(pipeline_files),
        api_module_count=len(api_files),
        pipeline_to_api_edges=tuple(p2a_edges),
        api_to_pipeline_edges=tuple(a2p_edges),
        pipeline_files_importing_api=tuple(sorted({edge.source_file for edge in p2a_edges})),
        api_files_importing_pipeline=tuple(sorted({edge.source_file for edge in a2p_edges})),
        lot_counts=lot_counts,
        lot_file_counts={lot: len(files) for lot, files in lot_files.items()},
        scope_counts_p2a=scope_counts_p2a,
        scope_counts_a2p=scope_counts_a2p,
        top_pipeline_sources=_top_hubs(p_sources, "outbound", top_n),
        top_api_targets=_top_hubs(a_targets, "inbound", top_n),
        top_api_sources=_top_hubs(a_sources, "outbound", top_n),
        top_pipeline_targets=_top_hubs(p_targets, "inbound", top_n),
        direct_cycles=direct_cycles,
        cross_boundary_sccs=cross_boundary_sccs,
        reverse_logging_edges=reverse_logging_edges,
        baseline_edges=baseline_edges,
        parse_errors=tuple(sorted(parse_errors)),
    )


def check_no_new_coupling(report: CouplingReport, baseline_edges: Iterable[str]) -> RatchetResult:
    """Verify that no new ``pipeline/`` -> ``api/`` edge was added relative to ``baseline_edges``.

    Removed edges are allowed so the allowlist shrinks monotonically as
    refactoring lots land.
    """
    baseline_set = set(baseline_edges)
    current_set = set(report.baseline_edges)
    added = tuple(sorted(current_set - baseline_set))
    removed = tuple(sorted(baseline_set - current_set))
    return RatchetResult(
        ok=len(added) == 0,
        baseline_count=len(baseline_set),
        current_count=len(current_set),
        added=added,
        removed=removed,
    )


def load_baseline_edges(path: Path) -> tuple[str, ...]:
    """Load canonical baseline edge IDs from a report JSON, JSON array, or text file."""
    raw = path.read_text(encoding="utf-8")
    stripped = raw.strip()
    if not stripped:
        return ()
    if stripped[0] in ("{", "["):
        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON baseline file {path}: {exc}") from exc
        if isinstance(payload, dict):
            entries = payload.get("baseline_edges")
            if not isinstance(entries, list) or not all(isinstance(item, str) for item in entries):
                raise ValueError(f"JSON baseline object {path} must contain a string list 'baseline_edges'")
            return tuple(sorted(set(entries)))
        if isinstance(payload, list) and all(isinstance(item, str) for item in payload):
            return tuple(sorted(set(payload)))
        raise ValueError(f"JSON baseline file {path} must be a list of strings or a report dict")
    lines = [line.strip() for line in raw.splitlines() if line.strip() and not line.strip().startswith("#")]
    return tuple(sorted(set(lines)))


def format_markdown(report: CouplingReport, ratchet: RatchetResult | None = None) -> str:
    """Render a read-only Markdown summary of ``report`` and optional ratchet result."""
    lines: list[str] = [
        "# Pipeline-to-API Coupling Audit (#1154)",
        "",
        "## Overview",
        "",
        "| Metric | Value |",
        "|---|--:|",
        f"| `pipeline/` modules scanned | {report.pipeline_module_count} |",
        f"| `api/` modules scanned | {report.api_module_count} |",
        f"| `pipeline/` -> `api/` import edges | {len(report.pipeline_to_api_edges)} |",
        f"| Unique canonical `pipeline/` -> `api/` edges | {len(report.baseline_edges)} |",
        f"| `pipeline/` files importing `api/` | {len(report.pipeline_files_importing_api)} |",
        f"| `api/` -> `pipeline/` import edges | {len(report.api_to_pipeline_edges)} |",
        f"| `api/` files importing `pipeline/` | {len(report.api_files_importing_pipeline)} |",
        f"| Direct 2-node cycles (`pipeline` <-> `api`) | {len(report.direct_cycles)} |",
        f"| Cross-boundary SCCs (size >= 2) | {len(report.cross_boundary_sccs)} |",
        f"| Reverse edges from `api.logging_config` | {len(report.reverse_logging_edges)} |",
        f"| Parse errors | {len(report.parse_errors)} |",
        "",
        "## Refactoring Lots (`pipeline/` -> `api/`)",
        "",
        "| Lot | Edges | Files |",
        "|---|--:|--:|",
    ]
    for lot in ALL_LOTS:
        lines.append(f"| {LOT_LABELS[lot]} | {report.lot_counts[lot]} | {report.lot_file_counts[lot]} |")

    lines.extend(
        [
            "",
            "## Import Scope Breakdown",
            "",
            "| Scope | `pipeline/` -> `api/` | `api/` -> `pipeline/` |",
            "|---|--:|--:|",
        ]
    )
    for scope in ALL_SCOPES:
        lines.append(f"| `{scope}` | {report.scope_counts_p2a[scope]} | {report.scope_counts_a2p[scope]} |")

    lines.extend(["", "## Top `api/` Targets Imported by `pipeline/`", "", "| Module | Edges |", "|---|--:|"])
    for hub in report.top_api_targets:
        lines.append(f"| `{hub.module}` | {hub.count} |")

    lines.extend(["", "## Top `pipeline/` Sources Importing `api/`", "", "| Module | Edges |", "|---|--:|"])
    for hub in report.top_pipeline_sources:
        lines.append(f"| `{hub.module}` | {hub.count} |")

    lines.extend(["", "## Direct 2-Cycles", ""])
    if report.direct_cycles:
        for p_mod, a_mod in report.direct_cycles:
            lines.append(f"- `{p_mod}` <-> `{a_mod}`")
    else:
        lines.append("- None")

    lines.extend(["", "## Reverse `api.logging_config` Edges", ""])
    if report.reverse_logging_edges:
        for edge in report.reverse_logging_edges:
            sym = edge.symbol or "*"
            lines.append(f"- `{edge.source_file}:{edge.lineno}` -> `{edge.target_module}:{sym}` (`{edge.scope}`)")
    else:
        lines.append("- None")

    lines.extend(["", "## Cross-Boundary Strongly Connected Components", ""])
    if report.cross_boundary_sccs:
        for scc in report.cross_boundary_sccs:
            joined = ", ".join(f"`{name}`" for name in scc)
            lines.append(f"- ({len(scc)} modules) {joined}")
    else:
        lines.append("- None")

    if ratchet is not None:
        status = "PASS" if ratchet.ok else "FAIL"
        lines.extend(
            [
                "",
                "## Baseline Ratchet",
                "",
                f"- Status: **{status}**",
                f"- Baseline edges: {ratchet.baseline_count}",
                f"- Current edges: {ratchet.current_count}",
                f"- Added edges: {len(ratchet.added)}",
                f"- Removed edges: {len(ratchet.removed)}",
            ]
        )
        for edge_id in ratchet.added:
            lines.append(f"  - ADDED: `{edge_id}`")
        for edge_id in ratchet.removed:
            lines.append(f"  - REMOVED: `{edge_id}`")

    return "\n".join(lines) + "\n"


def format_summary(report: CouplingReport, ratchet: RatchetResult | None = None) -> str:
    """Render a concise plain-text summary for terminal output."""
    lines = [
        f"pipeline/ modules: {report.pipeline_module_count} | api/ modules: {report.api_module_count}",
        (
            f"pipeline/ -> api/: {len(report.pipeline_to_api_edges)} edges "
            f"({len(report.baseline_edges)} unique) across {len(report.pipeline_files_importing_api)} files"
        ),
        (
            f"  lots: lot1={report.lot_counts[LOT_1]} ({report.lot_file_counts[LOT_1]} files), "
            f"lot2={report.lot_counts[LOT_2]} ({report.lot_file_counts[LOT_2]} files), "
            f"lot3={report.lot_counts[LOT_3]} ({report.lot_file_counts[LOT_3]} files)"
        ),
        (
            f"  scopes: module={report.scope_counts_p2a[SCOPE_MODULE]}, "
            f"function={report.scope_counts_p2a[SCOPE_FUNCTION]}, "
            f"type_checking={report.scope_counts_p2a[SCOPE_TYPE_CHECKING]}"
        ),
        (
            f"api/ -> pipeline/: {len(report.api_to_pipeline_edges)} edges "
            f"across {len(report.api_files_importing_pipeline)} files"
        ),
        (
            f"cycles: {len(report.direct_cycles)} direct 2-cycles, "
            f"{len(report.cross_boundary_sccs)} cross-boundary SCCs, "
            f"{len(report.reverse_logging_edges)} reverse logging_config edges"
        ),
    ]
    if ratchet is not None:
        status = "PASS" if ratchet.ok else "FAIL"
        lines.append(
            f"ratchet: {status} (baseline={ratchet.baseline_count}, current={ratchet.current_count}, "
            f"added={len(ratchet.added)}, removed={len(ratchet.removed)})"
        )
        for edge_id in ratchet.added:
            lines.append(f"  + {edge_id}")
    return "\n".join(lines)
