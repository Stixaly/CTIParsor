"""MkDocs build hooks for CTIParsor's versioned documentation site (ADR-0141).

Stdlib-only at import time (imports ``mkdocs.structure.files.File`` lazily inside
``on_files``) so unit tests and CI's fast-tests job can import and exercise
every helper without installing the documentation toolchain.
"""
from __future__ import annotations

import fnmatch
import html
import json
import os
import posixpath
import re
import subprocess
import unicodedata
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import unquote

GITHUB_REPO_URL = "https://github.com/Stixaly/CTIParsor"
GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/-]+$")

ROOT_DOC_MOUNTS: dict[str, str] = {
    "ROADMAP.md": "project/roadmap.md",
    "CHANGELOG.md": "project/changelog.md",
    "SECURITY.md": "project/security.md",
    "TESTING.md": "project/testing.md",
    "CONTRIBUTING.md": "project/contributing.md",
}
VIRTUAL_TO_REPO: dict[str, str] = {v: k for k, v in ROOT_DOC_MOUNTS.items()}

#: Mirrors ``exclude_docs`` in ``mkdocs.yml`` when ``git ls-files`` is unavailable.
EXCLUDE_FALLBACK_PATTERNS: tuple[str, ...] = (
    "attack-flow-proposal.md",
    "audit-*.md",
    "comparaison-*.md",
    "extraction-scope-plan.md",
    "migration-v2-api.csv",
    "plan-*.md",
    "stix-enrichment-*.md",
    "reports/*",
    "reports/**",
    "design/*",
    "design/**",
    "monitoring/*",
    "monitoring/**",
    "eval/*.json",
)

FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
LINK_AT_POS_RE = re.compile(
    r"(!?)\[([^\]]*)\]\(\s*<?([^)\s>]+)>?(\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)"
)
H1_RE = re.compile(r"^#\s+(.+?)\s*$")
MD_INLINE_LINK_RE = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
ADR_FILENAME_RE = re.compile(r"^(\d{4})-[^/]+\.md$")
_LINE_BREAK_RE = re.compile(r"(?:\r\n|[\r\n\x0b\x0c\x1c-\x1e\x85\u2028\u2029])")
_SENSITIVE_LOCAL_DIRS: frozenset[str] = frozenset({".git", ".secrets", "site"})

_KNOWN_CONSTRAINT_KEYS: tuple[str, ...] = (
    "enum",
    "default",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "pattern",
)
_IGNORED_DESC_KEYS: frozenset[str] = frozenset({"types", "required", "media", "deprecated"})
_UNSET = object()


def github_slugify(value: str, separator: str = "-") -> str:
    """Generate GitHub-style heading anchors matching ``scripts/check_doc_links.py``."""
    normalized = unicodedata.normalize("NFC", value).strip().lower()
    cleaned = re.sub(r"[^\w\- ]", "", normalized)
    return cleaned.replace(" ", separator)


def validate_git_ref(ref: str | None = None) -> str:
    """Validate ``DOCS_GIT_REF`` against path traversal, option flags, or URL injection."""
    raw = os.environ.get("DOCS_GIT_REF", "main") if ref is None else ref
    value = raw.strip()
    segments = value.split("/")
    if (
        not value
        or not GIT_REF_RE.fullmatch(value)
        or value.startswith("-")
        or ".." in value
        or any(seg in {"", ".", ".."} or seg.startswith(".") for seg in segments)
    ):
        raise ValueError(f"Invalid DOCS_GIT_REF: {raw!r}")
    return value


def _is_within_root(path: Path, root: Path) -> bool:
    """Return True if ``path`` resolves inside ``root`` (or equals ``root``)."""
    try:
        resolved_root = root.resolve()
        resolved_path = path.resolve()
    except OSError:
        return False
    return resolved_path == resolved_root or resolved_root in resolved_path.parents


def _repo_root_from_config(config: Any) -> Path:
    config_file = getattr(config, "config_file_path", None)
    if config_file is None and isinstance(config, dict):
        config_file = config.get("config_file_path")
    if config_file:
        return Path(config_file).resolve().parent
    docs_dir = getattr(config, "docs_dir", None)
    if docs_dir is None and isinstance(config, dict):
        docs_dir = config.get("docs_dir")
    if docs_dir:
        return Path(docs_dir).resolve().parent
    return Path.cwd().resolve()


def list_tracked_docs(repo_root: Path) -> set[str] | None:
    """Return tracked POSIX paths relative to ``docs/``, or ``None`` outside git."""
    if not (repo_root / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "-z", "--", "docs/"],
            capture_output=True,
            check=True,
            encoding="utf-8",
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return {
        entry.removeprefix("docs/")
        for entry in proc.stdout.split("\0")
        if entry.startswith("docs/")
    }


def _matches_fallback_exclude(rel_uri: str) -> bool:
    for pattern in EXCLUDE_FALLBACK_PATTERNS:
        if pattern.endswith("/**"):
            prefix = pattern[:-3]
            if rel_uri == prefix or rel_uri.startswith(f"{prefix}/"):
                return True
        elif fnmatch.fnmatch(rel_uri, pattern):
            return True
    return False


def _is_excluded_doc(rel_uri: str, exclude_spec: Any = None) -> bool:
    if exclude_spec is not None and hasattr(exclude_spec, "match_file"):
        return bool(exclude_spec.match_file(rel_uri))
    return _matches_fallback_exclude(rel_uri)


def _is_docs_source_file(file_obj: Any, docs_dir: Path) -> bool:
    if getattr(file_obj, "generated_by", None) is not None:
        return False
    src_dir = getattr(file_obj, "src_dir", None)
    if not src_dir:
        return False
    return Path(src_dir).resolve() == docs_dir


def filter_docs_files(
    files: Any,
    *,
    docs_dir: Path,
    tracked_docs: set[str] | None,
) -> None:
    """Drop untracked or symlink-escaping files from ``docs_dir`` while preserving theme and generated assets."""
    for file_obj in list(files):
        if not _is_docs_source_file(file_obj, docs_dir):
            continue
        uri = file_obj.src_uri.replace("\\", "/")
        if not _is_within_root(docs_dir / uri, docs_dir):
            files.remove(file_obj)
            continue
        if tracked_docs is not None and uri not in tracked_docs:
            files.remove(file_obj)


def filter_tracked_uris(
    uris: Iterable[str],
    tracked_docs: set[str] | None,
    *,
    keep_uris: set[str] | None = None,
) -> list[str]:
    """Filter ``docs/``-relative URIs to tracked files (plus generated ``keep_uris``)."""
    kept = keep_uris or set()
    if tracked_docs is None:
        return [u for u in uris if u in kept or not _matches_fallback_exclude(u)]
    allowed = tracked_docs | kept
    return [u for u in uris if u in allowed]


def extract_h1(path: Path) -> str:
    """Return the first H1 heading of ``path``, or a readable fallback from its stem."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return path.stem
    in_fence = ""
    for line in text.splitlines():
        fence_match = FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if not in_fence:
                in_fence = marker
            elif marker[0] == in_fence[0] and len(marker) >= len(in_fence) and set(line.strip()) == {in_fence[0]}:
                in_fence = ""
            continue
        if in_fence:
            continue
        heading = H1_RE.match(line)
        if heading:
            title = MD_INLINE_LINK_RE.sub(r"\1", heading.group(1)).replace("`", "").strip()
            return re.sub(r"\s+", " ", title)
    return path.stem


def _collect_subdir_docs(
    docs_dir: Path,
    tracked_docs: set[str] | None,
    subdir: str,
    *,
    exclude_files: set[str] | None = None,
) -> list[str]:
    excluded = exclude_files or set()
    if tracked_docs is not None:
        uris = [
            uri
            for uri in tracked_docs
            if uri.startswith(f"{subdir}/")
            and "/" not in uri[len(subdir) + 1 :]
            and uri.endswith(".md")
            and uri not in excluded
            and not _matches_fallback_exclude(uri)
            and _is_within_root(docs_dir / uri, docs_dir)
        ]
    else:
        base = docs_dir / subdir
        if not _is_within_root(base, docs_dir) or not base.is_dir():
            return []
        uris = [
            f"{subdir}/{p.name}"
            for p in base.iterdir()
            if p.is_file()
            and _is_within_root(p, docs_dir)
            and p.suffix == ".md"
            and f"{subdir}/{p.name}" not in excluded
            and not _matches_fallback_exclude(f"{subdir}/{p.name}")
        ]
    return sorted(uris)


def build_adr_nav(docs_dir: Path, tracked_docs: set[str] | None) -> list[dict[str, str]]:
    """Build the ordered ADR navigation list (Index + NNNN-*.md sorted by number)."""
    entries: list[dict[str, str]] = [{"Index": "adr/README.md"}]
    uris = _collect_subdir_docs(docs_dir, tracked_docs, "adr", exclude_files={"adr/README.md"})

    def _adr_sort_key(uri: str) -> tuple[int, int, str]:
        name = posixpath.basename(uri)
        m = ADR_FILENAME_RE.match(name)
        if m:
            return (0, int(m.group(1)), name)
        return (1, 0, name)

    for uri in sorted(uris, key=_adr_sort_key):
        title = extract_h1(docs_dir / uri)
        entries.append({title: uri})
    return entries


def build_subdir_nav(
    docs_dir: Path,
    tracked_docs: set[str] | None,
    subdir: str,
    *,
    exclude_files: set[str] | None = None,
) -> list[dict[str, str]]:
    """Build a sorted navigation list of ``{H1: uri}`` for a docs subdirectory."""
    uris = _collect_subdir_docs(docs_dir, tracked_docs, subdir, exclude_files=exclude_files)
    return [{extract_h1(docs_dir / uri): uri} for uri in uris]


def _replace_nav_section(nav: list[Any], title: str, items: list[dict[str, str]]) -> bool:
    for idx, entry in enumerate(nav):
        if isinstance(entry, dict) and title in entry:
            if isinstance(entry[title], list):
                entry[title] = items
                return True
            nav[idx] = {title: items}
            return True
        if isinstance(entry, dict):
            for value in entry.values():
                if isinstance(value, list) and _replace_nav_section(value, title, items):
                    return True
    return False


def _escape_html_and_md(value: object) -> str:
    """Escape text from JSON so it cannot inject HTML/XSS or break Markdown tables/links."""
    text = _LINE_BREAK_RE.sub(" ", str(value))
    escaped = html.escape(text, quote=True)
    # Encode Markdown metacharacters as numeric character references rather than
    # backslashes so a trailing `\` in JSON cannot unescape `\[` / `\]` / `\|`.
    for ch, entity in (("\\", "&#92;"), ("|", "&#124;"), ("[", "&#91;"), ("]", "&#93;"), ("`", "&#96;")):
        escaped = escaped.replace(ch, entity)
    return escaped


def _as_items(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _code_cell(value: object) -> str:
    return f"<code>{_escape_html_and_md(value)}</code>"


def _format_constraints(desc: dict[str, Any]) -> str:
    parts: list[str] = []
    for key in _KNOWN_CONSTRAINT_KEYS:
        if key in desc:
            val = desc[key]
            rendered = (
                ", ".join(_escape_html_and_md(v) for v in val)
                if isinstance(val, list)
                else _escape_html_and_md(val)
            )
            parts.append(f"{_escape_html_and_md(key)}: {rendered}")
    for key in sorted(desc):
        if key in _IGNORED_DESC_KEYS or key in _KNOWN_CONSTRAINT_KEYS:
            continue
        val = desc[key]
        rendered = ", ".join(_escape_html_and_md(v) for v in val) if isinstance(val, list) else _escape_html_and_md(val)
        parts.append(f"{_escape_html_and_md(key)}: {rendered}")
    return "; ".join(parts) if parts else "—"


def _route_prefix(path: str) -> str:
    segments = [seg for seg in path.split("/") if seg]
    if not segments:
        return "/"
    return "/" + "/".join(segments[:2])


def _parse_contract_operations(entries: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    operations: dict[tuple[str, str], dict[str, Any]] = {}

    def _ensure_op(method: str, path: str) -> dict[str, Any]:
        return operations.setdefault(
            (method, path),
            {
                "deprecated": False,
                "params": [],
                "body": None,
                "body_fields": [],
                "responses": {},
            },
        )

    for key, raw_desc in sorted(entries.items()):
        desc = raw_desc if isinstance(raw_desc, dict) else {}
        parts = key.split(" ", 2)
        if len(parts) < 2:
            continue
        method, path = parts[0], parts[1]
        op = _ensure_op(method, path)
        if len(parts) == 2:
            op["deprecated"] = bool(desc.get("deprecated", False))
            continue

        rest = parts[2]
        if rest.startswith("param:"):
            param_spec = rest.removeprefix("param:")
            where, _, name = param_spec.partition(":")
            op["params"].append((where, name or param_spec, desc))
        elif rest == "body":
            op["body"] = desc
        elif rest.startswith(("body.", "body[", "body{")):
            op["body_fields"].append((rest.removeprefix("body").removeprefix("."), desc))
        elif rest.startswith("response:"):
            if " header:" in rest:
                resp_part, _, header_name = rest.partition(" header:")
                code = resp_part.removeprefix("response:")
                resp = op["responses"].setdefault(code, {"summary": {}, "fields": [], "headers": []})
                resp["headers"].append((header_name, desc))
            else:
                code_part = rest.removeprefix("response:")
                split_idx = min(
                    (idx for idx in (code_part.find("."), code_part.find("["), code_part.find("{")) if idx != -1),
                    default=-1,
                )
                if split_idx == -1:
                    resp = op["responses"].setdefault(code_part, {"summary": {}, "fields": [], "headers": []})
                    resp["summary"] = desc
                else:
                    code = code_part[:split_idx]
                    field_path = code_part[split_idx:].removeprefix(".")
                    resp = op["responses"].setdefault(code, {"summary": {}, "fields": [], "headers": []})
                    resp["fields"].append((field_path, desc))
    return operations


def render_openapi_markdown(data: dict[str, Any]) -> str:
    """Render ``contract/openapi.json`` (recorded contract entries) to safe Markdown."""
    if not isinstance(data, dict):
        data = {}
    raw_entries = data.get("entries")
    entries: dict[str, Any] = raw_entries if isinstance(raw_entries, dict) else {}
    surface = _escape_html_and_md(data.get("surface", "openapi"))
    generator = _escape_html_and_md(data.get("generator", "scripts/contract.py"))
    operations = _parse_contract_operations(entries)

    lines: list[str] = [
        "# OpenAPI Contract Reference",
        "",
        (
            f"This reference is generated directly from <code>contract/openapi.json</code> "
            f"(surface: <code>{surface}</code>, generator: <code>{generator}</code>): "
            f"the recorded API contract snapshot verified on every pull request by "
            f"<code>scripts/contract.py check</code>."
        ),
        "",
        f"- **Operations recorded:** {len(operations)} ({len(entries)} contract entries)",
        "- **Human guide:** [REST API Guide](api.md) · **Contract rules:** [Recorded Contracts](contracts.md)",
        "- **Download snapshot:** [openapi.json](openapi.json)",
        "",
        "## Summary by route prefix",
        "",
    ]

    by_prefix: dict[str, list[tuple[tuple[str, str], dict[str, Any]]]] = {}
    for op_key, op_data in sorted(operations.items(), key=lambda item: (item[0][1], item[0][0])):
        prefix = _route_prefix(op_key[1])
        by_prefix.setdefault(prefix, []).append((op_key, op_data))

    for prefix in sorted(by_prefix):
        lines.extend([
            f"### {_code_cell(prefix)}",
            "",
            "| Method | Path | Status | Responses |",
            "|---|---|---|---|",
        ])
        for (method, path), op_data in by_prefix[prefix]:
            status = "deprecated" if op_data["deprecated"] else "active"
            codes = ", ".join(_code_cell(c) for c in sorted(op_data["responses"])) or "—"
            lines.append(f"| {_code_cell(method)} | {_code_cell(path)} | {status} | {codes} |")
        lines.append("")

    lines.extend(["## Endpoints", ""])
    for (method, path), op_data in sorted(operations.items(), key=lambda item: (item[0][1], item[0][0])):
        status_note = " *(deprecated)*" if op_data["deprecated"] else ""
        lines.extend([f"### {_escape_html_and_md(method)} {_code_cell(path)}{status_note}", ""])

        if op_data["params"]:
            lines.extend([
                "**Parameters**",
                "",
                "| In | Name | Required | Types | Constraints |",
                "|---|---|---|---|---|",
            ])
            for where, name, desc in op_data["params"]:
                req = "yes" if desc.get("required") else "no"
                types = ", ".join(_escape_html_and_md(t) for t in _as_items(desc.get("types"))) or "—"
                lines.append(
                    f"| {_code_cell(where)} | {_code_cell(name)} | {req} | {types} | {_format_constraints(desc)} |"
                )
            lines.append("")

        body = op_data["body"]
        body_fields = op_data["body_fields"]
        if body is not None or body_fields:
            lines.append("**Request body**")
            lines.append("")
            if body is not None:
                req = "required" if body.get("required") else "optional"
                media = ", ".join(_code_cell(m) for m in _as_items(body.get("media"))) or "—"
                types = ", ".join(_escape_html_and_md(t) for t in _as_items(body.get("types"))) or "—"
                lines.append(
                    f"- **Schema:** {req} · **Media:** {media} · **Types:** {types}"
                    f" · **Constraints:** {_format_constraints(body)}"
                )
                lines.append("")
            if body_fields:
                lines.extend([
                    "| Field | Required | Types | Constraints |",
                    "|---|---|---|---|",
                ])
                for field_path, desc in body_fields:
                    req = "yes" if desc.get("required") else "no"
                    types = ", ".join(_escape_html_and_md(t) for t in _as_items(desc.get("types"))) or "—"
                    lines.append(
                        f"| {_code_cell(field_path)} | {req} | {types} | {_format_constraints(desc)} |"
                    )
                lines.append("")

        if op_data["responses"]:
            lines.extend(["**Responses**", ""])
            for code in sorted(op_data["responses"]):
                resp = op_data["responses"][code]
                summary = resp["summary"]
                media = ", ".join(_code_cell(m) for m in _as_items(summary.get("media"))) or "—"
                types = ", ".join(_escape_html_and_md(t) for t in _as_items(summary.get("types"))) or "—"
                lines.append(f"- **HTTP {_code_cell(code)}** — Media: {media} · Types: {types}")
                if resp["fields"]:
                    lines.extend([
                        "",
                        "  | Field | Required | Types | Constraints |",
                        "  |---|---|---|---|",
                    ])
                    for field_path, desc in resp["fields"]:
                        req = "yes" if desc.get("required") else "no"
                        types_f = ", ".join(_escape_html_and_md(t) for t in _as_items(desc.get("types"))) or "—"
                        lines.append(
                            f"  | {_code_cell(field_path)} | {req} | {types_f} | {_format_constraints(desc)} |"
                        )
                if resp["headers"]:
                    lines.extend([
                        "",
                        "  | Header | Required | Types |",
                        "  |---|---|---|",
                    ])
                    for header_name, desc in resp["headers"]:
                        req = "yes" if desc.get("required") else "no"
                        types_h = ", ".join(_escape_html_and_md(t) for t in _as_items(desc.get("types"))) or "—"
                        lines.append(f"  | {_code_cell(header_name)} | {req} | {types_h} |")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _is_sensitive_local_dest(dest: str) -> bool:
    first = dest.split("/", 1)[0]
    if first in _SENSITIVE_LOCAL_DIRS:
        return True
    return first == ".env" or (first.startswith(".env.") and first != ".env.example")


def _rewrite_link_target(
    label: str,
    target: str,
    is_image: bool,
    title_part: str,
    *,
    src_uri: str,
    repo_source: str | None,
    repo_root: Path,
    git_ref: str,
    tracked_docs: set[str] | None = None,
    exclude_spec: Any = None,
) -> str:
    prefix = "!" if is_image else ""
    original = f"{prefix}[{label}]({target}{title_part})"
    if not target or SCHEME_RE.match(target) or target.startswith(("#", "//")):
        return original
    if repo_source is None:
        return original

    path_part, has_anchor, anchor = target.partition("#")
    if not path_part:
        return original

    decoded_path = unquote(path_part)
    if "\x00" in decoded_path:
        return original
    decoded_path = decoded_path.replace("\\", "/")
    if decoded_path.startswith("/"):
        dest = posixpath.normpath(decoded_path.lstrip("/"))
    else:
        dest = posixpath.normpath(posixpath.join(posixpath.dirname(repo_source), decoded_path))

    if dest == ".." or dest.startswith("../") or _is_sensitive_local_dest(dest):
        return original

    anchor_suffix = f"#{anchor}" if has_anchor else ""
    src_dir = posixpath.dirname(src_uri) or "."

    # 1. Local non-repo data links (e.g. docs/gazetteer-ordinary-words.md -> ../data/...):
    #    convert in memory to non-clickable inline text/code without touching disk.
    if dest == "data" or dest.startswith("data/"):
        clean_label = label.strip()
        if not clean_label or clean_label == target:
            return f"`{target}`"
        return f"{label} (`{target}`)"

    # 2. Root repository documentation files virtually mounted under project/:
    if dest in ROOT_DOC_MOUNTS:
        rel = posixpath.relpath(ROOT_DOC_MOUNTS[dest], src_dir)
        return f"{prefix}[{label}]({rel}{anchor_suffix}{title_part})"

    # 3. Links targeting docs/ or docs/<subdir>:
    if dest == "docs" or dest.startswith("docs/"):
        sub_uri = "" if dest == "docs" else dest.removeprefix("docs/")
        if dest == "docs":
            rel = posixpath.relpath("index.md", src_dir)
            return f"{prefix}[{label}]({rel}{anchor_suffix}{title_part})"

        candidate = repo_root / dest
        if not _is_within_root(candidate, repo_root):
            return original

        if candidate.is_dir():
            for index_name in ("README.md", "index.md"):
                index_uri = f"{sub_uri}/{index_name}"
                index_path = candidate / index_name
                if (
                    _is_within_root(index_path, repo_root)
                    and index_path.is_file()
                    and (tracked_docs is None or index_uri in tracked_docs)
                    and not _is_excluded_doc(index_uri, exclude_spec)
                ):
                    rel = posixpath.relpath(index_uri, src_dir)
                    return f"{prefix}[{label}]({rel}{anchor_suffix}{title_part})"
            is_tracked_dir = tracked_docs is not None and any(
                u.startswith(f"{sub_uri}/") for u in tracked_docs
            )
            if _is_excluded_doc(f"{sub_uri}/", exclude_spec) and (tracked_docs is None or is_tracked_dir):
                url = f"{GITHUB_REPO_URL}/tree/{git_ref}/docs/{sub_uri}{anchor_suffix}"
                return f"{prefix}[{label}]({url}{title_part})"
            return original

        if candidate.is_file():
            is_tracked = tracked_docs is None or sub_uri in tracked_docs
            if not is_tracked:
                return original
            if _is_excluded_doc(sub_uri, exclude_spec):
                url = f"{GITHUB_REPO_URL}/blob/{git_ref}/docs/{sub_uri}{anchor_suffix}"
                return f"{prefix}[{label}]({url}{title_part})"
            # Rewrite valid docs/<path> links (from mounted project/*.md pages, or
            # round-tripped ../../docs/<path> links inside docs/) to MkDocs-relative
            # paths; leave missing targets untouched so `mkdocs build --strict` fails.
            if src_uri in VIRTUAL_TO_REPO or path_part.startswith("../"):
                rel = posixpath.relpath(sub_uri, src_dir)
                return f"{prefix}[{label}]({rel}{anchor_suffix}{title_part})"
            return original

        return original

    # 4. Other existing repository files/directories outside docs/: rewrite to GitHub URL.
    candidate = repo_root / dest
    if not _is_within_root(candidate, repo_root):
        return original
    if candidate.is_dir():
        url = (
            f"{GITHUB_REPO_URL}/tree/{git_ref}/{dest}{anchor_suffix}"
            if dest != "."
            else f"{GITHUB_REPO_URL}/tree/{git_ref}"
        )
        return f"{prefix}[{label}]({url}{title_part})"
    if candidate.is_file():
        url = f"{GITHUB_REPO_URL}/blob/{git_ref}/{dest}{anchor_suffix}"
        return f"{prefix}[{label}]({url}{title_part})"

    return original


def _rewrite_line_outside_inline_code(
    line: str,
    *,
    src_uri: str,
    repo_source: str | None,
    repo_root: Path,
    git_ref: str,
    tracked_docs: set[str] | None = None,
    exclude_spec: Any = None,
) -> str:
    if "](" not in line:
        return line
    out: list[str] = []
    pos = 0
    length = len(line)
    skip_bracket_until = -1
    while pos < length:
        if line[pos] == "`":
            tick_end = pos
            while tick_end < length and line[tick_end] == "`":
                tick_end += 1
            ticks = line[pos:tick_end]
            close = line.find(ticks, tick_end)
            while close != -1:
                after = close + len(ticks)
                before_ok = close == 0 or line[close - 1] != "`"
                after_ok = after >= length or line[after] != "`"
                if before_ok and after_ok:
                    out.append(line[pos:after])
                    pos = after
                    break
                close = line.find(ticks, close + 1)
            else:
                out.append(ticks)
                pos = tick_end
            continue

        is_escaped = pos > 0 and line[pos - 1] == "\\"
        if not is_escaped and (
            line[pos : pos + 2] == "!["
            or (line[pos] == "[" and pos >= skip_bracket_until)
        ):
            m = LINK_AT_POS_RE.match(line, pos)
            if m:
                is_image = m.group(1) == "!"
                label = m.group(2)
                target = m.group(3)
                title_part = m.group(4) or ""
                out.append(
                    _rewrite_link_target(
                        label,
                        target,
                        is_image,
                        title_part,
                        src_uri=src_uri,
                        repo_source=repo_source,
                        repo_root=repo_root,
                        git_ref=git_ref,
                        tracked_docs=tracked_docs,
                        exclude_spec=exclude_spec,
                    )
                )
                pos = m.end()
                continue
            if line[pos] == "[":
                first_rb = line.find("]", pos + 1)
                if first_rb != -1 and "`" not in line[pos:first_rb] and "![" not in line[pos:first_rb]:
                    skip_bracket_until = first_rb

        out.append(line[pos])
        pos += 1
    return "".join(out)


def rewrite_page_markdown(
    markdown: str,
    *,
    src_uri: str,
    repo_root: Path,
    git_ref: str | None = None,
    tracked_docs: set[str] | None | object = _UNSET,
    exclude_spec: Any = None,
) -> str:
    """Rewrite repository-relative Markdown links for MkDocs while preserving code blocks."""
    validated_ref = validate_git_ref(git_ref)
    resolved_tracked: set[str] | None
    if tracked_docs is _UNSET:
        resolved_tracked = list_tracked_docs(repo_root)
    else:
        resolved_tracked = tracked_docs  # type: ignore[assignment]
    normalized_uri = src_uri.replace("\\", "/")
    if normalized_uri in VIRTUAL_TO_REPO:
        repo_source: str | None = VIRTUAL_TO_REPO[normalized_uri]
    elif normalized_uri == "api-openapi.md":
        repo_source = None
    else:
        repo_source = f"docs/{normalized_uri}"

    had_trailing_newline = markdown.endswith("\n")
    lines = markdown.splitlines()
    out_lines: list[str] = []
    fence = ""
    for line in lines:
        fence_match = FENCE_RE.match(line)
        if fence_match:
            marker = fence_match.group(1)
            if not fence:
                fence = marker
            elif marker[0] == fence[0] and len(marker) >= len(fence) and set(line.strip()) == {fence[0]}:
                fence = ""
            out_lines.append(line)
            continue
        if fence:
            out_lines.append(line)
            continue
        out_lines.append(
            _rewrite_line_outside_inline_code(
                line,
                src_uri=normalized_uri,
                repo_source=repo_source,
                repo_root=repo_root,
                git_ref=validated_ref,
                tracked_docs=resolved_tracked,
                exclude_spec=exclude_spec,
            )
        )
    result = "\n".join(out_lines)
    if had_trailing_newline:
        result += "\n"
    return result


# ── MkDocs hook entry points ─────────────────────────────────────────────────


def on_config(config: Any) -> Any:
    """Populate dynamic nav sections and configure GitHub-compatible heading slugs."""
    repo_root = _repo_root_from_config(config)
    docs_dir = Path(config["docs_dir"]).resolve()
    tracked_docs = list_tracked_docs(repo_root)
    nav = config.get("nav")
    if isinstance(nav, list):
        _replace_nav_section(nav, "Architecture Decision Records", build_adr_nav(docs_dir, tracked_docs))
        _replace_nav_section(
            nav,
            "Evaluation Reports",
            build_subdir_nav(docs_dir, tracked_docs, "eval", exclude_files={"eval/README.md"}),
        )
        _replace_nav_section(
            nav,
            "Release Qualifications",
            build_subdir_nav(docs_dir, tracked_docs, "releases"),
        )
    mdx_configs = config.get("mdx_configs")
    if isinstance(mdx_configs, dict):
        toc_cfg = mdx_configs.setdefault("toc", {})
        if isinstance(toc_cfg, dict) and "slugify" not in toc_cfg:
            toc_cfg["slugify"] = github_slugify
    return config


def on_files(files: Any, config: Any) -> Any:
    """Drop untracked docs, mount root project docs, and generate the OpenAPI contract page."""
    from mkdocs.structure.files import File

    repo_root = _repo_root_from_config(config)
    docs_dir = Path(config["docs_dir"]).resolve()
    tracked_docs = list_tracked_docs(repo_root)
    filter_docs_files(files, docs_dir=docs_dir, tracked_docs=tracked_docs)

    for repo_rel, virtual_uri in ROOT_DOC_MOUNTS.items():
        source_path = repo_root / repo_rel
        if _is_within_root(source_path, repo_root) and source_path.is_file():
            content = source_path.read_text(encoding="utf-8")
            files.append(File.generated(config, virtual_uri, content=content))

    openapi_path = repo_root / "contract" / "openapi.json"
    if _is_within_root(openapi_path, repo_root) and openapi_path.is_file():
        raw_json = openapi_path.read_text(encoding="utf-8")
        data = json.loads(raw_json)
        rendered_md = render_openapi_markdown(data)
        files.append(File.generated(config, "api-openapi.md", content=rendered_md))
        files.append(File.generated(config, "openapi.json", content=raw_json))

    return files


def on_page_markdown(markdown: str, *, page: Any, config: Any, files: Any) -> str:
    """Rewrite relative links for the published MkDocs tree."""
    del files
    repo_root = _repo_root_from_config(config)
    exclude_spec = config.get("exclude_docs") if hasattr(config, "get") else None
    return rewrite_page_markdown(
        markdown,
        src_uri=page.file.src_uri,
        repo_root=repo_root,
        exclude_spec=exclude_spec,
    )
