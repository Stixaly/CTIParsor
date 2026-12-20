"""PostgreSQL persistence for the detection-rule store (ADR-0006, ADR-0053).

Functions take an explicit connection so they're usable from both the build
script and the API, and testable against an isolated temp database.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable

from api.db import DB_ERRORS, transaction
from api.db_backend import DBConnection
from api.logging_config import get_logger
from models.detection import DetectionRule

logger = get_logger(__name__)

# Above this many duplicated ids in one corpus, one line for the corpus replaces
# the per-id warnings, so a corpus with a systematic clash does not flood the log.
_DUPLICATE_ID_LOG_LIMIT = 10


def _native_key(rule_id: str) -> str:
    """The corpus-independent key (Sigma id or content hash) embedded in a rule id."""
    return rule_id.split(":", 1)[1] if ":" in rule_id else rule_id


def storable_text_reason(value: object) -> str | None:
    """Why PostgreSQL TEXT cannot hold `value`, or None when it can.

    The same rule as `storable_text` (api/routes/_common.py): a NUL byte is refused
    by the server (a psycopg.DataError at the INSERT) and a lone UTF-16 surrogate
    cannot even be encoded to UTF-8 — both abort the executemany of the whole
    batch, so one bad entry used to fail the rebuild with a 500 (#1210).
    """
    if not isinstance(value, str):
        return None
    if "\x00" in value:
        return "NUL byte (0x00) is not allowed in PostgreSQL TEXT"
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return "lone UTF-16 surrogate is not encodable to UTF-8"
    return None


def _unstorable_reason(rule: DetectionRule) -> str | None:
    """The first field of `rule` the store cannot hold, as "<field>: <reason>", or None.

    Every text column the rule's rows write is checked — the rule row's own fields
    and the child rows (techniques, atoms, related) — so a refused value is caught
    before the INSERT instead of aborting the batch's transaction (#1210).
    `data_sources` is not checked: it is stored as JSON, where `json.dumps` escapes
    both a NUL and a surrogate, so the parameter PostgreSQL receives is storable.
    """
    sev = getattr(rule.severity, "value", rule.severity)
    fields = (
        ("id", rule.id), ("corpus", rule.corpus), ("format", rule.format),
        ("title", rule.title), ("description", rule.description), ("severity", sev),
        ("license", rule.license), ("source_ref", rule.source_ref),
        ("content_hash", rule.content_hash), ("dedup_key", rule.dedup_key),
        ("platform", rule.platform), ("raw", rule.raw),
    )
    for name, value in fields:
        reason = storable_text_reason(value)
        if reason:
            return f"{name}: {reason}"
    for tech in rule.technique_ids:
        reason = storable_text_reason(tech)
        if reason:
            return f"technique_ids: {reason}"
    for atom_class, value in rule.atoms:
        reason = storable_text_reason(value) or storable_text_reason(atom_class)
        if reason:
            return f"atom {atom_class!r}: {reason}"
    for related_key, rel_type in getattr(rule, "related", ()) or ():
        reason = storable_text_reason(related_key) or storable_text_reason(rel_type)
        if reason:
            return f"related: {reason}"
    return None


def replace_corpus_rules(
    conn: DBConnection,
    corpus: str,
    rules: Iterable[DetectionRule],
    *,
    on_skipped: Callable[[str, str], None] | None = None,
) -> int:
    """Idempotently replace all rules for one corpus. Returns distinct rule ids written.

    A batch may repeat an id (a Sigma `id:` written twice, a Suricata `gid:sid`
    repeated). Only the last rule with that id is written, as `DO UPDATE` always
    made it, and its own atoms, techniques and related keys are the ones stored:
    the child tables use `DO NOTHING`, so without this step they would accumulate
    the atoms of every rule sharing the id (#430). A warning names each repeated id.

    A rule with a field PostgreSQL cannot hold — a NUL byte or a lone UTF-16
    surrogate, the same rule as `storable_text` — is validated BEFORE the INSERT
    and skipped, with `on_skipped(source_ref, reason)` called for it: the deletes
    and inserts run as ONE transaction, so a refused row would roll the whole
    corpus back and surface as a 500. One bad entry must not stop the rebuild
    (#1210); the rest of the batch is written normally.
    """
    # Materialize BEFORE any write: `rules` can parse corpus files from disk,
    # and the connection is autocommit -- a failure mid-iteration would leave
    # the corpus deleted with no rollback possible.  The deletes and inserts
    # then run as ONE transaction.
    rules = list(rules)
    by_id: dict[str, DetectionRule] = {}
    occurrences: Counter[str] = Counter()
    for r in rules:
        by_id[r.id] = r
        occurrences[r.id] += 1
    duplicated = [(rid, n) for rid, n in occurrences.items() if n > 1]
    if len(duplicated) > _DUPLICATE_ID_LOG_LIMIT:
        logger.warning(f"[detection] corpus '{corpus}': {len(duplicated)} duplicate rule ids — "
                       "only the last rule of each id is kept")
    else:
        for rid, n in duplicated:
            logger.warning(f"[detection] corpus '{corpus}': duplicate rule id {rid} "
                           f"({n} occurrences) — only the last rule is kept")
    rules = list(by_id.values())
    # Validate before any write: the deletes and inserts below run as ONE
    # transaction, so a row PostgreSQL refuses (NUL, lone surrogate) would roll
    # the whole corpus back and the rebuild would fail with a 500. The guilty
    # rule is skipped and reported instead — one bad entry must not stop the
    # rebuild (#1210).
    storable: list[DetectionRule] = []
    for r in rules:
        reason = _unstorable_reason(r)
        if reason is None:
            storable.append(r)
            continue
        logger.warning(f"[detection] corpus '{corpus}': rule {r.id!r} skipped, not storable — {reason}")
        if on_skipped is not None:
            on_skipped(r.source_ref or r.id, f"rule {r.id!r} not storable — {reason}")
    rules = storable
    with transaction(conn):
        old = [r[0] for r in conn.execute(
            "SELECT id FROM detection_rules WHERE corpus=?", (corpus,)
        ).fetchall()]
        if old:
            conn.executemany("DELETE FROM rule_bytes WHERE rule_id=?", [(i,) for i in old])
            conn.executemany("DELETE FROM rule_techniques WHERE rule_id=?", [(i,) for i in old])
            conn.executemany("DELETE FROM rule_atoms WHERE rule_id=?", [(i,) for i in old])
            conn.executemany("DELETE FROM rule_related WHERE rule_id=?", [(i,) for i in old])
            conn.execute("DELETE FROM detection_rules WHERE corpus=?", (corpus,))

        rule_rows, tech_rows, atom_rows, related_rows, byte_rows = [], [], [], [], []
        for r in rules:
            sev = getattr(r.severity, "value", r.severity)
            rule_rows.append((
                r.id, r.corpus, _native_key(r.id), r.format, r.title, r.description,
                sev, r.license, r.source_ref, r.content_hash, r.dedup_key,
                json.dumps(r.data_sources), r.platform, r.raw,
            ))
            # rule_bytes holds the exported file's size: UTF-8 octets, not chars.
            byte_rows.append((r.id, len((r.raw or "").encode("utf-8"))))
            for t in r.technique_ids:
                tech_rows.append((r.id, t.upper()))
            for cls, value in r.atoms:
                atom_rows.append((r.id, cls, value))
            for related_key, rel_type in getattr(r, "related", ()) or ():
                related_rows.append((r.id, related_key, rel_type))

        # is_canonical defaults to 1; the ADR-0010 dedup pass (dedupe_store) runs after
        # the full rebuild and demotes duplicates. Newly-inserted rows start canonical.
        conn.executemany(
            "INSERT INTO detection_rules "
            "(id,corpus,native_key,format,title,description,severity,license,"
            "source_ref,content_hash,dedup_key,data_sources,platform,raw,is_canonical) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,1) "
            "ON CONFLICT (id) DO UPDATE SET "
            "corpus=EXCLUDED.corpus, native_key=EXCLUDED.native_key, format=EXCLUDED.format, "
            "title=EXCLUDED.title, description=EXCLUDED.description, severity=EXCLUDED.severity, "
            "license=EXCLUDED.license, source_ref=EXCLUDED.source_ref, "
            "content_hash=EXCLUDED.content_hash, dedup_key=EXCLUDED.dedup_key, "
            "data_sources=EXCLUDED.data_sources, platform=EXCLUDED.platform, raw=EXCLUDED.raw, "
            "is_canonical=EXCLUDED.is_canonical",
            rule_rows,
        )
        conn.executemany(
            "INSERT INTO rule_bytes (rule_id, bytes) VALUES (?,?) "
            "ON CONFLICT (rule_id) DO UPDATE SET bytes=EXCLUDED.bytes",
            byte_rows,
        )
        conn.executemany(
            "INSERT INTO rule_techniques (rule_id, technique_id) VALUES (?,?) "
            "ON CONFLICT DO NOTHING",
            tech_rows,
        )
        conn.executemany(
            "INSERT INTO rule_atoms (rule_id, atom_class, value) VALUES (?,?,?) "
            "ON CONFLICT DO NOTHING",
            atom_rows,
        )
        conn.executemany(
            "INSERT INTO rule_related (rule_id, related_key, rel_type) VALUES (?,?,?) "
            "ON CONFLICT DO NOTHING",
            related_rows,
        )
    return len(rule_rows)



# ── Atom index queries (ADR-0014) ────────────────────────────────────────────

def replace_rule_atoms(conn: DBConnection, rows: Iterable[tuple[str, str, str]]) -> int:
    """Insert (rule_id, atom_class, value) atoms, replacing each rule's existing set.

    Used by the offline backfill (scripts/build_rule_atoms.py), which re-derives
    atoms from `detection_rules.raw` so an already-built store gains the index
    without re-cloning any corpus.
    """
    rows = list(rows)
    if not rows:
        return 0
    with transaction(conn):
        conn.executemany(
            "DELETE FROM rule_atoms WHERE rule_id=?",
            [(rid,) for rid in dict.fromkeys(r[0] for r in rows)],
        )
        conn.executemany(
            "INSERT INTO rule_atoms (rule_id, atom_class, value) VALUES (?,?,?) "
            "ON CONFLICT DO NOTHING",
            rows,
        )
    return len(rows)


def atom_hits(
    conn: DBConnection, values: Iterable[str], *, chunk: int = 400
) -> list[tuple[str, str, str]]:
    """(rule_id, atom_class, value) for every *canonical* rule holding one of
    these exact atom values.

    Values are chunked: a report can carry hundreds of observables, and a
    fixed batch size keeps each query's cost predictable regardless of report
    size.

    The canonical filter is an EXISTS, not a JOIN, on purpose: given a JOIN the
    planner drives from `idx_detection_canon` — a near-constant column, so it
    scans all 11k rules and probes atoms by rule_id, taking ~2.7s. EXISTS leaves
    `idx_rule_atoms_value` as the only entry point (~8ms).
    """
    vals = sorted({v for v in values if v})
    if not vals:
        return []
    out: list[tuple[str, str, str]] = []
    for i in range(0, len(vals), chunk):
        batch = vals[i:i + chunk]
        placeholders = ",".join("?" * len(batch))
        out.extend(conn.execute(
            f"SELECT a.rule_id, a.atom_class, a.value FROM rule_atoms a "
            f"WHERE a.value IN ({placeholders}) AND EXISTS ("
            f"  SELECT 1 FROM detection_rules d WHERE d.id = a.rule_id AND d.is_canonical=1)",
            batch,
        ).fetchall())
    return [(r[0], r[1], r[2]) for r in out]


def atom_document_frequency(
    conn: DBConnection, values: Iterable[str], *, chunk: int = 400
) -> dict[str, int]:
    """How many canonical rules hold each value — the `df` of the IDF weight.

    A value present in thousands of rules (`cmd.exe`) says nothing about a
    specific report; one present in none-but-this-rule says almost everything.
    """
    vals = sorted({v for v in values if v})
    if not vals:
        return {}
    df: dict[str, int] = {}
    for i in range(0, len(vals), chunk):
        batch = vals[i:i + chunk]
        placeholders = ",".join("?" * len(batch))
        for value, n in conn.execute(
            f"SELECT a.value, COUNT(DISTINCT a.rule_id) FROM rule_atoms a "
            f"WHERE a.value IN ({placeholders}) AND EXISTS ("
            f"  SELECT 1 FROM detection_rules d WHERE d.id = a.rule_id AND d.is_canonical=1) "
            f"GROUP BY a.value",
            batch,
        ).fetchall():
            df[value] = n
    return df


def technique_document_frequency(
    conn: DBConnection, technique_ids: Iterable[str], *, chunk: int = 400
) -> dict[str, int]:
    """How many *canonical* rules carry each technique — the technique's DF (ADR-0018).

    The canonical filter is an EXISTS, not a JOIN, for the same reason as
    `atom_hits`: given a JOIN the planner drives from `idx_detection_canon`, a
    near-constant column, and scans every rule. EXISTS leaves `idx_rule_tech_tech`
    as the only entry point.

    Args:
        conn:          open store connection.
        technique_ids: technique ids, already upper-cased by the caller.
        chunk:         batch size, kept fixed so each query's cost stays predictable.

    Returns:
        technique_id → count. A technique carried by no canonical rule is absent
        from the mapping rather than present with 0, so callers use `.get(t, 0)`.
    """
    vals = sorted({v for v in technique_ids if isinstance(v, str) and v.strip()})
    if not vals:
        return {}
    out: dict[str, int] = {}
    for i in range(0, len(vals), chunk):
        batch = vals[i:i + chunk]
        placeholders = ",".join("?" * len(batch))
        for key, n in conn.execute(
            f"SELECT t.technique_id, COUNT(*) FROM rule_techniques t "
            f"WHERE t.technique_id IN ({placeholders}) AND EXISTS ("
            f"  SELECT 1 FROM detection_rules d WHERE d.id = t.rule_id AND d.is_canonical=1) "
            f"GROUP BY t.technique_id",
            batch,
        ):
            out[key] = n
    return out


def technique_counts_for_rules(
    conn: DBConnection, rule_ids: Iterable[str], *, chunk: int = 400
) -> dict[str, int]:
    """How many techniques each rule carries — its breadth (ADR-0018).

    No canonical filter: the caller only ever asks about rules already selected as
    candidates, so re-checking would cost an EXISTS for nothing.

    Args:
        conn:     open store connection.
        rule_ids: candidate rule ids.
        chunk:    batch size.

    Returns:
        rule_id → technique count. A rule with no techniques is absent.
    """
    vals = sorted({v for v in rule_ids if isinstance(v, str) and v.strip()})
    if not vals:
        return {}
    out: dict[str, int] = {}
    for i in range(0, len(vals), chunk):
        batch = vals[i:i + chunk]
        placeholders = ",".join("?" * len(batch))
        for key, n in conn.execute(
            f"SELECT rule_id, COUNT(*) FROM rule_techniques "
            f"WHERE rule_id IN ({placeholders}) GROUP BY rule_id",
            batch,
        ):
            out[key] = n
    return out


def canonical_rule_count(conn: DBConnection) -> int:
    """Total canonical rules in the store — the `N` of the IDF weight."""
    return int(conn.execute(
        "SELECT COUNT(*) FROM detection_rules WHERE is_canonical=1"
    ).fetchone()[0])


def atom_index_built(conn: DBConnection) -> bool:
    """Whether the atom index holds anything (False = proposals degrade to
    technique-only ranking).

    `LIMIT 1`, not `COUNT(*)`: the only caller needs a yes/no, and counting all
    363k rows to answer it cost 0.54s on every proposals request — a thousand
    times the 0.5ms this takes.
    """
    try:
        return conn.execute("SELECT 1 FROM rule_atoms LIMIT 1").fetchone() is not None
    except DB_ERRORS:
        return False


def rule_details(conn: DBConnection, rule_ids: Iterable[str]) -> dict[str, dict]:
    """Metadata for the given rules, keyed by id (no raw bodies).

    One flat query — the proposal ranking touches hundreds of rules and cannot
    afford `rules_for_technique`'s per-rule `also_in` sub-query.
    """
    ids = sorted({i for i in rule_ids if i})
    if not ids:
        return {}
    out: dict[str, dict] = {}
    for i in range(0, len(ids), 400):
        batch = ids[i:i + 400]
        placeholders = ",".join("?" * len(batch))
        for r in conn.execute(
            f"SELECT id, corpus, title, description, severity, license, source_ref, "
            f"platform, format, native_key "
            f"FROM detection_rules WHERE id IN ({placeholders})",
            batch,
        ).fetchall():
            out[r[0]] = {
                "id": r[0], "corpus": r[1], "title": r[2], "description": r[3],
                "severity": r[4], "license": r[5], "source_ref": r[6],
                "platform": r[7] or "",
                "format": r[8] or "sigma",
                # The persisted column, not a re-derivation from the id: it is
                # what the ADR-0008 corroboration rule keys on, and callers must
                # not have to reimplement `_native_key` to agree with coverage.
                "native_key": r[9] or r[0],
            }
    return out


def techniques_for_rules(conn: DBConnection, rule_ids: Iterable[str]) -> dict[str, list[str]]:
    """ATT&CK technique tags per rule id, for the given rules."""
    ids = sorted({i for i in rule_ids if i})
    if not ids:
        return {}
    out: dict[str, list[str]] = {}
    for i in range(0, len(ids), 400):
        batch = ids[i:i + 400]
        placeholders = ",".join("?" * len(batch))
        for rid, tech in conn.execute(
            f"SELECT rule_id, technique_id FROM rule_techniques "
            f"WHERE rule_id IN ({placeholders})",
            batch,
        ).fetchall():
            out.setdefault(rid, []).append(tech)
    return {k: sorted(v) for k, v in out.items()}


def rule_refs_for_techniques(
    conn: DBConnection, technique_ids: Iterable[str]
) -> list[tuple[str, str, str, str]]:
    """Return (technique_id, corpus, native_key, format) for every *canonical* rule
    covering the given techniques. Duplicates folded by the ADR-0010 dedup pass are
    excluded so cross-corpus copies never inflate the corroboration score.

    The canonical filter is an EXISTS for the same reason as
    `canonical_rule_ids_for_techniques`: as a JOIN predicate the planner enters
    through `idx_detection_canon` (`is_canonical` has two distinct values, so that
    index selects ~43k of 86k rows) and scans them on every call — measured 4.11s
    for a technique with ZERO matching rules. As an EXISTS it drives off
    `idx_rule_tech_tech` instead: 0.001s (ADR-0022).
    """
    ids = sorted({t.upper() for t in technique_ids})
    if not ids:
        return []
    placeholders = ",".join("?" * len(ids))
    rows = conn.execute(
        f"SELECT rt.technique_id, d.corpus, d.native_key, d.format "
        f"FROM rule_techniques rt JOIN detection_rules d ON d.id = rt.rule_id "
        f"WHERE rt.technique_id IN ({placeholders}) AND EXISTS ("
        f"  SELECT 1 FROM detection_rules x WHERE x.id = rt.rule_id AND x.is_canonical=1) "
        f"ORDER BY d.corpus, d.native_key",
        ids,
    ).fetchall()
    # The column is `NOT NULL DEFAULT 'sigma'`, so this only ever guards an empty
    # string — kept because `_load_rules` in api/routes/coverage.py applies the
    # same fallback, and a blank format would otherwise drop a rule from every lane.
    return [(r[0], r[1], r[2], r[3] or "sigma") for r in rows]


def _also_in_map(conn: DBConnection, dedup_keys: Iterable[str]) -> dict[str, set[str]]:
    """Map dedup_key → the corpora of the non-canonical rules folded into it.

    One sweep for the whole batch, not one query per rule. On SQLite this
    query needed an `INDEXED BY idx_detection_dedup` hint: left to itself the
    planner entered through `idx_detection_canon` and scanned ~43k rows per
    key — measured 871-1227 ms per rule (ADR-0022). PostgreSQL has no
    `INDEXED BY` syntax and its cost-based planner does not share that
    failure mode (no `idx_detection_canon`-style over-trust of a low-
    cardinality index) — verified with `EXPLAIN ANALYZE` that it drives off
    `idx_detection_dedup` on its own for this exact query (ADR-0053).

    Returns the raw corpus set per key; the caller subtracts the rule's own
    corpus, since this helper does not know which rule a key was fetched for.
    """
    keys = sorted({k for k in dedup_keys if k})
    if not keys:
        return {}
    out: dict[str, set[str]] = {}
    # 400 per statement, matching the batch size `rule_facets_for_job` uses.
    for i in range(0, len(keys), 400):
        batch = keys[i:i + 400]
        placeholders = ",".join("?" * len(batch))
        for key, corpus in conn.execute(
            f"SELECT dedup_key, corpus FROM detection_rules "
            f"WHERE dedup_key IN ({placeholders}) AND is_canonical=0",
            batch,
        ):
            out.setdefault(key, set()).add(corpus)
    return out


def _related_also_in(conn: DBConnection, rules: Iterable[tuple[str, str]]) -> dict[str, set[str]]:
    """Map rule id → the corpora of the non-canonical rules in its cluster, for
    (rule_id, native_key) pairs. The cluster is the one `dedupe_store` elects.

    `dedupe_store` folds on two axes, and `_also_in_map` only reads the
    dedup_key one: 4,758 of hayabusa's 4,759 rules fold into SigmaHQ through
    `related:` alone, so their provenance read as `[]` (#330).  A `related:`
    edge is read in both directions (the duplicate names the canonical, or the
    canonical names the rule it was renamed from).

    dedupe_store unions transitively, so a chain C→B→A is one cluster and A must
    credit C too (#431). The closure is walked here hop by hop from the
    canonical rules, over the same two edges (a shared dedup_key, a folding
    `related:` edge in either direction), until no new rule turns up. One
    statement per 400 rules per hop: a chain costs one more statement per link,
    and a rule with no folds costs none.
    """
    from pipeline.detection.dedup import FOLDING_RELATIONS

    seeds = {rid for rid, _key in rules if rid}
    if not seeds:
        return {}
    types = sorted(FOLDING_RELATIONS)
    tph = ",".join("?" * len(types))
    # Every edge found so far, both ways, and the (corpus, is_canonical) of each
    # rule met. A rule reached by an edge is expanded in the next hop.
    adjacent: dict[str, set[str]] = defaultdict(set)
    info: dict[str, tuple[str, int]] = {}
    seen = set(seeds)
    frontier = set(seeds)
    while frontier:
        found: set[str] = set()
        todo = sorted(frontier)
        for i in range(0, len(todo), 400):
            batch = todo[i:i + 400]
            ph = ",".join("?" * len(batch))
            for rid, other, corpus, canonical in conn.execute(
                # Shared dedup_key (an empty key folds nothing, as in dedupe_store).
                f"SELECT f.id, n.id, n.corpus, n.is_canonical FROM detection_rules f "
                f"JOIN detection_rules n ON n.dedup_key = f.dedup_key "
                f"WHERE f.id IN ({ph}) AND f.dedup_key <> '' AND n.id <> f.id "
                f"UNION ALL "
                # The rule names a related rule by its native key…
                f"SELECT r.rule_id, d.id, d.corpus, d.is_canonical FROM rule_related r "
                f"JOIN detection_rules d ON d.native_key = r.related_key "
                f"WHERE r.rule_id IN ({ph}) AND LOWER(TRIM(r.rel_type)) IN ({tph}) "
                f"AND d.id <> r.rule_id "
                f"UNION ALL "
                # …or a related rule names it (related_key = its native key).
                f"SELECT c.id, r.rule_id, d.corpus, d.is_canonical FROM detection_rules c "
                f"JOIN rule_related r ON r.related_key = c.native_key "
                f"JOIN detection_rules d ON d.id = r.rule_id "
                f"WHERE c.id IN ({ph}) AND LOWER(TRIM(r.rel_type)) IN ({tph}) "
                f"AND r.rule_id <> c.id",
                [*batch, *batch, *types, *batch, *types],
            ):
                adjacent[rid].add(other)
                adjacent[other].add(rid)
                info[other] = (corpus, canonical)
                if other not in seen:
                    found.add(other)
        seen |= found
        frontier = found

    out: dict[str, set[str]] = {}
    for seed in seeds:
        # The cluster is the connected component of the seed in the walked graph.
        cluster = {seed}
        stack = [seed]
        while stack:
            for nxt in adjacent.get(stack.pop(), ()):
                if nxt not in cluster:
                    cluster.add(nxt)
                    stack.append(nxt)
        corpora = {info[m][0] for m in cluster if m in info and info[m][1] == 0}
        if corpora:
            out[seed] = corpora
    return out


def rules_for_technique(conn: DBConnection, technique_id: str) -> list[dict]:
    """Drill-down: canonical rule metadata covering one technique (no raw body).

    Each canonical rule carries `also_in` — the other corpora that shipped a
    duplicate folded into it (ADR-0010), so provenance survives deduplication.
    `format` decides the file extension the export writes, and `bytes` is the raw
    body length, so the selection UI can display live archive sizes without ever
    fetching bodies (ADR-0022).

    Both the canonical filter and the `also_in` lookup avoid `idx_detection_canon`
    — see `rule_refs_for_techniques` and `_also_in_map` for the measurements.
    """
    rows = conn.execute(
        "SELECT d.id, d.corpus, d.title, d.severity, d.license, d.source_ref, "
        "d.format, d.dedup_key, COALESCE(b.bytes, 0), d.native_key "
        "FROM rule_techniques rt JOIN detection_rules d ON d.id = rt.rule_id "
        "LEFT JOIN rule_bytes b ON b.rule_id = rt.rule_id "
        "WHERE rt.technique_id=? AND EXISTS ("
        "  SELECT 1 FROM detection_rules x WHERE x.id = rt.rule_id AND x.is_canonical=1) "
        "ORDER BY d.corpus, d.title",
        (technique_id.upper(),),
    ).fetchall()
    also_in = _also_in_map(conn, (r[7] for r in rows))
    related = _related_also_in(conn, ((r[0], r[9]) for r in rows))
    return [
        {
            "id": r[0], "corpus": r[1], "title": r[2], "severity": r[3],
            "license": r[4], "source_ref": r[5], "format": r[6] or "sigma",
            "bytes": r[8],
            "also_in": sorted(((also_in.get(r[7], set()) if r[7] else set())
                               | related.get(r[0], set())) - {r[1]}),
        }
        for r in rows
    ]


def canonical_rule_ids_for_techniques(
    conn: DBConnection, technique_ids: Iterable[str]
) -> list[tuple[str, str]]:
    """(technique_id, rule_id) for every *canonical* rule covering the given
    techniques, in a single indexed query.

    Unlike rules_for_technique (which computes per-rule `also_in` provenance via
    an N+1 subquery), this is a flat lookup — used by the bulk Sigma export and
    by the ADR-0014 proposal ranking, where only the rule ids matter.

    The canonical filter is an EXISTS for the same reason as `atom_hits`: as a
    JOIN, the planner enters through `idx_detection_canon` and scans every rule
    (~1s); as an EXISTS it drives off the technique index (~10ms)."""
    ids = sorted({t.upper() for t in technique_ids})
    if not ids:
        return []
    placeholders = ",".join("?" * len(ids))
    rows = conn.execute(
        f"SELECT rt.technique_id, rt.rule_id FROM rule_techniques rt "
        f"WHERE rt.technique_id IN ({placeholders}) AND EXISTS ("
        f"  SELECT 1 FROM detection_rules d WHERE d.id = rt.rule_id AND d.is_canonical=1)",
        ids,
    ).fetchall()
    return [(r[0], r[1]) for r in rows]


def canonical_rule_bodies(conn: DBConnection, rule_ids: Iterable[str]) -> dict[str, dict]:
    """Return raw rule bodies + provenance for the given canonical rule ids.

    Keyed by rule id: {corpus, native_key, title, license, source_ref, raw}.
    Used by the per-report Sigma export (ADR-0006). Unlike the metadata-only
    drill-down endpoints, this intentionally returns `raw` for local export —
    callers package each body with its license so provenance survives."""
    ids = sorted({i for i in rule_ids if i})
    if not ids:
        return {}
    out: dict[str, dict] = {}
    # 400 per statement, matching the batch size the other store queries use
    # (SQLite caps a statement at 999 variables).
    for i in range(0, len(ids), 400):
        batch = ids[i:i + 400]
        placeholders = ",".join("?" * len(batch))
        rows = conn.execute(
            f"SELECT id, corpus, native_key, title, license, source_ref, raw "
            f"FROM detection_rules WHERE id IN ({placeholders}) AND is_canonical = 1",
            batch,
        ).fetchall()
        for r in rows:
            out[r[0]] = {
                "corpus": r[1], "native_key": r[2], "title": r[3],
                "license": r[4], "source_ref": r[5], "raw": r[6],
            }
    return out


def lookup_rules(
    conn: DBConnection,
    rule_ids: Iterable[str],
    *,
    include_body: bool = False,
) -> list[dict]:
    """Metadata (and optionally the raw body) for arbitrary CANONICAL rule ids.

    Unlike the job-scoped helpers, this answers "what is this rule?" for ids the
    caller already holds — the proposals panel shows rules outside the report's
    ATT&CK tag join by construction, so it cannot use a technique-selected path.

    `bytes` comes from the `rule_bytes` side table, never `LENGTH(raw)`: a column
    read after `raw` forces SQLite through the body's overflow pages — 8.2s
    versus 0.1s (ADR-0022). `raw` itself is opt-in for the same reason.
    """
    ids = sorted({i.strip() for i in rule_ids if isinstance(i, str) and i.strip()})
    if not ids:
        return []

    body_col = ", d.raw" if include_body else ""
    all_rows: list[tuple] = []
    for i in range(0, len(ids), 400):
        batch = ids[i:i + 400]
        placeholders = ",".join("?" * len(batch))
        all_rows.extend(conn.execute(
            f"SELECT d.id, d.corpus, d.title, d.description, d.severity, "
            f"d.license, d.source_ref, d.platform, d.format, "
            f"COALESCE(b.bytes, 0){body_col} "
            f"FROM detection_rules d "
            f"LEFT JOIN rule_bytes b ON b.rule_id = d.id "
            f"WHERE d.id IN ({placeholders}) AND d.is_canonical = 1",
            batch,
        ).fetchall())

    if not all_rows:
        return []

    # One technique lookup for every row at once, never one per rule.
    techniques_map = techniques_for_rules(conn, [r[0] for r in all_rows])

    results: list[dict] = []
    for row in all_rows:
        rid, corpus, title, desc, sev, lic, src, plat, fmt, nbytes = row[:10]
        raw = row[10] if include_body and len(row) > 10 else ""
        results.append({
            "id": rid,
            "corpus": corpus or "",
            "title": title,
            "description": desc or "",
            "severity": sev or "unknown",
            "license": lic or "unknown",
            "source_ref": src or "",
            "platform": plat or "",
            "format": fmt or "sigma",
            "bytes": nbytes or 0,
            "techniques": sorted(techniques_map.get(rid, [])),
            "raw": raw or "",
        })

    results.sort(key=lambda x: (x["corpus"], x["title"] or "", x["id"]))
    return results


def corpus_counts(conn: DBConnection) -> list[dict]:
    """Per-corpus rule counts — for the /api/detection-corpora endpoint.

    `rules` is the total ingested; `canonical` is what survives dedup (the rest
    are copies folded into another corpus' canonical rule — ADR-0010)."""
    rows = conn.execute(
        "SELECT corpus, license, COUNT(*), COALESCE(SUM(is_canonical),0) "
        "FROM detection_rules GROUP BY corpus, license ORDER BY corpus"
    ).fetchall()
    return [{"corpus": r[0], "license": r[1], "rules": r[2], "canonical": r[3]} for r in rows]
