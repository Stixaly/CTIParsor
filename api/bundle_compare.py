"""Semantic comparison of the STIX bundles of two jobs (GET /api/jobs/{a}/compare/{b}, #687).

Two runs of the same report get different technical STIX ids — every object id
is a fresh uuid — so the comparison never matches on `id`.  An object is
identified by its semantic identity: its `type` plus the normalized values of
its naming properties (`name`, `value`, `pattern`, `hashes`, a relationship's
`relationship_type` and its resolved endpoints, a marking's `definition`, …),
with every reference (`*_ref` / `*_refs`) resolved to the semantic identity of
the object it points at inside the same bundle.  A relationship therefore
matches when its source, its type and its target match, whatever the ids are.
The remaining properties (confidence, description, markings, …) are compared
as fields of the matched pair, so a changed confidence is a `changed`
difference, not a removal plus an addition.

Normalization: strings are whitespace-collapsed, and lower-cased when they are
case-insensitive in substance (hashes, domains, URLs, e-mail addresses, IP
literals, and the `value` of an observable); numbers compare by value (1 and
1.0 are the same).  Fields of the generation, not of the content, are ignored
and listed in the answer: `id`, `created`, `modified`, `spec_version` and the
`x_ctiparsor_*` properties stamped at build time.  A reference to an object the
bundle does not hold is dropped from the identity as well: it names no content
of this bundle.

Duplicates and aliases: objects sharing one semantic identity are paired index
wise (by id, for determinism); the surplus of one side is reported as added or
removed.  The diff is directed A → B: `added` exists only in B, `removed` only
in A, `changed` pairs one object of each side and lists the fields that differ.

The result is served as JSON only; the values it carries come from report
content, so the frontend renders them as text (never as HTML).
"""
from __future__ import annotations

import json
import re
from typing import Any

#: Object fields of the generation, not of the content: ignored in the
#: identity and in the field diff, and listed in the answer.
IGNORED_FIELDS: tuple[str, ...] = (
    "id", "created", "modified", "spec_version",
    # Stamped at build time (ADR-0111 option A, #930): provenance of the file, not content.
    "x_ctiparsor_validation", "x_ctiparsor_export_mode",
)

#: Properties whose string values are case-insensitive in substance.
_LOWERCASE_KEYS = frozenset({"value", "domain-name", "url", "email-addr", "issuer", "subject"})
_HEX_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$|^[0-9a-fA-F]{128}$")

#: How long a value in the answer may be.
_MAX_VALUE_CHARS = 500


def _normalize_string(key: str, value: str) -> str:
    text = " ".join(value.split())
    # Only what is case-insensitive in substance: a name such as `Emotet.V2` keeps its case (#1559).
    lowered = key in _LOWERCASE_KEYS or _HEX_RE.match(text) or text.lower().startswith(("http://", "https://"))
    return text.lower() if lowered else text


def _normalize(key: str, value: Any) -> Any:
    """The canonical form of one property value, comparable across bundles."""
    if isinstance(value, str):
        return _normalize_string(key, value)
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else value
    if isinstance(value, list):
        items = [_normalize(key, v) for v in value]
        # A set-like list (markings, labels, refs) has no meaningful order.
        return sorted(items, key=lambda v: json.dumps(v, sort_keys=True, default=str))
    if isinstance(value, dict):
        return {k: _normalize(k, v) for k, v in value.items()}
    return str(value)


def _is_ref_key(key: str) -> bool:
    return key.endswith("_ref") or key.endswith("_refs")


def _canonical_props(obj: dict, id_to_key: dict[str, tuple]) -> dict:
    """The object's identity-bearing properties: every field but IGNORED_FIELDS,
    references resolved to the semantic key of the object they point at."""
    props: dict[str, Any] = {}
    for key, value in obj.items():
        if key in IGNORED_FIELDS or key == "type":
            continue
        if _is_ref_key(key):
            resolved: Any
            if isinstance(value, str):
                resolved = id_to_key.get(value)          # None when the bundle does not hold it: dropped below
                if resolved is not None:
                    props[key] = resolved
            elif isinstance(value, list):
                resolved_list = [id_to_key.get(v) for v in value if isinstance(v, str)]
                resolved_list = [r for r in resolved_list if r is not None]
                if resolved_list:
                    props[key] = sorted(resolved_list, key=lambda v: json.dumps(v, sort_keys=True, default=str))
            continue
        props[key] = _normalize(key, value)
    return props


#: The properties that NAME an object — its identity, as opposed to what merely
#: describes it (confidence, description, markings, …): those are compared as
#: fields of a matched pair, so a confidence change is a `changed` difference,
#: not a removal plus an addition.
_IDENTITY_KEYS = frozenset({
    "name", "value", "pattern", "hashes",
    "relationship_type", "definition_type", "definition",
})
#: References that are part of an object's identity (an edge's endpoints); the
#: other refs (markings, creator) describe it and are only compared.
_STRUCTURAL_REF_KEYS = frozenset({
    "source_ref", "target_ref", "sighting_of_ref", "where_sighted_refs", "object_refs",
})


def _identity_key(obj: dict, id_to_key: dict[str, tuple]) -> tuple:
    """The semantic identity of one object: its type plus the canonical form of
    its naming properties (references resolved).  An object with no naming
    property at all is identified by its whole content."""
    props = _canonical_props(obj, id_to_key)
    ident = {k: v for k, v in props.items() if k in _IDENTITY_KEYS or k in _STRUCTURAL_REF_KEYS}
    if not ident:
        ident = props
    return (obj.get("type"), json.dumps(ident, sort_keys=True, default=str))


def _label(obj: dict) -> str:
    """A short human label for a matched group: the object's name, value or pattern."""
    for key in ("name", "value", "pattern", "relationship_type"):
        value = obj.get(key)
        if isinstance(value, str) and value.strip():
            text = " ".join(value.split())
            return text if len(text) <= 120 else text[:117] + "..."
    return str(obj.get("type"))


def _clip(value: Any) -> Any:
    """A value as the answer carries it: as parsed (JSON-safe), strings cut short."""
    if isinstance(value, str) and len(value) > _MAX_VALUE_CHARS:
        return value[: _MAX_VALUE_CHARS - 3] + "..."
    return value


def compare_bundles(bundle_a: dict, bundle_b: dict) -> dict:
    """The directed diff of two STIX bundles, A → B.

    `bundle_a` / `bundle_b` are parsed bundles ({'type': 'bundle', 'objects': [...]});
    ValueError when either is not one.  The answer is JSON-serializable:
    `differences` is a list of {kind: added|removed|changed, stix_type, match,
    id_a, id_b, fields?}, `summary` counts them, `ignored_fields` lists what the
    identity leaves out.
    """
    for name, bundle in (("a", bundle_a), ("b", bundle_b)):
        if (not isinstance(bundle, dict) or bundle.get("type") != "bundle"
                or not isinstance(bundle.get("objects"), list)):
            raise ValueError(f"bundle {name} is not a STIX bundle (no type='bundle' with an objects list)")

    def groups(bundle: dict) -> tuple[dict[tuple, list[dict]], dict[str, tuple]]:
        """The bundle's objects grouped by identity key (sorted by id), and its id → key map."""
        id_keys = _id_keys(bundle)
        id_to_obj = {o["id"]: o for o in bundle["objects"]
                     if isinstance(o, dict) and isinstance(o.get("id"), str)}
        grouped: dict[tuple, list[dict]] = {}
        for oid in sorted(id_to_obj):
            grouped.setdefault(_identity_key(id_to_obj[oid], id_keys), []).append(id_to_obj[oid])
        return grouped, id_keys

    groups_a, id_keys_a = groups(bundle_a)
    groups_b, id_keys_b = groups(bundle_b)

    differences: list[dict] = []
    matched = added = removed = changed = 0
    for key in sorted(set(groups_a) | set(groups_b), key=lambda k: json.dumps(k, sort_keys=True, default=str)):
        in_a, in_b = groups_a.get(key, []), groups_b.get(key, [])
        stix_type = key[0]
        label = _label(in_a[0] if in_a else in_b[0])
        for i in range(min(len(in_a), len(in_b))):
            obj_a, obj_b = in_a[i], in_b[i]
            matched += 1
            props_a = _canonical_props(obj_a, id_keys_a)
            props_b = _canonical_props(obj_b, id_keys_b)
            fields = []
            for field in sorted(set(props_a) | set(props_b)):
                va, vb = props_a.get(field), props_b.get(field)
                if va != vb:
                    fields.append({"field": field, "a": _clip(obj_a.get(field)), "b": _clip(obj_b.get(field))})
            if fields:
                changed += 1
                differences.append({"kind": "changed", "stix_type": stix_type, "match": label,
                                    "id_a": obj_a["id"], "id_b": obj_b["id"], "fields": fields})
        for obj in in_a[len(in_b):]:
            removed += 1
            differences.append({"kind": "removed", "stix_type": stix_type, "match": label, "id_a": obj["id"]})
        for obj in in_b[len(in_a):]:
            added += 1
            differences.append({"kind": "added", "stix_type": stix_type, "match": label, "id_b": obj["id"]})

    return {
        "direction": "a_to_b",
        "ignored_fields": list(IGNORED_FIELDS),
        "summary": {
            "objects_a": sum(len(v) for v in groups_a.values()),
            "objects_b": sum(len(v) for v in groups_b.values()),
            "matched": matched, "added": added, "removed": removed, "changed": changed,
        },
        "differences": differences,
    }


def _id_keys(bundle: dict) -> dict[str, tuple]:
    """id → the bundle's resolved reference map, for one bundle (see compare_bundles)."""
    objects = [o for o in bundle["objects"] if isinstance(o, dict) and isinstance(o.get("id"), str)]
    id_to_obj = {o["id"]: o for o in objects}
    id_to_key: dict[str, tuple] = {}
    for _ in range(3):
        id_to_key = {oid: _identity_key(obj, id_to_key) for oid, obj in id_to_obj.items()}
    return id_to_key
