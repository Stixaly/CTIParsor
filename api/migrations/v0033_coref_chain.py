"""Version 33: the coreference chain of a relationship, as JSON (issue #1268).

`relationships.coref_chain_json` stores the resolved anaphor chain
(`[{"surface": ..., "resolves_to": ...}]`, see `pipeline.coref.
coref_chain_to_json`) so a finalize rebuild can re-emit `x_coref_chain` on the
SRO.  Nullable, expand-then-contract (ADR-0077): rows written before this
version keep NULL and the bundle simply omits `x_coref_chain` for them.
"""
from api.migrations import Migration, column_exists

MIGRATION = Migration(
    version=33,
    name="coref_chain",
    store="jobs",
    description="relationships.coref_chain_json",
    is_applied=lambda conn: column_exists(conn, "relationships", "coref_chain_json"),
    statements=(
        "ALTER TABLE relationships ADD COLUMN IF NOT EXISTS coref_chain_json TEXT",
    ),
)
