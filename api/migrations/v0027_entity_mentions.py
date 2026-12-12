"""Version 27 — every mention of an entity as spans of the report's text (#966).

Each entity row now carries `mentions_json`, a JSON list of
{"start", "end", "sentence", "mapped"}: the character offsets of each
occurrence of the entity in the ORIGINAL report text (start inclusive, end
exclusive), the sentence the occurrence sits in, and whether the span could be
mapped into the document.  Nullable, no backfill: a row stored before this
version simply has no mentions yet — the review falls back to locating the
value client-side, as it did before."""
from api.migrations import Migration, columns_exist

MIGRATION = Migration(
    version=27,
    name="entity_mentions",
    store="jobs",
    description="entities.mentions_json: every mention of an entity as spans in the report's original text (#966)",
    is_applied=lambda conn: columns_exist(conn, "entities", "mentions_json"),
    statements=(
        "ALTER TABLE entities ADD COLUMN IF NOT EXISTS mentions_json TEXT",
    ),
)
