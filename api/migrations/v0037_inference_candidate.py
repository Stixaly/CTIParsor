"""Version 37 — the inference test of a provider and model before they are saved (#1450, ADR-0152).

`inference_tests` gains the pair a request asks to test: `candidate_provider` and `candidate_model`,
both NULL for a test of the active settings, as every earlier request was.  Two nullable columns, no
data to move.  A worker of the previous revision ignores them and would test the active settings:
restarted, it refuses the newer database, as for any version (ADR-0077).
"""
from api.migrations import Migration, columns_exist

MIGRATION = Migration(
    version=37,
    name="inference_candidate",
    store="jobs",
    description="inference_tests: the provider and model a test was asked for",
    is_applied=lambda conn: columns_exist(conn, "inference_tests", "candidate_provider", "candidate_model"),
    statements=(
        "ALTER TABLE inference_tests ADD COLUMN IF NOT EXISTS candidate_provider TEXT",
        "ALTER TABLE inference_tests ADD COLUMN IF NOT EXISTS candidate_model TEXT",
    ),
)
