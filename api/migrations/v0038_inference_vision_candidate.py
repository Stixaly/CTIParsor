"""Version 38 — the inference test of the figures' provider and model before they are saved (#1452, ADR-0155).

`inference_tests` gains the vision pair a request asks to test: `candidate_vision_provider` and
`candidate_vision_model`, both NULL for a test that asks for no vision pair, as every earlier request did.  Two
nullable columns, no data to move.  A worker of the previous revision ignores them and would test the active
figures: restarted, it refuses the newer database, as for any version (ADR-0077).
"""
from api.migrations import Migration, columns_exist

MIGRATION = Migration(
    version=38,
    name="inference_vision_candidate",
    store="jobs",
    description="inference_tests: the provider and model of the figures a test was asked for",
    is_applied=lambda conn: columns_exist(conn, "inference_tests", "candidate_vision_provider",
                                          "candidate_vision_model"),
    statements=(
        "ALTER TABLE inference_tests ADD COLUMN IF NOT EXISTS candidate_vision_provider TEXT",
        "ALTER TABLE inference_tests ADD COLUMN IF NOT EXISTS candidate_vision_model TEXT",
    ),
)
