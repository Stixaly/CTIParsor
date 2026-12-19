"""An object's "extensions" key cannot stall the STIX schema validation.

stix2validator 3.3.1 names custom extensions with "^([a-z][a-z0-9]*)+(-[a-z0-9]+)*\\-ext$",
which backtracks exponentially on a long run of letters that does not end in "-ext"; the
baseline intake fuzzer hit its 10 s timeout on such a key (fuzz/corpus/baseline_intake/
extension_key_redos).  validate_bundle refuses the key first, with the verdict the schema
gives, through an equivalent pattern."""
import json
import random
import re
import time

import pytest

from pipeline import stage5_validation as s5
from pipeline.stage5_validation import INVALID, validate_bundle

SCHEMA_EXT_RE = re.compile(r"^([a-z][a-z0-9]*)+(-[a-z0-9]+)*\-ext$")
TS = "2026-03-02T08:14:55.213Z"
DEFINITION = "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba"


def _bundle(*objects) -> str:
    return json.dumps({"type": "bundle", "id": "bundle--fe796f44-3538-4570-8f21-8b9083c91552",
                       "objects": list(objects)})


def _malware(extensions) -> dict:
    return {"type": "malware", "spec_version": "2.1", "id": "malware--075f056c-2977-44fe-bbac-7c1fcc514e18",
            "created": TS, "modified": TS, "name": "WellMess", "is_family": True, "extensions": extensions}


def _observed(extensions) -> dict:
    return {"type": "observed-data", "spec_version": "2.1",
            "id": "observed-data--b67d30ff-02ac-498a-92f9-32f845f448cf", "created": TS, "modified": TS,
            "first_observed": TS, "last_observed": TS, "number_observed": 1,
            "objects": {"0": {"type": "file", "spec_version": "2.1",
                              "id": "file--5a27d487-c542-5f97-a131-a8866b477b46", "name": "a",
                              "extensions": extensions}}}


def test_the_pattern_accepts_exactly_the_keys_the_schema_pattern_accepts():
    rng = random.Random(975)
    alphabet = "ab0-xteE\n_"
    keys = ["", "-ext", "a-ext", "a-ext\n", "ab-cd-ext", "a--ext", "0a-ext", "A-ext", "a-ext-", "aext"]
    keys += ["".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12))) for _ in range(20_000)]
    for key in keys:
        assert bool(s5._EXTENSION_NAME_RE.search(key)) == bool(SCHEMA_EXT_RE.search(key)), repr(key)


@pytest.mark.parametrize("build", [_malware, _observed], ids=["object", "observed-data object"])
def test_a_long_key_is_refused_at_once(build):
    hostile = "c" * 5_000 + DEFINITION
    started = time.perf_counter()
    result = validate_bundle(_bundle(build({hostile: {"extension_type": "property-extension"}})), quiet=True)
    assert time.perf_counter() - started < 2.0
    assert result.status == INVALID
    assert "is not an extension name" in result.errors[0]
    assert len(result.errors[0]) < 300


@pytest.mark.parametrize("key", ["my-thing-ext", DEFINITION])
def test_a_key_the_schema_accepts_goes_on_to_the_schema(key):
    assert s5._refused_extension_key(_bundle(_malware({key: {"extension_type": "property-extension"}}))) is None


def test_a_short_bad_key_is_refused_by_the_schema_too():
    # The early verdict is the schema's own: without the pre-check, the schema refuses it.
    from stix2validator import ValidationOptions, validate_string

    results = validate_string(_bundle(_malware({"foo": {"a": 1}})), options=ValidationOptions(version="2.1"))
    assert not results.is_valid
    assert validate_bundle(_bundle(_malware({"foo": {"a": 1}})), quiet=True).status == INVALID


@pytest.mark.parametrize("text", ["", "[", "[]", '{"objects": {}}', '{"objects": [1, null, {"extensions": 3}]}'])
def test_input_the_pre_check_cannot_read_is_left_to_the_validator(text):
    assert s5._refused_extension_key(text) is None
