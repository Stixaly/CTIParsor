"""Regression tests for negative attachment sizes in omit_attachments (#1528).

Strings made of padding characters or shorter than a full base64 quantum could
produce a negative ``x_ctiparsor_size_bytes`` when subtracting trailing ``=``
counts from ``len(value) * 3 // 4``.  Counting after ``rstrip("=")`` gives the
exact byte length for valid base64 and is never negative.
"""
from __future__ import annotations

import base64
import random

import pytest

from pipeline.bundle_export import PROP_SIZE_BYTES, omit_attachments


@pytest.mark.parametrize(
    ("encoded", "expected"),
    [
        ("=", 0),
        ("==", 0),
        ("===", 0),
        ("====", 0),
        (" = \n = ", 0),
        ("", 0),
        ("A", 0),
        ("AB", 1),
        ("A=", 0),
        ("QQ==", 1),
        ("QWE=", 2),
        ("QUJD", 3),
    ],
)
def test_omit_attachments_edge_strings_for_artifact_and_report(
    encoded: str, expected: int
) -> None:
    doc = {
        "type": "bundle",
        "objects": [
            {"type": "artifact", "id": "artifact--1", "payload_bin": encoded},
            {
                "type": "report",
                "id": "report--1",
                "x_opencti_files": [{"name": "sample.bin", "data": encoded}],
            },
        ],
    }

    result = omit_attachments(doc)

    artifact = result["objects"][0]
    assert "payload_bin" not in artifact
    assert artifact[PROP_SIZE_BYTES] == expected
    assert artifact[PROP_SIZE_BYTES] >= 0

    file_entry = result["objects"][1]["x_opencti_files"][0]
    assert "data" not in file_entry
    assert file_entry[PROP_SIZE_BYTES] == expected
    assert file_entry[PROP_SIZE_BYTES] >= 0


@pytest.mark.parametrize("size", [0, 1, 2, 3, 57, 58, 59, 60, 100, 101, 102, 256, 1024, 1025, 1026])
def test_omit_attachments_matches_decoded_length_for_valid_and_wrapped_base64(
    size: int,
) -> None:
    raw = bytes((i * 37 + size) % 256 for i in range(size))
    single_line = base64.b64encode(raw).decode("ascii")
    wrapped = base64.encodebytes(raw).decode("ascii")

    assert len(base64.b64decode(single_line)) == size
    assert len(base64.b64decode(wrapped)) == size

    for encoded in (single_line, wrapped):
        doc = {
            "type": "bundle",
            "objects": [
                {"type": "artifact", "id": "artifact--1", "payload_bin": encoded},
                {
                    "type": "report",
                    "id": "report--1",
                    "x_opencti_files": [{"name": "payload.bin", "data": encoded}],
                },
            ],
        }
        result = omit_attachments(doc)
        assert result["objects"][0][PROP_SIZE_BYTES] == len(base64.b64decode(encoded))
        assert result["objects"][1]["x_opencti_files"][0][PROP_SIZE_BYTES] == len(
            base64.b64decode(encoded)
        )


@pytest.mark.parametrize("value", [None, 0, 42, 3.14, True, ["QUJD"], {"a": 1}])
def test_omit_attachments_leaves_non_string_values_untouched(value: object) -> None:
    doc = {
        "type": "bundle",
        "objects": [
            {"type": "artifact", "id": "artifact--1", "payload_bin": value},
            {
                "type": "report",
                "id": "report--1",
                "x_opencti_files": [{"name": "sample.bin", "data": value}],
            },
        ],
    }

    result = omit_attachments(doc)

    artifact = result["objects"][0]
    assert artifact["payload_bin"] == value
    assert PROP_SIZE_BYTES not in artifact

    file_entry = result["objects"][1]["x_opencti_files"][0]
    assert file_entry["data"] == value
    assert PROP_SIZE_BYTES not in file_entry


def test_omit_attachments_never_produces_negative_size_on_edge_strings() -> None:
    rng = random.Random(1528)
    alphabet = ("=", "A", "B", "Q", " ", "\n", "\r", "\t")
    candidates = [
        "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
        for _ in range(200)
    ]
    candidates.extend(["=" * n for n in range(1, 10)])
    candidates.extend(["A" + "=" * n for n in range(1, 10)])
    candidates.extend(["=" * n + "A" + "=" * m for n in range(1, 5) for m in range(1, 5)])

    for encoded in candidates:
        doc = {
            "type": "bundle",
            "objects": [
                {"type": "artifact", "id": "artifact--1", "payload_bin": encoded},
                {
                    "type": "report",
                    "id": "report--1",
                    "x_opencti_files": [{"name": "fuzz.bin", "data": encoded}],
                },
            ],
        }
        result = omit_attachments(doc)
        assert result["objects"][0][PROP_SIZE_BYTES] >= 0
        assert result["objects"][1]["x_opencti_files"][0][PROP_SIZE_BYTES] >= 0
