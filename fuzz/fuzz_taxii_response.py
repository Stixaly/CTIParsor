"""Fuzz the TAXII 2.1 response parsers (discovery, collections, status, ADR-0137).

Every response from a remote TAXII server is untrusted bytes: the parsers must
return structured objects or raise TaxiiResponseError, never crash or hang.

    python fuzz/fuzz_taxii_response.py -max_total_time=60 -timeout=10 <corpus dir>
"""
import sys

import _harness  # noqa: F401  (path, quiet logs, no heavy models)
import atheris

with atheris.instrument_imports():
    from api.taxii_client import (
        TaxiiResponseError,
        parse_taxii_collections,
        parse_taxii_discovery,
        parse_taxii_status,
    )


def TestOneInput(data: bytes) -> None:
    for parser in (parse_taxii_discovery, parse_taxii_collections, parse_taxii_status):
        try:
            parser(data)
        except TaxiiResponseError:
            pass


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
