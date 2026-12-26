"""Which CVE years can exist (#1661).

The first CVE list is of 1999, and a number is reserved at most for the year to come:
"CVE-0000-1234" and "CVE-9999-9999" are placeholders, not vulnerabilities.
"""
from __future__ import annotations

from datetime import UTC, datetime

FIRST_YEAR = 1999


def possible_year(cve_id: str) -> bool:
    """Can the year of `cve_id`, written "CVE-<4 digits>-…", be the year of a CVE?"""
    return FIRST_YEAR <= int(cve_id[4:8]) <= datetime.now(UTC).year + 1
