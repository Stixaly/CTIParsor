"""scripts/browser_e2e_db.py (#1599): the name of the database the helper drops is
one `create` made, so a URL cannot carry SQL into DROP DATABASE."""
from __future__ import annotations

import pytest

from scripts import browser_e2e_db as e2e


def test_a_name_create_made_is_accepted():
    url = f"postgresql://u:p@127.0.0.1:5433/{e2e.PREFIX}0123456789"

    assert e2e.database(url) == f"{e2e.PREFIX}0123456789"


@pytest.mark.parametrize("name", [
    'ctiparsor_e2e_x"; DROP DATABASE ctiparsor; --',
    "ctiparsor_e2e_0123456789_extra",
    "ctiparsor_e2e_ABCDEF0123",
    "ctiparsor_e2e_",
])
def test_a_name_that_is_not_one_create_made_is_refused(name):
    url = "postgresql://u:p@127.0.0.1:5433/" + name.replace('"', "%22").replace(" ", "%20")

    with pytest.raises(e2e.Unusable):
        e2e.database(url)
