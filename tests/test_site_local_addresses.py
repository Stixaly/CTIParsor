"""An IPv6 site-local address (fec0::/10) is internal for every outbound check."""
import pytest

from api import opencti_client
from pipeline import web_capture


@pytest.mark.parametrize("check", [web_capture._ip_is_public, opencti_client._ip_is_public])
def test_a_site_local_address_is_not_public(check):
    assert not check("fec0::1") and not check("feff::1")
    assert check("2606:4700:4700::1111") and check("1.1.1.1")
