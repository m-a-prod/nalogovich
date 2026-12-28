import asyncio
import hashlib
import ssl
from unittest.mock import patch

import aiohttp
import pytest

from nalogovich.lknpd import NpdClient


async def session_context(client):
    with patch("aiohttp.TCPConnector", wraps=aiohttp.TCPConnector) as connector:
        async with client:
            session = await client.get_session()
            assert session is client.session
            context = connector.call_args.kwargs["ssl"]
        assert session.closed
    return context


@pytest.mark.parametrize("restored", [False, True])
def test_session_uses_verified_chain(restored):
    client = NpdClient.from_token("access") if restored else NpdClient()
    context = asyncio.run(session_context(client))

    assert context.check_hostname
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert not context.verify_flags & getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)

    # SHA-256 DER сертификата GlobalSign GCC R46 DV TLS CA 2025.
    issuer = "b59410f367b986e98e53a9789a6580553a74be515211d9f6ecb6e8a11e83aeaa"
    fingerprints = {
        hashlib.sha256(cert).hexdigest()
        for cert in context.get_ca_certs(binary_form=True)
    }
    assert issuer in fingerprints


def test_invalid_ca_file_fails_before_sending_credentials(tmp_path):
    ca_file = tmp_path / "invalid.pem"
    ca_file.write_text("invalid", encoding="ascii")
    client = NpdClient.from_token("access", ca_file=ca_file)
    with pytest.raises(ssl.SSLError):
        asyncio.run(client.get_session())
    assert client.session is None
