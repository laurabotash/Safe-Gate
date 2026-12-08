import os
import stat

import pytest

from safegate_control.pki.ca import CA_NAME, create_ca, info


def test_create_ca_files(tmp_path):
    create_ca(tmp_path)
    for name in ("mitmproxy-ca.pem", "mitmproxy-ca-cert.pem", "mitmproxy-ca-cert.cer", "safegate-root-ca.crt"):
        assert (tmp_path / name).exists()
    assert stat.S_IMODE(os.stat(tmp_path / "mitmproxy-ca.pem").st_mode) == 0o600
    assert CA_NAME in info(tmp_path)
    with pytest.raises(FileExistsError):
        create_ca(tmp_path)


def test_mitmproxy_signs_with_safegate_ca(tmp_path):
    certs = pytest.importorskip("mitmproxy.certs")
    create_ca(tmp_path)
    store = certs.CertStore.from_store(tmp_path, "mitmproxy", 2048)
    entry = store.get_cert("chatgpt.com", [])
    issuer = dict(entry.cert.issuer)
    assert issuer.get("CN") == CA_NAME
