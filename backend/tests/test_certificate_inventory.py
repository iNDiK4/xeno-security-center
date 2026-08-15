from app.services.certificate_inventory import parse_httpx_certificate

def test_httpx_certificate_normalization():
    raw='{"url":"https://example.test:8443","tls":{"subject_dn":"CN=example.test","issuer_dn":"CN=CA","serial":"01","not_after":"2026-09-01T00:00:00Z","fingerprint_hash":{"sha256":"abc123"}}}'
    cert=parse_httpx_certificate(raw)
    assert cert["port"]==8443
    assert cert["host"]=="example.test"
    assert cert["fingerprint"]=="abc123"
    assert cert["subject"]=="CN=example.test"
    assert cert["not_after"].tzinfo is None

def test_non_tls_httpx_observation_is_ignored():
    assert parse_httpx_certificate('{"url":"http://example.test"}') is None
