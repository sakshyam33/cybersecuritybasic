"""Offline tests for TLS certificate inspection.

The network and TLS handshake are mocked; the tests exercise the parsing,
status mapping, and reporting logic without contacting the internet.
"""

from __future__ import annotations

import ssl
from datetime import datetime, timedelta, timezone

from scanner import ssl_checker


def cert_time(value: datetime) -> str:
    return value.strftime("%b %d %H:%M:%S %Y GMT")


def test_valid_certificate(monkeypatch):
    now = datetime.now(timezone.utc)
    certificate = {
        "issuer": ((("organizationName", "Test Certificate Authority"),),),
        "notBefore": cert_time(now - timedelta(days=30)),
        "notAfter": cert_time(now + timedelta(days=90)),
    }
    monkeypatch.setattr(ssl_checker, "resolve_public_host", lambda host, port: ["93.184.216.34"])
    monkeypatch.setattr(ssl_checker, "_get_certificate", lambda *args, **kwargs: certificate)

    result = ssl_checker.check_ssl("https://example.com")
    assert result["valid"] is True
    assert result["issuer"] == "Test Certificate Authority"
    assert result["not_before"] is not None
    assert result["not_after"] is not None
    assert result["days_to_expiry"] >= 88
    assert result["hostname_match"] is True
    assert result["status"] == "Passed"


def test_expired_certificate(monkeypatch):
    monkeypatch.setattr(ssl_checker, "resolve_public_host", lambda host, port: ["93.184.216.34"])

    def fail(*args, **kwargs):
        raise ssl.SSLCertVerificationError(1, "certificate has expired")

    monkeypatch.setattr(ssl_checker, "_get_certificate", fail)
    result = ssl_checker.check_ssl("https://example.com")
    assert result["valid"] is False
    assert result["status"] == "Failed"
    assert "expired" in result["error_message"].lower()
    assert result["findings"][0]["status"] == "Failed"


def test_self_signed_certificate(monkeypatch):
    monkeypatch.setattr(ssl_checker, "resolve_public_host", lambda host, port: ["93.184.216.34"])

    def fail(*args, **kwargs):
        raise ssl.SSLCertVerificationError(1, "self-signed certificate")

    monkeypatch.setattr(ssl_checker, "_get_certificate", fail)
    result = ssl_checker.check_ssl("https://example.com")
    assert result["valid"] is False
    assert result["status"] == "Failed"
    assert "self-signed" in result["error_message"].lower()


def test_hostname_mismatch(monkeypatch):
    monkeypatch.setattr(ssl_checker, "resolve_public_host", lambda host, port: ["93.184.216.34"])

    def fail(*args, **kwargs):
        raise ssl.SSLCertVerificationError(
            1, "Hostname mismatch, certificate is not valid for 'example.com'"
        )

    monkeypatch.setattr(ssl_checker, "_get_certificate", fail)
    result = ssl_checker.check_ssl("https://example.com")
    assert result["valid"] is False
    assert result["hostname_match"] is False
    assert result["status"] == "Failed"
    assert result["findings"][1]["status"] == "Failed"


def test_connection_failure_is_not_assessed(monkeypatch):
    monkeypatch.setattr(ssl_checker, "resolve_public_host", lambda host, port: ["93.184.216.34"])

    def fail(*args, **kwargs):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(ssl_checker, "_get_certificate", fail)
    result = ssl_checker.check_ssl("https://example.com")
    assert result["valid"] is None
    assert result["status"] == "Not Assessed"
    assert result["error_message"]
    assert all(finding["status"] == "Not Assessed" for finding in result["findings"])
