"""Offline unit tests for URL validation, SSRF protection, redirects, and IP pinning."""

from __future__ import annotations

import socket

import pytest

from scanner import url_validator
from scanner.url_validator import (
    BlockedDestinationError,
    RedirectLimitError,
    SafeResponse,
    URLValidationError,
    _PinnedHTTPAdapter,
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
    normalize_url,
    resolve_public_host,
    safe_request,
    validate_public_url,
)


def addrinfo(*addresses: str):
    results = []
    for address in addresses:
        if ":" in address:
            family = socket.AF_INET6
            sockaddr = (address, 443, 0, 0)
        else:
            family = socket.AF_INET
            sockaddr = (address, 443)
        results.append((family, socket.SOCK_STREAM, 6, "", sockaddr))
    return results


def test_valid_https_url(monkeypatch):
    monkeypatch.setattr(
        url_validator.socket,
        "getaddrinfo",
        lambda *args, **kwargs: addrinfo("93.184.216.34"),
    )
    assert validate_public_url("https://example.com") == "https://example.com/"


def test_valid_http_url(monkeypatch):
    monkeypatch.setattr(
        url_validator.socket,
        "getaddrinfo",
        lambda *args, **kwargs: addrinfo("93.184.216.34"),
    )
    assert validate_public_url("http://example.com/path?q=1") == "http://example.com/path?q=1"


def test_url_without_scheme_gets_https(monkeypatch):
    monkeypatch.setattr(
        url_validator.socket,
        "getaddrinfo",
        lambda *args, **kwargs: addrinfo("93.184.216.34"),
    )
    assert validate_public_url("example.com") == "https://example.com/"


def test_invalid_url_rejected_without_network():
    with pytest.raises(URLValidationError):
        validate_public_url("not-a-url")
    with pytest.raises(URLValidationError):
        validate_public_url("file:///etc/passwd")
    with pytest.raises(URLValidationError):
        validate_public_url("")
    with pytest.raises(URLValidationError):
        validate_public_url("https://user:password@example.com")


def test_private_ipv4_rejected():
    with pytest.raises(BlockedDestinationError):
        validate_public_url("http://10.10.10.10/")


def test_loopback_rejected():
    with pytest.raises(BlockedDestinationError):
        validate_public_url("http://127.0.0.1/")


def test_cloud_metadata_address_rejected():
    with pytest.raises(BlockedDestinationError):
        validate_public_url("http://169.254.169.254/latest/meta-data/")


def test_ipv6_private_address_rejected():
    with pytest.raises(BlockedDestinationError):
        validate_public_url("http://[fd00::1]/")


def test_redirect_to_private_ip_rejected(monkeypatch):
    monkeypatch.setattr(
        url_validator.socket,
        "getaddrinfo",
        lambda *args, **kwargs: addrinfo("93.184.216.34"),
    )
    calls = []

    def fake_request(url, pinned_ip, **kwargs):
        calls.append((url, pinned_ip))
        return SafeResponse(
            url=url,
            final_url=url,
            status_code=302,
            headers=[("Location", "http://127.0.0.1/")],
        )

    monkeypatch.setattr(url_validator, "_request_once", fake_request)
    with pytest.raises(BlockedDestinationError):
        safe_request("https://example.com/", read_body=False)
    assert len(calls) == 1  # the blocked destination was never contacted


def test_redirect_limit_enforced(monkeypatch):
    monkeypatch.setattr(
        url_validator,
        "resolve_public_host",
        lambda host, port: ["93.184.216.34"],
    )
    calls = []

    def fake_request(url, pinned_ip, **kwargs):
        calls.append(url)
        return SafeResponse(
            url=url,
            final_url=url,
            status_code=302,
            headers=[("Location", "https://example.com/loop")],
        )

    monkeypatch.setattr(url_validator, "_request_once", fake_request)
    with pytest.raises(RedirectLimitError):
        safe_request("https://example.com/", max_redirects=5, read_body=False)
    assert len(calls) == 6  # five follows, then the sixth redirect is rejected


def test_dns_resolution_failure(monkeypatch):
    def fail(*args, **kwargs):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(url_validator.socket, "getaddrinfo", fail)
    with pytest.raises(URLValidationError):
        validate_public_url("https://does-not-exist.example/")


def test_multiple_dns_results_with_one_private_address_are_rejected(monkeypatch):
    monkeypatch.setattr(
        url_validator.socket,
        "getaddrinfo",
        lambda *args, **kwargs: addrinfo("93.184.216.34", "10.0.0.7"),
    )
    with pytest.raises(BlockedDestinationError):
        resolve_public_host("example.com", 443)


def test_dns_rebinding_connection_uses_validated_ip(monkeypatch):
    calls = {}
    fake_socket = object()

    def fake_create(pinned_ip, port, timeout):
        calls["pinned_ip"] = pinned_ip
        calls["port"] = port
        calls["timeout"] = timeout
        return fake_socket

    monkeypatch.setattr(url_validator, "_create_pinned_socket", fake_create)

    http_connection = _PinnedHTTPConnection("example.com", 80, timeout=10)
    http_connection.pinned_ip = "93.184.216.34"
    assert http_connection._new_conn() is fake_socket
    assert calls["pinned_ip"] == "93.184.216.34"
    assert calls["port"] == 80
    assert http_connection.host == "example.com"

    tls_connection = _PinnedHTTPSConnection("example.com", 443, timeout=10)
    tls_connection.pinned_ip = "93.184.216.35"
    assert tls_connection._new_conn() is fake_socket
    assert calls["pinned_ip"] == "93.184.216.35"
    assert calls["port"] == 443
    # urllib3 uses host (not the IP) for SNI and certificate verification.
    assert tls_connection.host == "example.com"


def test_pinned_pool_receives_validated_ip_without_network():
    adapter = _PinnedHTTPAdapter("93.184.216.34", max_retries=0)
    pool = adapter.poolmanager.connection_from_host("example.com", 443, "https")
    assert pool.pinned_ip == "93.184.216.34"
    connection = pool._new_conn()
    assert connection.pinned_ip == "93.184.216.34"
    assert connection.host == "example.com"


def test_ports_are_restricted():
    with pytest.raises(URLValidationError):
        normalize_url("https://example.com:8443/")


def test_scheme_relative_and_fragment_normalisation(monkeypatch):
    monkeypatch.setattr(
        url_validator.socket,
        "getaddrinfo",
        lambda *args, **kwargs: addrinfo("93.184.216.34"),
    )
    assert validate_public_url("//example.com/path#fragment") == "https://example.com/path"
