"""Offline tests for HTTPS availability and HTTP-to-HTTPS redirect detection."""

from __future__ import annotations

from scanner import https_checker
from scanner.url_validator import SafeRequestError


class FakeResponse:
    def __init__(self, status_code=200, headers=None, final_url="https://example.com/"):
        self.status_code = status_code
        self.headers = headers or []
        self.final_url = final_url

    def header(self, name, default=None):
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return default


def test_http_redirects_to_https(monkeypatch):
    def fake_request(url, **kwargs):
        if url.startswith("https://"):
            return FakeResponse(200, final_url="https://example.com/")
        return FakeResponse(
            301,
            headers=[("Location", "https://example.com/")],
            final_url="http://example.com/",
        )

    monkeypatch.setattr(https_checker, "safe_request", fake_request)
    monkeypatch.setattr(https_checker, "validate_public_url", lambda value: value)

    result = https_checker.check_https("https://example.com")
    assert result["https_enabled"] is True
    assert result["http_to_https_redirect"] is True
    assert result["http_accessible"] is True
    assert result["status"] == "Passed"
    assert all(finding["status"] == "Passed" for finding in result["findings"])


def test_http_does_not_redirect_to_https(monkeypatch):
    def fake_request(url, **kwargs):
        if url.startswith("https://"):
            return FakeResponse(200, final_url="https://example.com/")
        return FakeResponse(200, final_url="http://example.com/")

    monkeypatch.setattr(https_checker, "safe_request", fake_request)

    result = https_checker.check_https("https://example.com")
    assert result["https_enabled"] is True
    assert result["http_to_https_redirect"] is False
    redirect_finding = result["findings"][1]
    assert redirect_finding["status"] == "Failed"
    assert result["status"] == "Warning"


def test_https_is_reachable_when_http_times_out(monkeypatch):
    def fake_request(url, **kwargs):
        if url.startswith("https://"):
            return FakeResponse(200, final_url="https://example.com/")
        raise SafeRequestError("timed out", kind="timeout")

    monkeypatch.setattr(https_checker, "safe_request", fake_request)

    result = https_checker.check_https("https://example.com")
    assert result["https_enabled"] is True
    assert result["http_accessible"] is False
    assert result["http_to_https_redirect"] is False
    assert result["findings"][1]["status"] == "Not Assessed"


def test_https_connection_failure(monkeypatch):
    def fake_request(url, **kwargs):
        if url.startswith("https://"):
            raise SafeRequestError("certificate failed", kind="tls")
        return FakeResponse(200, final_url="http://example.com/")

    monkeypatch.setattr(https_checker, "safe_request", fake_request)

    result = https_checker.check_https("https://example.com")
    assert result["https_enabled"] is False
    assert result["http_accessible"] is True
    assert result["status"] == "Failed"
    assert result["findings"][0]["status"] == "Failed"


def test_https_redirected_to_http_is_failed(monkeypatch):
    def fake_request(url, **kwargs):
        if url.startswith("https://"):
            return FakeResponse(200, final_url="http://example.com/")
        return FakeResponse(200, final_url="http://example.com/")

    monkeypatch.setattr(https_checker, "safe_request", fake_request)

    result = https_checker.check_https("https://example.com")
    assert result["https_reachable"] is True
    assert result["https_enabled"] is False
    assert result["status"] == "Failed"
    assert result["findings"][0]["status"] == "Failed"
    assert "plain HTTP" in result["findings"][0]["description"]


def test_request_timeout_marks_checks_not_assessed(monkeypatch):
    def fake_request(url, **kwargs):
        raise SafeRequestError("timed out", kind="timeout")

    monkeypatch.setattr(https_checker, "safe_request", fake_request)

    result = https_checker.check_https("https://example.com")
    assert result["https_enabled"] is False
    assert result["http_accessible"] is False
    assert result["status"] == "Not Assessed"
    assert result["findings"][0]["status"] == "Not Assessed"
    assert result["findings"][1]["status"] == "Not Assessed"
