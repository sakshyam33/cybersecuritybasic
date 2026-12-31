"""Offline tests for HTTP security header analysis."""

from __future__ import annotations

from unittest.mock import patch

from scanner import header_checker
from scanner.url_validator import SafeRequestError

GOOD_HEADERS = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; object-src 'none'"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=()"),
]


def test_all_six_headers_present_and_reasonable():
    result = header_checker.analyze_headers(GOOD_HEADERS, is_https=True)
    assert result["status"] == "Passed"
    assert all(status == "Passed" for status in result["checks"].values())
    assert len(result["findings"]) == 6


def test_all_six_headers_missing():
    result = header_checker.analyze_headers([], is_https=True)
    checks = result["checks"]
    assert checks["Strict-Transport-Security"] == "Failed"
    assert checks["Content-Security-Policy"] == "Failed"
    assert checks["X-Frame-Options"] == "Failed"
    assert checks["X-Content-Type-Options"] == "Failed"
    assert checks["Referrer-Policy"] == "Failed"
    assert checks["Permissions-Policy"] == "Warning"
    assert result["status"] == "Failed"


def test_some_headers_missing():
    headers = [
        ("Strict-Transport-Security", "max-age=31536000"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
    ]
    result = header_checker.analyze_headers(headers, is_https=True)
    assert result["checks"]["Strict-Transport-Security"] == "Passed"
    assert result["checks"]["Content-Security-Policy"] == "Failed"
    assert result["checks"]["X-Frame-Options"] == "Failed"
    assert result["checks"]["X-Content-Type-Options"] == "Passed"


def test_incorrect_header_configurations_are_warnings():
    headers = [
        ("Strict-Transport-Security", "max-age=0"),
        ("Content-Security-Policy", "default-src 'self' 'unsafe-inline'"),
        ("X-Frame-Options", "ALLOW-FROM https://example.com"),
        ("X-Content-Type-Options", "sniff"),
        ("Referrer-Policy", "unsafe-url"),
        ("Permissions-Policy", ""),
    ]
    result = header_checker.analyze_headers(headers, is_https=True)
    assert all(status == "Warning" for status in result["checks"].values())
    assert result["status"] == "Warning"


def test_hsts_not_assessed_on_http():
    result = header_checker.analyze_headers(GOOD_HEADERS, is_https=False)
    assert result["checks"]["Strict-Transport-Security"] == "Not Assessed"
    assert result["checks"]["Content-Security-Policy"] == "Passed"


def test_response_unavailable_marks_all_not_assessed(monkeypatch):
    def fail(url, **kwargs):
        raise SafeRequestError("connection failed", kind="connection")

    monkeypatch.setattr(header_checker, "safe_request", fail)
    result = header_checker.check_headers("https://example.com")
    assert result["status"] == "Not Assessed"
    assert all(status == "Not Assessed" for status in result["checks"].values())
    assert len(result["findings"]) == 6


def test_response_unavailable_with_unittest_mock():
    """The project also demonstrates unittest.mock as required."""
    with patch.object(
        header_checker,
        "safe_request",
        side_effect=SafeRequestError("timed out", kind="timeout"),
    ):
        result = header_checker.check_headers("https://example.com")
    assert result["status"] == "Not Assessed"
    assert result["checks"]["Permissions-Policy"] == "Not Assessed"
