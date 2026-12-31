"""Offline tests for cookie attribute analysis and value redaction."""

from __future__ import annotations

import json

from scanner.cookie_checker import analyze_cookies


def test_cookie_with_all_security_attributes():
    result = analyze_cookies(
        ["session=abc123; Path=/; Secure; HttpOnly; SameSite=Strict"]
    )
    assert result["cookie_count"] == 1
    assert result["status"] == "Passed"
    assert result["secure_rate"] == 1.0
    assert result["httponly_rate"] == 1.0
    assert result["samesite_rate"] == 1.0
    assert result["findings"][0]["status"] == "Passed"


def test_cookie_missing_secure():
    result = analyze_cookies(
        ["session=abc123; Path=/; HttpOnly; SameSite=Lax"]
    )
    assert result["cookie_count"] == 1
    assert result["secure_rate"] == 0.0
    assert result["status"] == "Failed"
    assert result["findings"][0]["status"] == "Failed"


def test_cookie_missing_httponly():
    result = analyze_cookies(
        ["session=abc123; Path=/; Secure; SameSite=Lax"]
    )
    assert result["httponly_rate"] == 0.0
    assert result["status"] == "Failed"
    assert result["findings"][0]["status"] == "Failed"


def test_cookie_missing_samesite():
    result = analyze_cookies(["session=abc123; Path=/; Secure; HttpOnly"])
    assert result["samesite_rate"] == 0.0
    assert result["status"] == "Warning"
    assert result["findings"][0]["status"] == "Warning"


def test_samesite_none_requires_secure():
    result = analyze_cookies(
        ["session=abc123; Path=/; HttpOnly; SameSite=None"]
    )
    assert result["status"] == "Failed"
    assert result["findings"][0]["status"] == "Failed"


def test_multiple_cookies_aggregate_without_inflating_weight():
    result = analyze_cookies(
        [
            "good=value1; Secure; HttpOnly; SameSite=Lax",
            "weak=value2; HttpOnly; SameSite=Lax",
        ]
    )
    assert result["cookie_count"] == 2
    assert result["secure_rate"] == 0.5
    assert result["httponly_rate"] == 1.0
    assert result["samesite_rate"] == 1.0
    assert result["status"] == "Failed"
    assert len(result["findings"]) == 2


def test_no_cookies_returned():
    result = analyze_cookies([])
    assert result["cookie_count"] == 0
    assert result["status"] == "Not Assessed"
    assert result["findings"][0]["status"] == "Not Assessed"


def test_cookie_values_never_appear_in_output():
    secret_value = "SUPER_SECRET_SESSION_TOKEN_123456789"
    result = analyze_cookies(
        [f"session={secret_value}; Path=/; Secure; HttpOnly; SameSite=Strict"]
    )
    serialized = json.dumps(result)
    assert secret_value not in serialized
    assert "Set-Cookie" not in serialized
    # Only the allowed attribute summary is retained.
    assert "session" in result["findings"][0]["check_name"]


def test_invalid_samesite_value_is_a_warning():
    result = analyze_cookies(["session=abc; Secure; HttpOnly; SameSite=Bogus"])
    assert result["status"] == "Warning"
    assert result["samesite_rate"] == 0.0
