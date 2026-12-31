"""HTTPS availability and HTTP-to-HTTPS redirect checking."""

from __future__ import annotations

from urllib.parse import urljoin, urlsplit

from .url_validator import (
    REDIRECT_STATUSES,
    SafeRequestError,
    URLValidationError,
    normalize_url,
    origin_for_scheme,
    safe_request,
    validate_public_url,
)

MAX_HTTP_REDIRECTS = 5


def _error_reason(kind: str | None) -> str:
    if kind == "tls":
        return "the TLS certificate could not be verified"
    if kind == "timeout":
        return "the request timed out"
    if kind == "connection":
        return "the connection failed"
    if kind == "redirect":
        return "the redirect chain was too long"
    return "the server did not return a usable HTTP response"


def check_https(url: str) -> dict:
    """Check whether a site supports HTTPS and redirects HTTP to it.

    Returns a structured dictionary with the fields ``https_enabled``,
    ``http_to_https_redirect``, ``http_accessible``, ``details``, ``status``
    and ``findings``.
    """
    normalized = normalize_url(url)
    parts = urlsplit(normalized)
    host = parts.hostname
    if not host:
        raise URLValidationError("The URL must include a valid hostname.")

    https_url = origin_for_scheme(normalized, "https")
    http_url = origin_for_scheme(normalized, "http")

    https_reachable = False
    https_enabled = False
    https_final_url = None
    https_error = None
    https_status_code = None
    try:
        https_response = safe_request(https_url, read_body=False)
        https_reachable = True
        https_final_url = https_response.final_url
        https_status_code = https_response.status_code
        # A site can accept a TLS connection and still redirect the request
        # back to plain HTTP. That is not a working HTTPS deployment.
        https_enabled = urlsplit(https_final_url).scheme == "https"
        if not https_enabled:
            https_error = "downgrade"
    except URLValidationError:
        https_error = "blocked"
    except SafeRequestError as exc:
        https_error = exc.kind

    http_accessible = False
    http_to_https = False
    http_invalid_redirect = False
    http_error = None
    http_final_url = None
    http_status_code = None
    try:
        current_url = http_url
        response = safe_request(current_url, read_body=False, follow_redirects=False)
        http_accessible = True
        http_final_url = current_url
        http_status_code = response.status_code

        hops = 0
        while response.status_code in REDIRECT_STATUSES:
            location = response.header("Location")
            if not location:
                http_error = "redirect_without_location"
                break
            if hops >= MAX_HTTP_REDIRECTS:
                http_error = "too_many_redirects"
                http_invalid_redirect = True
                break

            try:
                next_url = validate_public_url(urljoin(current_url, location.strip()))
            except URLValidationError:
                http_invalid_redirect = True
                http_error = "blocked_redirect"
                break

            if urlsplit(next_url).scheme == "https":
                # Validate the HTTPS target before declaring the redirect good.
                http_to_https = True
                http_final_url = next_url
                break

            current_url = next_url
            hops += 1
            response = safe_request(current_url, read_body=False, follow_redirects=False)
            http_final_url = current_url
    except URLValidationError:
        http_error = "blocked"
    except SafeRequestError as exc:
        http_error = exc.kind

    if https_reachable and not https_enabled:
        https_status = "Failed"
        https_description = (
            "The website accepted an HTTPS connection but redirected the request "
            "back to plain HTTP, so traffic is not protected end to end."
        )
        https_recommendation = (
            "Stop redirecting HTTPS visitors to HTTP and serve the entire website "
            "over HTTPS."
        )
    elif not https_enabled and http_accessible:
        https_status = "Failed"
        https_description = (
            "The website is reachable over HTTP, but HTTPS could not be established."
        )
        https_recommendation = (
            "Install a valid TLS certificate and serve the entire website over HTTPS."
        )
    elif https_enabled:
        https_status = "Passed"
        https_description = "The website is reachable over HTTPS."
        https_recommendation = "Keep HTTPS enabled and renew certificates before expiry."
    else:
        https_status = "Not Assessed"
        https_description = (
            "HTTPS availability could not be confirmed because "
            f"{_error_reason(https_error)}."
        )
        https_recommendation = (
            "Confirm that the website is online, then verify its HTTPS configuration."
        )

    https_finding = {
        "module_name": "HTTPS Checker",
        "check_name": "HTTPS availability",
        "status": https_status,
        "severity": "High" if https_status == "Failed" else "Info",
        "description": https_description,
        "recommendation": https_recommendation,
    }

    if not http_accessible:
        redirect_status = "Not Assessed"
        redirect_description = (
            "The HTTP version of the website could not be reached, so its redirect "
            "behaviour could not be assessed."
        )
        redirect_recommendation = (
            "Verify manually that HTTP requests are redirected to HTTPS."
        )
        redirect_severity = "Info"
    elif http_invalid_redirect:
        redirect_status = "Warning"
        redirect_description = (
            "The website sends an HTTP redirect, but the destination was invalid, "
            "used a blocked address, or exceeded the redirect limit."
        )
        redirect_recommendation = (
            "Redirect HTTP requests to a publicly hosted HTTPS URL and avoid long "
            "redirect chains."
        )
        redirect_severity = "Medium"
    elif http_to_https:
        redirect_status = "Passed"
        redirect_description = "The website redirects HTTP traffic to HTTPS."
        redirect_recommendation = "Keep the HTTP-to-HTTPS redirect in place."
        redirect_severity = "Info"
    else:
        redirect_status = "Failed"
        redirect_description = (
            "The website is accessible over HTTP without redirecting visitors to HTTPS."
        )
        redirect_recommendation = (
            "Redirect all HTTP requests to the equivalent HTTPS URL, preferably with "
            "a permanent 301 redirect after testing."
        )
        redirect_severity = "Medium"

    redirect_finding = {
        "module_name": "HTTPS Checker",
        "check_name": "HTTP to HTTPS redirect",
        "status": redirect_status,
        "severity": redirect_severity,
        "description": redirect_description,
        "recommendation": redirect_recommendation,
    }

    findings = [https_finding, redirect_finding]

    if https_status == "Passed" and redirect_status == "Passed":
        module_status = "Passed"
    elif https_status == "Failed":
        module_status = "Failed"
    elif https_status == "Not Assessed" and redirect_status == "Not Assessed":
        module_status = "Not Assessed"
    else:
        module_status = "Warning"

    if https_enabled and redirect_status == "Passed":
        details = "Website supports HTTPS and redirects HTTP traffic to HTTPS."
    elif https_enabled:
        details = "Website supports HTTPS, but the HTTP-to-HTTPS redirect was not confirmed."
    elif https_reachable:
        details = "The website accepted HTTPS but redirected the request to plain HTTP."
    elif http_accessible:
        details = "Website is reachable over HTTP but not over HTTPS."
    else:
        details = "HTTPS and HTTP availability could not be confirmed."

    return {
        "https_reachable": https_reachable,
        "https_enabled": https_enabled,
        "http_to_https_redirect": http_to_https,
        "http_accessible": http_accessible,
        "details": details,
        "status": module_status,
        "findings": findings,
        "https_final_url": https_final_url,
        "http_final_url": http_final_url,
        "http_error": http_error,
        "https_error": https_error,
        "http_status": https_status_code,
        "http_probe_status": http_status_code,
    }
