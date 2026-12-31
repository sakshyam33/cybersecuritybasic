"""TLS certificate inspection using Python's ssl and socket modules.

Certificate verification is never disabled. If the certificate is expired,
self-signed, or does not match the hostname, the TLS handshake fails and the
result is reported as Failed with a safe explanation. Certificate details are
only shown when a trusted certificate could be retrieved.
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .url_validator import URLValidationError, normalize_url, resolve_public_host

TLS_PORT = 443
DEFAULT_TIMEOUT = 10.0
EXPIRY_WARNING_DAYS = 30


def _get_certificate(host: str, pinned_ip: str, port: int = TLS_PORT, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Open a verified TLS connection to a validated IP and return the certificate.

    ``server_hostname`` is the original hostname, so SNI and hostname
    verification work correctly even though the TCP connection is pinned to a
    previously validated IP address.
    """
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    raw_socket = socket.create_connection((pinned_ip, port), timeout=timeout)
    try:
        with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
            certificate = tls_socket.getpeercert()
            return certificate or {}
    except Exception:
        raw_socket.close()
        raise


def _format_issuer(certificate: dict) -> str:
    issuer = certificate.get("issuer", ())
    values: dict[str, str] = {}
    for group in issuer:
        for key, value in group:
            values[key] = value
    for key in ("organizationName", "commonName", "organizationalUnitName"):
        if values.get(key):
            return values[key]
    return "Unknown issuer"


def _parse_certificate_time(value: str) -> datetime:
    timestamp = ssl.cert_time_to_seconds(value)
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)


def _format_datetime(value: datetime) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC")


def _certificate_error_details(error: ssl.SSLCertVerificationError) -> tuple[str, bool | None]:
    """Return a safe explanation and hostname-match value for a cert error."""
    message = (getattr(error, "verify_message", "") or str(error)).lower()
    if "expired" in message:
        return "The TLS certificate has expired.", None
    if "self-signed" in message or "self signed" in message:
        return "The TLS certificate is self-signed and is not trusted.", None
    if "hostname mismatch" in message or "not valid for" in message:
        return "The TLS certificate does not match the requested hostname.", False
    if "unable to get local issuer" in message or "unable to get issuer" in message:
        return "The TLS certificate chain could not be verified.", None
    if "certificate verify failed" in message:
        return "The TLS certificate could not be verified.", None
    return "TLS certificate verification failed.", None


def _not_assessed_result(reason: str) -> dict:
    findings = [
        {
            "module_name": "SSL/TLS Certificate",
            "check_name": "Certificate validity",
            "status": "Not Assessed",
            "severity": "Info",
            "description": reason,
            "recommendation": (
                "Confirm the site is online and serves a valid certificate on port 443."
            ),
        },
        {
            "module_name": "SSL/TLS Certificate",
            "check_name": "Certificate hostname match",
            "status": "Not Assessed",
            "severity": "Info",
            "description": "Hostname matching could not be evaluated without a TLS handshake.",
            "recommendation": "Re-run the scan when the website is reachable.",
        },
    ]
    return {
        "valid": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "days_to_expiry": None,
        "hostname_match": None,
        "error_message": reason,
        "status": "Not Assessed",
        "findings": findings,
    }


def check_ssl(url: str) -> dict:
    """Inspect the TLS certificate for the website's hostname on port 443."""
    normalized = normalize_url(url)
    parts = urlsplit(normalized)
    host = parts.hostname
    if not host:
        raise URLValidationError("The URL must include a valid hostname.")

    try:
        addresses = resolve_public_host(host, TLS_PORT)
    except URLValidationError as exc:
        return _not_assessed_result(f"The TLS certificate could not be assessed: {exc}")

    try:
        certificate = _get_certificate(host, addresses[0], TLS_PORT)
    except ssl.SSLCertVerificationError as exc:
        error_message, hostname_match = _certificate_error_details(exc)
        findings = [
            {
                "module_name": "SSL/TLS Certificate",
                "check_name": "Certificate validity",
                "status": "Failed",
                "severity": "High",
                "description": error_message,
                "recommendation": (
                    "Install a trusted, currently valid certificate that covers the "
                    "website hostname, and renew it before expiration."
                ),
            },
            {
                "module_name": "SSL/TLS Certificate",
                "check_name": "Certificate hostname match",
                "status": "Failed" if hostname_match is False else "Not Assessed",
                "severity": "High" if hostname_match is False else "Info",
                "description": (
                    "The certificate does not match the requested hostname."
                    if hostname_match is False
                    else "Hostname matching could not be confirmed because the "
                    "certificate chain failed verification."
                ),
                "recommendation": (
                    "Use a certificate whose Subject Alternative Name includes the "
                    "exact website hostname."
                    if hostname_match is False
                    else "Re-issue the certificate with the correct hostname."
                ),
            },
        ]
        return {
            "valid": False,
            "issuer": None,
            "not_before": None,
            "not_after": None,
            "days_to_expiry": None,
            "hostname_match": hostname_match,
            "error_message": error_message,
            "status": "Failed",
            "findings": findings,
        }
    except (socket.timeout, TimeoutError):
        return _not_assessed_result(
            "The TLS connection timed out, so the certificate could not be assessed."
        )
    except (ssl.SSLError, OSError):
        return _not_assessed_result(
            "A verified TLS connection could not be established, so the certificate "
            "could not be assessed."
        )

    try:
        not_before = _parse_certificate_time(certificate["notBefore"])
        not_after = _parse_certificate_time(certificate["notAfter"])
    except (KeyError, ValueError):
        return _not_assessed_result(
            "The certificate was retrieved but its validity dates could not be parsed."
        )

    now = datetime.now(timezone.utc)
    seconds_to_expiry = (not_after - now).total_seconds()
    days_to_expiry = int(seconds_to_expiry // 86400)
    issuer = _format_issuer(certificate)
    valid = seconds_to_expiry > 0
    expiring_soon = valid and days_to_expiry <= EXPIRY_WARNING_DAYS

    if not valid:
        status = "Failed"
        valid_description = "The TLS certificate is expired."
        recommendation = "Replace the certificate immediately with a valid one."
    elif expiring_soon:
        status = "Warning"
        valid_description = (
            f"The TLS certificate is valid but expires in {days_to_expiry} day(s)."
        )
        recommendation = (
            "Renew the certificate before it expires and automate renewal where possible."
        )
    else:
        status = "Passed"
        valid_description = (
            f"The TLS certificate is valid and expires in {days_to_expiry} day(s)."
        )
        recommendation = "Keep the certificate renewed and monitor its expiration date."

    findings = [
        {
            "module_name": "SSL/TLS Certificate",
            "check_name": "Certificate validity",
            "status": status,
            "severity": "Medium" if status == "Warning" else ("High" if status == "Failed" else "Info"),
            "description": (
                f"{valid_description} Issuer: {issuer}. Valid from "
                f"{_format_datetime(not_before)} until {_format_datetime(not_after)}."
            ),
            "recommendation": recommendation,
        },
        {
            "module_name": "SSL/TLS Certificate",
            "check_name": "Certificate hostname match",
            "status": "Passed" if valid else "Failed",
            "severity": "Info" if valid else "High",
            "description": (
                f"The certificate is valid for the requested hostname '{host}'."
                if valid
                else "The certificate does not match the requested hostname."
            ),
            "recommendation": (
                "No action needed."
                if valid
                else "Use a certificate that covers the exact website hostname."
            ),
        },
    ]

    return {
        "valid": valid,
        "issuer": issuer,
        "not_before": _format_datetime(not_before),
        "not_after": _format_datetime(not_after),
        "days_to_expiry": days_to_expiry,
        "hostname_match": True if valid else False,
        "error_message": None,
        "status": status,
        "findings": findings,
    }
