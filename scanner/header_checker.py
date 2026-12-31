"""HTTP security header analysis.

Each of the six headers is checked for presence and for an obviously unsafe or
ineffective configuration. Missing headers are described as configuration
weaknesses with an appropriate severity rather than automatic critical
vulnerabilities.
"""

from __future__ import annotations

import re
from typing import Iterable

from .url_validator import SafeRequestError, URLValidationError, normalize_url, safe_request

REQUIRED_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)

HSTS_MIN_MAX_AGE = 15552000  # 180 days
_ALLOWED_REFERRER_POLICIES = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}


def _header_values(headers: Iterable[tuple[str, str]]) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    for key, value in headers:
        values.setdefault(key.lower(), []).append(value)
    return values


def _first(values: dict[str, list[str]], name: str) -> str | None:
    items = values.get(name.lower())
    if not items:
        return None
    return items[0]


def _truncate(value: str, limit: int = 160) -> str:
    clean = " ".join(str(value).split())
    return clean if len(clean) <= limit else clean[: limit - 3] + "..."


def _evaluate_hsts(value: str | None, is_https: bool) -> tuple[str, str]:
    if not is_https:
        return (
            "Not Assessed",
            "HSTS was not assessed because the final response was not served over HTTPS. "
            "HSTS is only honoured by browsers over HTTPS.",
        )
    if value is None:
        return (
            "Failed",
            "Strict-Transport-Security is missing, so browsers are not instructed to "
            "use HTTPS on future visits.",
        )
    match = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
    if not match:
        return (
            "Warning",
            "Strict-Transport-Security is present but has no valid max-age directive.",
        )
    max_age = int(match.group(1))
    if max_age == 0:
        return (
            "Warning",
            "Strict-Transport-Security has max-age=0, which disables HSTS.",
        )
    if max_age < HSTS_MIN_MAX_AGE:
        return (
            "Warning",
            f"Strict-Transport-Security uses a short max-age of {max_age} seconds "
            "(less than 180 days).",
        )
    return ("Passed", "Strict-Transport-Security enforces HTTPS for a suitable duration.")


def _evaluate_csp(value: str | None) -> tuple[str, str]:
    if value is None:
        return (
            "Failed",
            "Content-Security-Policy is missing, reducing defence-in-depth against "
            "content injection and cross-site scripting.",
        )
    value = value.strip()
    if not value:
        return ("Warning", "Content-Security-Policy is present but empty.")
    lowered = value.lower()
    if "unsafe-inline" in lowered or "unsafe-eval" in lowered:
        return (
            "Warning",
            "Content-Security-Policy uses 'unsafe-inline' or 'unsafe-eval', which "
            "weakens script protection.",
        )
    if "default-src" not in lowered and "script-src" not in lowered:
        return (
            "Warning",
            "Content-Security-Policy does not define a default-src or script-src policy.",
        )
    return ("Passed", "Content-Security-Policy is present with a restrictive base policy.")


def _evaluate_x_frame_options(value: str | None) -> tuple[str, str]:
    if value is None:
        return (
            "Failed",
            "X-Frame-Options is missing, so the browser is not explicitly told whether "
            "the page may be framed.",
        )
    directive = value.strip().split(",")[0].strip().upper()
    if directive in {"DENY", "SAMEORIGIN"}:
        return ("Passed", f"X-Frame-Options is set to {directive}.")
    if directive.startswith("ALLOW-FROM"):
        return (
            "Warning",
            "X-Frame-Options uses the obsolete ALLOW-FROM directive, which modern "
            "browsers do not support reliably.",
        )
    return ("Warning", "X-Frame-Options has an unrecognised or weak value.")


def _evaluate_x_content_type_options(value: str | None) -> tuple[str, str]:
    if value is None:
        return (
            "Failed",
            "X-Content-Type-Options is missing, allowing some browsers to guess "
            "content types in unsafe ways.",
        )
    if value.strip().lower() == "nosniff":
        return ("Passed", "X-Content-Type-Options is set to nosniff.")
    return ("Warning", "X-Content-Type-Options should be set to nosniff.")


def _evaluate_referrer_policy(value: str | None) -> tuple[str, str]:
    if value is None:
        return (
            "Failed",
            "Referrer-Policy is missing, so referrer information may be sent more "
            "widely than intended.",
        )
    policy = value.strip().split(",")[0].strip().lower()
    if policy in _ALLOWED_REFERRER_POLICIES:
        return ("Passed", f"Referrer-Policy is set to a recognised policy ({policy}).")
    if policy == "unsafe-url":
        return (
            "Warning",
            "Referrer-Policy allows full URLs to be sent to other origins.",
        )
    return ("Warning", "Referrer-Policy has an unrecognised or weak value.")


def _evaluate_permissions_policy(value: str | None) -> tuple[str, str]:
    if value is None:
        return (
            "Warning",
            "Permissions-Policy is missing. Browser feature permissions are not "
            "explicitly restricted.",
        )
    if not value.strip():
        return ("Warning", "Permissions-Policy is present but empty.")
    return ("Passed", "Permissions-Policy is present and restricts browser features.")


_SPECS = (
    {
        "name": "Strict-Transport-Security",
        "purpose": "Instructs browsers to use HTTPS for future visits.",
        "severity": "Medium",
        "evaluate": _evaluate_hsts,
        "recommendation": (
            "Configure HSTS with a max-age of at least 180 days after confirming that "
            "HTTPS works on all subdomains."
        ),
    },
    {
        "name": "Content-Security-Policy",
        "purpose": "Restricts which content and scripts a browser may load.",
        "severity": "Medium",
        "evaluate": _evaluate_csp,
        "recommendation": (
            "Define a Content-Security-Policy that starts from 'default-src 'self'' "
            "and avoids unsafe-inline and unsafe-eval where practical."
        ),
    },
    {
        "name": "X-Frame-Options",
        "purpose": "Helps prevent clickjacking by controlling whether the page may be framed.",
        "severity": "Medium",
        "evaluate": _evaluate_x_frame_options,
        "recommendation": "Set X-Frame-Options to DENY or SAMEORIGIN.",
    },
    {
        "name": "X-Content-Type-Options",
        "purpose": "Stops browsers from MIME-sniffing responses away from the declared type.",
        "severity": "Low",
        "evaluate": _evaluate_x_content_type_options,
        "recommendation": "Set X-Content-Type-Options to nosniff on all responses.",
    },
    {
        "name": "Referrer-Policy",
        "purpose": "Controls how much URL information is sent in the Referer header.",
        "severity": "Low",
        "evaluate": _evaluate_referrer_policy,
        "recommendation": (
            "Use a privacy-preserving policy such as strict-origin-when-cross-origin."
        ),
    },
    {
        "name": "Permissions-Policy",
        "purpose": "Restricts access to browser features such as camera, microphone, and geolocation.",
        "severity": "Low",
        "evaluate": _evaluate_permissions_policy,
        "recommendation": (
            "Define a Permissions-Policy that disables powerful browser features the "
            "site does not need."
        ),
    },
)


def analyze_headers(header_items: Iterable[tuple[str, str]], is_https: bool) -> dict:
    """Analyse security headers from a real response.

    ``header_items`` is an iterable of ``(name, value)`` pairs. This function
    does not perform I/O, which keeps the analysis easy to unit test.
    """
    values = _header_values(header_items)
    findings: list[dict] = []
    checks: dict[str, str] = {}

    for spec in _SPECS:
        value = _first(values, spec["name"])
        status, detail = spec["evaluate"](value, is_https) if spec["name"] == "Strict-Transport-Security" else spec["evaluate"](value)

        if value is not None and status != "Not Assessed":
            detail = f"{detail} Observed value: {_truncate(value)}"

        severity = "Info" if status in {"Passed", "Not Assessed"} else spec["severity"]
        findings.append(
            {
                "module_name": "HTTP Security Headers",
                "check_name": spec["name"],
                "status": status,
                "severity": severity,
                "description": f"{spec['purpose']} {detail}",
                "recommendation": spec["recommendation"],
            }
        )
        checks[spec["name"]] = status

    statuses = list(checks.values())
    if all(status == "Passed" for status in statuses):
        module_status = "Passed"
    elif any(status == "Failed" for status in statuses):
        module_status = "Failed"
    elif any(status == "Warning" for status in statuses):
        module_status = "Warning"
    elif all(status == "Not Assessed" for status in statuses):
        module_status = "Not Assessed"
    else:
        module_status = "Warning"

    return {
        "status": module_status,
        "checks": checks,
        "findings": findings,
        "details": "Six common HTTP security headers were inspected on the HTTPS response."
        if is_https
        else "Headers were inspected, but the final response was not HTTPS; HSTS was not assessed.",
    }


def _unavailable_result(reason: str) -> dict:
    findings = []
    checks = {}
    for name in REQUIRED_HEADERS:
        findings.append(
            {
                "module_name": "HTTP Security Headers",
                "check_name": name,
                "status": "Not Assessed",
                "severity": "Info",
                "description": f"{name} could not be assessed: {reason}",
                "recommendation": (
                    "Re-run the scan when the website is reachable, then verify the "
                    "header configuration."
                ),
            }
        )
        checks[name] = "Not Assessed"
    return {
        "status": "Not Assessed",
        "checks": checks,
        "findings": findings,
        "details": "HTTP security headers could not be assessed because the response was unavailable.",
    }


def check_headers(url: str) -> dict:
    """Fetch the site and analyse its HTTP security headers."""
    normalized = normalize_url(url)
    try:
        response = safe_request(normalized, read_body=False)
    except URLValidationError as exc:
        return _unavailable_result(str(exc))
    except SafeRequestError as exc:
        return _unavailable_result(exc.kind)

    is_https = response.final_url.startswith("https://")
    result = analyze_headers(response.headers, is_https=is_https)
    result["http_status"] = response.status_code
    return result
