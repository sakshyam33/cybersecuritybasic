"""Cookie attribute analysis that never exposes cookie values.

Only cookie names and the Secure, HttpOnly, and SameSite attributes are kept.
Values and raw Set-Cookie headers are intentionally discarded after parsing.
"""

from __future__ import annotations

import re
from http.cookies import CookieError, SimpleCookie
from typing import Iterable

from .url_validator import SafeRequestError, URLValidationError, normalize_url, safe_request

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def _safe_cookie_name(value: object) -> str:
    name = _CONTROL_CHARS.sub("?", str(value)).strip()
    if not name:
        return "(unnamed)"
    return name[:64]


def _safe_samesite(value: object) -> str:
    text = _CONTROL_CHARS.sub("?", str(value)).strip()
    if not text:
        return "Not set"
    if text.lower() in {"strict", "lax", "none"}:
        return text.title()
    return text[:20]


def analyze_cookies(set_cookie_headers: Iterable[str]) -> dict:
    """Analyse Set-Cookie headers without retaining or returning values.

    Each cookie receives one finding. The category score described in
    ``security_scorer`` is computed from the fraction of cookies that set each
    attribute, so adding more cookies cannot increase the category weight.
    """
    headers = list(set_cookie_headers)
    findings: list[dict] = []
    cookie_count = 0
    secure_count = 0
    httponly_count = 0
    samesite_count = 0
    parse_errors = 0

    for raw_header in headers:
        try:
            jar = SimpleCookie()
            jar.load(raw_header)
        except CookieError:
            # Never include the raw header or value in the error path.
            parse_errors += 1
            continue

        for morsel in jar.values():
            cookie_count += 1
            name = _safe_cookie_name(morsel.key)
            secure = bool(morsel["secure"])
            httponly = bool(morsel["httponly"])
            samesite_raw = morsel["samesite"]
            samesite = _safe_samesite(samesite_raw)
            samesite_present = bool(str(samesite_raw).strip())
            samesite_valid = samesite in {"Strict", "Lax", "None"}

            if secure:
                secure_count += 1
            if httponly:
                httponly_count += 1
            if samesite_present and samesite_valid:
                samesite_count += 1

            problems: list[str] = []
            if not secure:
                problems.append("Secure")
            if not httponly:
                problems.append("HttpOnly")
            if not samesite_present:
                problems.append("SameSite")
            if samesite == "None" and not secure:
                problems.append("SameSite=None requires Secure")
            if samesite_present and not samesite_valid:
                problems.append("SameSite value is not recognised")

            if not secure or not httponly or (samesite == "None" and not secure):
                status = "Failed"
                severity = "Medium"
            elif not samesite_present or not samesite_valid:
                status = "Warning"
                severity = "Low"
            else:
                status = "Passed"
                severity = "Info"

            if problems:
                recommendation = (
                    "Set the Secure, HttpOnly, and SameSite attributes for this cookie. "
                    "Use SameSite=Lax or Strict unless a cross-site flow requires "
                    "SameSite=None with Secure."
                )
                description = (
                    f"Cookie '{name}' needs attention: Secure: {'Yes' if secure else 'No'}; "
                    f"HttpOnly: {'Yes' if httponly else 'No'}; SameSite: {samesite}. "
                    f"Missing or weak controls: {', '.join(problems)}."
                )
            else:
                recommendation = "No action needed for these attributes."
                description = (
                    f"Cookie '{name}' has Secure: Yes; HttpOnly: Yes; "
                    f"SameSite: {samesite}."
                )

            findings.append(
                {
                    "module_name": "Cookie Security",
                    "check_name": f"Cookie: {name}",
                    "status": status,
                    "severity": severity,
                    "description": description,
                    "recommendation": recommendation,
                }
            )

    if cookie_count == 0:
        if parse_errors:
            reason = (
                "Set-Cookie headers were returned, but they could not be parsed safely. "
                "Cookie attributes were not assessed."
            )
        else:
            reason = (
                "No cookies were observed in the final response. Cookie security "
                "analysis is not applicable for this scan."
            )
        return {
            "status": "Not Assessed",
            "cookie_count": 0,
            "secure_rate": 0.0,
            "httponly_rate": 0.0,
            "samesite_rate": 0.0,
            "findings": [
                {
                    "module_name": "Cookie Security",
                    "check_name": "Cookie attributes",
                    "status": "Not Assessed",
                    "severity": "Info",
                    "description": reason,
                    "recommendation": (
                        "If the website uses session cookies, configure Secure, HttpOnly, "
                        "and an explicit SameSite policy."
                    ),
                }
            ],
            "details": reason,
            "parse_errors": parse_errors,
        }

    if any(finding["status"] == "Failed" for finding in findings):
        module_status = "Failed"
    elif any(finding["status"] == "Warning" for finding in findings):
        module_status = "Warning"
    else:
        module_status = "Passed"

    details = (
        f"{cookie_count} cookie(s) inspected. Secure: {secure_count}/{cookie_count}; "
        f"HttpOnly: {httponly_count}/{cookie_count}; "
        f"SameSite: {samesite_count}/{cookie_count}."
    )
    if parse_errors:
        details += f" {parse_errors} Set-Cookie header(s) could not be parsed safely."

    return {
        "status": module_status,
        "cookie_count": cookie_count,
        "secure_rate": secure_count / cookie_count,
        "httponly_rate": httponly_count / cookie_count,
        "samesite_rate": samesite_count / cookie_count,
        "findings": findings,
        "details": details,
        "parse_errors": parse_errors,
    }


def _unavailable_result(reason: str) -> dict:
    return {
        "status": "Not Assessed",
        "cookie_count": 0,
        "secure_rate": 0.0,
        "httponly_rate": 0.0,
        "samesite_rate": 0.0,
        "findings": [
            {
                "module_name": "Cookie Security",
                "check_name": "Cookie attributes",
                "status": "Not Assessed",
                "severity": "Info",
                "description": f"Cookie attributes could not be assessed: {reason}",
                "recommendation": (
                    "Re-run the scan when the website responds and inspect its session "
                    "cookie configuration."
                ),
            }
        ],
        "details": "No cookie assessment was possible.",
        "parse_errors": 0,
    }


def check_cookies(url: str) -> dict:
    """Fetch a site and analyse the attributes of every returned cookie."""
    normalized = normalize_url(url)
    try:
        response = safe_request(normalized, read_body=False)
    except URLValidationError as exc:
        return _unavailable_result(str(exc))
    except SafeRequestError as exc:
        return _unavailable_result(exc.kind)

    set_cookie_headers = response.get_all("Set-Cookie")
    result = analyze_cookies(set_cookie_headers)
    result["http_status"] = response.status_code
    return result
