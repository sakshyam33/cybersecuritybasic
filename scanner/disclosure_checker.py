"""Information-disclosure header checks.

Only response headers are inspected. No exploitation, hidden-path discovery, or
active probing is performed.
"""

from __future__ import annotations

import re
from typing import Iterable

from .url_validator import SafeRequestError, URLValidationError, normalize_url, safe_request

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_VERSION_RE = re.compile(r"\d")

# Header name: (base deduction, purpose)
_DISCLOSURE_HEADERS = (
    ("Server", 3, "The Server header can reveal web-server software and version."),
    ("X-Powered-By", 4, "The X-Powered-By header can reveal application framework details."),
    ("X-AspNet-Version", 4, "The X-AspNet-Version header reveals ASP.NET runtime details."),
    ("X-AspNetMvc-Version", 3, "The X-AspNetMvc-Version header reveals MVC framework version details."),
    ("X-Generator", 3, "The X-Generator header can reveal the content-management system."),
    ("X-Runtime", 2, "The X-Runtime header can reveal application runtime information."),
    ("X-Version", 2, "The X-Version header can reveal application version details."),
)


def _safe_value(value: str) -> str:
    text = _CONTROL_CHARS.sub("?", str(value)).strip()
    text = " ".join(text.split())
    return text[:120]


def analyze_disclosure(header_items: Iterable[tuple[str, str]]) -> dict:
    """Inspect technology-disclosing headers without exposing secrets."""
    values: dict[str, str] = {}
    for key, value in header_items:
        values.setdefault(key.lower(), value)

    findings: list[dict] = []
    exposed: list[dict] = []
    deduction = 0

    for header_name, base_points, purpose in _DISCLOSURE_HEADERS:
        value = values.get(header_name.lower())
        if value is None or not str(value).strip():
            continue

        safe_value = _safe_value(value)
        has_version = bool(_VERSION_RE.search(safe_value))
        points = base_points + (2 if has_version else 0)
        deduction += points
        status = "Failed" if has_version else "Warning"
        severity = "Medium" if has_version else "Low"
        exposed.append(
            {
                "header": header_name,
                "value": safe_value,
                "version_disclosed": has_version,
            }
        )
        findings.append(
            {
                "module_name": "Information Disclosure",
                "check_name": header_name,
                "status": status,
                "severity": severity,
                "description": (
                    f"{purpose} Observed value: '{safe_value}'. "
                    + (
                        "The value appears to include version information."
                        if has_version
                        else "The header exposes software identity even without a version."
                    )
                ),
                "recommendation": (
                    f"Remove or minimise the {header_name} header on public responses. "
                    "Avoid disclosing exact product versions; keep software updated and "
                    "review headers at the reverse proxy or application server."
                ),
            }
        )

    deduction = min(deduction, 15)

    if not findings:
        findings.append(
            {
                "module_name": "Information Disclosure",
                "check_name": "Technology disclosure headers",
                "status": "Passed",
                "severity": "Info",
                "description": (
                    "No unnecessary Server, X-Powered-By, ASP.NET, generator, runtime, "
                    "or version headers were observed."
                ),
                "recommendation": "No action needed; keep the exposed header set minimal.",
            }
        )
        module_status = "Passed"
    elif any(item["version_disclosed"] for item in exposed):
        module_status = "Failed"
    else:
        module_status = "Warning"

    if not exposed:
        details = "No obvious technology-disclosing headers were observed."
    else:
        details = (
            f"{len(exposed)} technology-disclosing header(s) observed; "
            f"{deduction} of 15 disclosure points deducted."
        )

    return {
        "status": module_status,
        "findings": findings,
        "exposed": exposed,
        "deduction": deduction,
        "details": details,
    }


def _unavailable_result(reason: str) -> dict:
    return {
        "status": "Not Assessed",
        "findings": [
            {
                "module_name": "Information Disclosure",
                "check_name": "Technology disclosure headers",
                "status": "Not Assessed",
                "severity": "Info",
                "description": f"Information-disclosure headers could not be assessed: {reason}",
                "recommendation": (
                    "Re-run the scan when the website responds, then review its public "
                    "response headers."
                ),
            }
        ],
        "exposed": [],
        "deduction": 0,
        "details": "No header inspection was possible.",
    }


def check_disclosure(url: str) -> dict:
    """Fetch a site and inspect its technology-disclosing headers."""
    normalized = normalize_url(url)
    try:
        response = safe_request(normalized, read_body=False)
    except URLValidationError as exc:
        return _unavailable_result(str(exc))
    except SafeRequestError as exc:
        return _unavailable_result(exc.kind)

    result = analyze_disclosure(response.headers)
    result["http_status"] = response.status_code
    return result
