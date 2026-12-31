"""WebGuard's transparent security scoring system.

Scoring formula (maximum 100 points)
------------------------------------
1. HTTPS and TLS (30 points)
   * HTTPS availability: 7.5 points if the final HTTPS response is still served
     over HTTPS. A site that redirects HTTPS back to HTTP earns no availability
     points.
   * HTTP-to-HTTPS redirect: 7.5 points if HTTP redirects to HTTPS.
   * TLS certificate validity: 15 points if the certificate is trusted, current,
     and matches the hostname. A certificate that expires within 30 days is
     reported as a Warning but remains valid for scoring.

2. HTTP security headers (40 points)
   * Six headers, 40 / 6 = 6.666... points each.
   * Passed = full points.
   * Warning = half points (3.333...).
   * Failed or Not Assessed = 0 points.

3. Cookie security (15 points)
   * Three attribute-presence rates across all observed cookies: Secure,
     HttpOnly, and SameSite.
   * points = 15 * (secure_rate + httponly_rate + samesite_rate) / 3.
   * The number of cookies never increases the category maximum.

4. Information disclosure (15 points)
   * Start at 15 and deduct points for exposed technology headers.
   * Deductions are capped at 15.

Important rules
---------------
* A Not Assessed check receives no points and is never counted as Passed.
* HTTPS availability, HTTP-to-HTTPS redirection, and certificate validity are
  separate controls. The first two share the 15-point HTTPS category; the
  certificate is the separate 15-point TLS category.
* Coverage = assessed findings / total findings * 100, where assessed means
  Passed, Failed, or Warning. If coverage is below 70%, the assessment is marked
  Incomplete so the numeric score is not presented as a reliable grade.
* A high score is not a guarantee that a website is secure.
"""

from __future__ import annotations

from typing import Iterable

VALID_STATUSES = ("Passed", "Failed", "Warning", "Not Assessed")
HEADER_NAMES = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)
COMPLETENESS_THRESHOLD = 70.0
MAX_SCORE = 100.0


def score_to_grade(score: float) -> str:
    """Map a numeric score to the documented A-F grade."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def calculate_coverage(findings: Iterable[dict]) -> float:
    """Return the percentage of findings that were actually assessed."""
    items = list(findings)
    if not items:
        return 0.0
    assessed = sum(
        1 for finding in items if finding.get("status") in {"Passed", "Failed", "Warning"}
    )
    return round((assessed / len(items)) * 100, 1)


def _counts(findings: list[dict]) -> dict:
    counts = {status: 0 for status in VALID_STATUSES}
    for finding in findings:
        status = finding.get("status")
        if status in counts:
            counts[status] += 1
        else:
            counts["Not Assessed"] += 1
    counts["total"] = len(findings)
    return counts


def _header_points(result: dict) -> float:
    checks = result.get("checks") or {}
    points_per_header = 40.0 / len(HEADER_NAMES)
    total = 0.0
    for name in HEADER_NAMES:
        status = checks.get(name)
        if status == "Passed":
            total += points_per_header
        elif status == "Warning":
            total += points_per_header / 2.0
    return total


def _cookie_points(result: dict) -> float:
    if result.get("status") == "Not Assessed":
        return 0.0
    if not result.get("cookie_count"):
        return 0.0
    rates = [
        float(result.get("secure_rate", 0.0) or 0.0),
        float(result.get("httponly_rate", 0.0) or 0.0),
        float(result.get("samesite_rate", 0.0) or 0.0),
    ]
    rates = [min(1.0, max(0.0, rate)) for rate in rates]
    return 15.0 * (sum(rates) / 3.0)


def _disclosure_points(result: dict) -> float:
    if result.get("status") == "Not Assessed":
        return 0.0
    deduction = float(result.get("deduction", 0.0) or 0.0)
    deduction = min(15.0, max(0.0, deduction))
    return 15.0 - deduction


def calculate_score(module_results: dict, findings: Iterable[dict]) -> dict:
    """Calculate the score, grade, coverage, and category breakdown.

    Args:
        module_results: Mapping with keys ``https``, ``ssl``, ``headers``,
            ``cookies``, and ``disclosure``. Missing or failed modules are
            treated as unassessed and receive zero points.
        findings: All findings produced by the scanner modules. Findings are
            used for counts and coverage; scoring uses the module results.
    """
    finding_list = list(findings)
    https_result = module_results.get("https") or {}
    ssl_result = module_results.get("ssl") or {}
    headers_result = module_results.get("headers") or {}
    cookies_result = module_results.get("cookies") or {}
    disclosure_result = module_results.get("disclosure") or {}

    https_available_points = 7.5 if https_result.get("https_enabled") is True else 0.0
    https_redirect_points = (
        7.5 if https_result.get("http_to_https_redirect") is True else 0.0
    )
    https_points = https_available_points + https_redirect_points
    ssl_points = 15.0 if ssl_result.get("valid") is True else 0.0
    header_points = _header_points(headers_result)
    cookie_points = _cookie_points(cookies_result)
    disclosure_points = _disclosure_points(disclosure_result)

    total = https_points + ssl_points + header_points + cookie_points + disclosure_points
    total = round(min(MAX_SCORE, max(0.0, total)), 1)
    grade = score_to_grade(total)
    coverage = calculate_coverage(finding_list)
    complete = coverage >= COMPLETENESS_THRESHOLD and bool(finding_list)

    counts = _counts(finding_list)
    if not complete:
        assessment_status = "Incomplete"
    else:
        assessment_status = "Complete"

    return {
        "score": total,
        "max_score": MAX_SCORE,
        "grade": grade,
        "coverage": coverage,
        "assessment_status": assessment_status,
        "complete": complete,
        "counts": counts,
        "module_scores": {
            "https": {
                "label": "HTTPS availability and redirect",
                "score": round(https_points, 2),
                "max": 15,
            },
            "ssl": {
                "label": "TLS certificate validity",
                "score": round(ssl_points, 2),
                "max": 15,
            },
            "headers": {
                "label": "HTTP security headers",
                "score": round(header_points, 2),
                "max": 40,
            },
            "cookies": {
                "label": "Cookie security",
                "score": round(cookie_points, 2),
                "max": 15,
            },
            "disclosure": {
                "label": "Information disclosure",
                "score": round(disclosure_points, 2),
                "max": 15,
            },
        },
    }
