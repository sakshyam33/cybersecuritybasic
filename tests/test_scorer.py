"""Offline tests for the weighted security score, coverage, and grades."""

from __future__ import annotations

import pytest

from scanner.security_scorer import (
    HEADER_NAMES,
    calculate_coverage,
    calculate_score,
    score_to_grade,
)


def make_findings(statuses):
    return [
        {
            "module_name": "Test",
            "check_name": f"Check {index}",
            "status": status,
            "severity": "Info",
            "description": "",
            "recommendation": "",
        }
        for index, status in enumerate(statuses, start=1)
    ]


def make_results(
    https_enabled: bool = True,
    http_to_https_redirect: bool = True,
    ssl_valid: bool = True,
    header_status: str = "Passed",
    cookie_rates: tuple[float, float, float] = (1.0, 1.0, 1.0),
    disclosure_deduction: float = 0.0,
    cookie_status: str = "Passed",
    disclosure_status: str = "Passed",
):
    return {
        "https": {
            "https_enabled": https_enabled,
            "http_to_https_redirect": http_to_https_redirect,
            "status": "Passed" if https_enabled and http_to_https_redirect else "Failed",
        },
        "ssl": {"valid": ssl_valid, "status": "Passed" if ssl_valid else "Failed"},
        "headers": {
            "status": header_status,
            "checks": {name: header_status for name in HEADER_NAMES},
        },
        "cookies": {
            "status": cookie_status,
            "cookie_count": 1,
            "secure_rate": cookie_rates[0],
            "httponly_rate": cookie_rates[1],
            "samesite_rate": cookie_rates[2],
        },
        "disclosure": {
            "status": disclosure_status,
            "deduction": disclosure_deduction,
        },
    }


def test_all_checks_passed_gives_100_grade_a():
    findings = make_findings(["Passed"] * 12)
    summary = calculate_score(make_results(), findings)
    assert summary["score"] == 100.0
    assert summary["grade"] == "A"
    assert summary["coverage"] == 100.0
    assert summary["assessment_status"] == "Complete"


def test_all_checks_failed_gives_zero_grade_f():
    results = make_results(
        https_enabled=False,
        http_to_https_redirect=False,
        ssl_valid=False,
        header_status="Failed",
        cookie_rates=(0.0, 0.0, 0.0),
        disclosure_deduction=15.0,
    )
    findings = make_findings(["Failed"] * 12)
    summary = calculate_score(results, findings)
    assert summary["score"] == 0.0
    assert summary["grade"] == "F"
    assert summary["counts"]["Failed"] == 12
    assert summary["assessment_status"] == "Complete"


def test_mixed_results_and_warning_partial_credit():
    results = {
        "https": {"https_enabled": True},
        "ssl": {"valid": True},
        "headers": {
            "checks": {
                HEADER_NAMES[0]: "Passed",
                HEADER_NAMES[1]: "Passed",
                HEADER_NAMES[2]: "Passed",
                HEADER_NAMES[3]: "Warning",
                HEADER_NAMES[4]: "Warning",
                HEADER_NAMES[5]: "Warning",
            }
        },
        "cookies": {
            "status": "Passed",
            "cookie_count": 2,
            "secure_rate": 0.5,
            "httponly_rate": 0.5,
            "samesite_rate": 0.5,
        },
        "disclosure": {"status": "Failed", "deduction": 5.0},
    }
    findings = make_findings(["Passed", "Failed", "Warning", "Not Assessed"])
    summary = calculate_score(results, findings)
    # HTTPS availability is 7.5, but the missing redirect check contributes 0.
    assert summary["module_scores"]["https"]["score"] == 7.5
    assert summary["score"] == 70.0
    assert summary["grade"] == "C"
    assert summary["coverage"] == 75.0
    assert summary["assessment_status"] == "Complete"


def test_incomplete_checks_mark_assessment_incomplete():
    findings = make_findings(["Passed"] * 3 + ["Not Assessed"] * 7)
    summary = calculate_score(make_results(), findings)
    assert summary["coverage"] == 30.0
    assert summary["assessment_status"] == "Incomplete"
    assert summary["complete"] is False


def test_not_assessed_checks_receive_no_points():
    results = {
        "https": {"https_enabled": True},
        "ssl": {"valid": None, "status": "Not Assessed"},
        "headers": {
            "status": "Not Assessed",
            "checks": {name: "Not Assessed" for name in HEADER_NAMES},
        },
        "cookies": {
            "status": "Not Assessed",
            "cookie_count": 0,
            "secure_rate": 1.0,
            "httponly_rate": 1.0,
            "samesite_rate": 1.0,
        },
        "disclosure": {"status": "Not Assessed", "deduction": 0.0},
    }
    findings = make_findings(["Passed"] + ["Not Assessed"] * 9)
    summary = calculate_score(results, findings)
    # Only HTTPS availability was assessed (7.5); the redirect and all other
    # checks are Not Assessed and therefore earn no points.
    assert summary["score"] == 7.5
    assert summary["counts"]["Not Assessed"] == 9
    assert summary["assessment_status"] == "Incomplete"


@pytest.mark.parametrize(
    "score,expected",
    [
        (100, "A"),
        (95, "A"),
        (90, "A"),
        (89.9, "B"),
        (80, "B"),
        (79.9, "C"),
        (70, "C"),
        (69.9, "D"),
        (60, "D"),
        (59.9, "F"),
        (0, "F"),
    ],
)
def test_grade_assignment(score, expected):
    assert score_to_grade(score) == expected


def test_coverage_calculation():
    findings = make_findings(["Passed", "Failed", "Warning", "Not Assessed", "Not Assessed", "Passed"])
    assert calculate_coverage(findings) == pytest.approx(66.7)
    assert calculate_coverage([]) == 0.0


def test_https_redirect_failure_costs_half_of_https_category():
    passing = calculate_score(make_results(), make_findings(["Passed"] * 12))
    no_redirect = calculate_score(
        make_results(http_to_https_redirect=False),
        make_findings(["Passed"] * 11 + ["Failed"]),
    )
    assert passing["module_scores"]["https"]["score"] == 15.0
    assert no_redirect["module_scores"]["https"]["score"] == 7.5
    assert passing["score"] - no_redirect["score"] == 7.5


def test_https_unavailable_but_redirect_present_earns_redirect_points():
    results = make_results(https_enabled=False, http_to_https_redirect=True)
    summary = calculate_score(results, make_findings(["Failed", "Passed"]))
    assert summary["module_scores"]["https"]["score"] == 7.5


def test_disclosure_deduction_is_capped():
    results = make_results(header_status="Failed", disclosure_deduction=50.0)
    summary = calculate_score(results, make_findings(["Passed"]))
    assert summary["module_scores"]["disclosure"]["score"] == 0.0
    assert summary["score"] <= 100.0


def test_counts_include_every_status():
    findings = make_findings(["Passed", "Passed", "Failed", "Warning", "Not Assessed"])
    summary = calculate_score(make_results(), findings)
    counts = summary["counts"]
    assert counts["total"] == 5
    assert counts["Passed"] == 2
    assert counts["Failed"] == 1
    assert counts["Warning"] == 1
    assert counts["Not Assessed"] == 1
