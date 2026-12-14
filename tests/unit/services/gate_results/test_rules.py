"""Risk, blocking, fingerprint and order rules for gate results findings."""

import pytest

from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.model import Finding, Location, TopMatch


@pytest.mark.parametrize(
    "file_category, component_category, risk",
    [
        ("STRONG_COPYLEFT", "", "high"),
        ("", "WEAK_COPYLEFT", "high"),
        ("PERMISSIVE", "PERMISSIVE", "low"),
        ("", "", "low"),
    ],
)
def test_pending_risk_from_top_match_license(file_category, component_category, risk):
    match = TopMatch(
        file_license_category=file_category, component_license_category=component_category
    )
    assert rules.pending_risk(match) == risk


def test_pending_risk_without_match_is_low():
    assert rules.pending_risk(None) == "low"


@pytest.mark.parametrize(
    "severities, risk",
    [
        (["medium", "critical"], "critical"),
        (["low", "high"], "high"),
        (["medium"], "medium"),
        (["low", "other"], "low"),
        (["other"], "info"),
    ],
)
def test_vulnerability_risk_is_the_highest_severity(severities, risk):
    assert rules.vulnerability_risk(severities) == risk


@pytest.mark.parametrize(
    "severities, threshold, blocking",
    [
        (["critical"], "high", True),
        (["high"], "high", True),
        (["medium"], "high", False),
        (["other"], "low", False),
        (["critical"], None, False),
    ],
)
def test_vulnerability_blocking_follows_threshold(severities, threshold, blocking):
    assert rules.vulnerability_blocking(severities, threshold) is blocking


@pytest.mark.parametrize(
    "status, risk",
    [("rejected", "high"), ("pending", "low"), ("not_requested", "low"), ("odd", "low")],
)
def test_approval_risk(status, risk):
    assert rules.approval_risk(status) == risk


@pytest.mark.parametrize("value, severity", [("HIGH ", "high"), (None, "other"), ("x", "other")])
def test_vuln_severity_is_normalized(value, severity):
    assert rules.vuln_severity({"severity": value}) == severity


def test_fingerprint_depends_only_on_kind_and_subject():
    assert rules.fingerprint("pending_identification", "a.c") == rules.fingerprint(
        "pending_identification", "a.c"
    )
    assert rules.fingerprint("pending_identification", "a.c") != rules.fingerprint(
        "policy_warning", "a.c"
    )


def _finding(kind="pending_identification", risk="low", blocking=False, path=None, title="t"):
    return Finding(
        id=title,
        kind=kind,
        rule_id=kind,
        risk=risk,
        blocking=blocking,
        title=title,
        summary=title,
        message="",
        location=Location(path) if path else None,
    )


def test_sort_blocking_first_then_risk_kind_path_title():
    findings = [
        _finding(risk="critical", title="advisory critical"),
        _finding(risk="low", blocking=True, path="b.c", title="blocking b"),
        _finding(risk="low", blocking=True, path="a.c", title="blocking a"),
        _finding(kind="vulnerability", risk="high", title="vuln high"),
        _finding(kind="pending_identification", risk="high", path="z.c", title="pending high"),
    ]
    assert [f.title for f in rules.sort_findings(findings)] == [
        "blocking a",
        "blocking b",
        "advisory critical",
        "pending high",
        "vuln high",
    ]


def test_every_catalogue_rule_has_name_description_and_help():
    for rule_id in rules.RULE_CATALOGUE:
        rule = rules.rule(rule_id)
        assert rule.name and rule.description and rule.help_url == rules.HELP_URL


def test_unlisted_approval_status_gets_a_generic_rule():
    rule = rules.rule("component-approval/under-review")
    assert rule.name == "Components under review"
    assert "under review" in rule.description


def test_slug():
    assert rules.slug("not_requested") == "not-requested"
