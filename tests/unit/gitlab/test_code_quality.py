"""GitLabCodeQuality renders ScanFindings as a GitLab Code Quality report."""

import json

from workbench_agent.gitlab.code_quality import CHECK_PENDING, CHECK_POLICY, GitLabCodeQuality
from workbench_agent.gitlab.model import Link, PendingFile, PolicySummary, ScanFindings, TopMatch

PENDING_LINK = Link("https://wb/nui/scans/7/audit/pending", "Review Pending IDs in Workbench")
POLICY_LINK = Link("https://wb/nui/scans/7/risk-review/license-review", "Review policy warnings")

GPL = TopMatch(
    component="op6",
    version="1.0",
    author="nathanchance",
    match_type="partial",
    hits="131 lines",
    matched_file="drivers/vsf.c",
    source_url="https://github.com/nathanchance/op6",
    file_license="GPL-2.0-only",
    file_license_category="STRONG_COPYLEFT",
)
MIT = TopMatch(component="lib", component_license="MIT", component_license_category="PERMISSIVE")
LGPL_COMPONENT = TopMatch(
    component="libfoo",
    file_license="MIT",
    file_license_category="PERMISSIVE",
    component_license="LGPL-2.1-only",
    component_license_category="WEAK_COPYLEFT",
)


def _findings(pending=(), warnings=0, **overrides):
    values = dict(
        project="P",
        scan="S",
        pending_files=list(pending),
        pending_link=PENDING_LINK,
        policy=PolicySummary(warnings=warnings, link=POLICY_LINK),
    )
    values.update(overrides)
    return ScanFindings(**values)


def _by_path(report):
    return {f["location"]["path"]: f for f in report}


def test_one_finding_per_pending_file_in_path_order_then_policy():
    report = GitLabCodeQuality(
        _findings([PendingFile("b.c"), PendingFile("a.c")], warnings=3)
    ).findings()

    assert [f["location"]["path"] for f in report] == ["a.c", "b.c", "."]
    assert [f["check_name"] for f in report] == [CHECK_PENDING, CHECK_PENDING, CHECK_POLICY]
    for finding in report:
        assert finding["type"] == "issue"
        assert finding["location"]["lines"] == {"begin": 1}
        assert finding["categories"] == ["Compatibility"]


def test_clean_scan_has_no_findings():
    assert GitLabCodeQuality(_findings()).findings() == []


def test_fast_report_grades_every_pending_file_major():
    report = GitLabCodeQuality(_findings([PendingFile("a.c", top_match=GPL)], warnings=1))
    severities = {f["location"]["path"]: f["severity"] for f in report.findings()}
    assert severities == {"a.c": "major", ".": "major"}


def test_graded_report_marks_copyleft_critical_and_the_rest_minor():
    pending = [
        PendingFile("gpl.c", top_match=GPL),
        PendingFile("lgpl.c", top_match=LGPL_COMPONENT),
        PendingFile("mit.js", top_match=MIT),
        PendingFile("none.c"),
    ]
    report = GitLabCodeQuality(_findings(pending, warnings=1), grade_by_license=True)
    severities = {f["location"]["path"]: f["severity"] for f in report.findings()}
    assert severities == {
        "gpl.c": "critical",
        "lgpl.c": "critical",
        "mit.js": "minor",
        "none.c": "minor",
        ".": "major",
    }


def test_pending_finding_names_the_match_and_links_to_the_file():
    file_link = Link("https://wb/nui/scans/7/audit/all?path=YS5j", "Identify this file")
    finding = GitLabCodeQuality(
        _findings([PendingFile("a.c", link=file_link, top_match=GPL)]), grade_by_license=True
    ).findings()[0]

    assert finding["description"] == (
        "FossID detected a file that needs identification: a.c, matching op6 under "
        "GPL-2.0-only (STRONG_COPYLEFT). Identify it in Workbench: " + file_link.url
    )
    body = finding["content"]["body"]
    assert "**Top match**: op6 1.0 by nathanchance (partial match, 131 lines)" in body
    assert "**License**: GPL-2.0-only (STRONG_COPYLEFT)" in body
    assert "**Matched file**: `drivers/vsf.c`" in body
    assert "**Source**: https://github.com/nathanchance/op6" in body


def test_both_licenses_are_listed_when_they_differ():
    finding = GitLabCodeQuality(_findings([PendingFile("a.c", top_match=LGPL_COMPONENT)]))
    body = finding.findings()[0]["content"]["body"]
    assert "**License**: MIT (PERMISSIVE), LGPL-2.1-only (WEAK_COPYLEFT)" in body


def test_pending_file_without_its_own_link_uses_the_pending_list():
    finding = GitLabCodeQuality(_findings([PendingFile("a.c")])).findings()[0]
    assert finding["description"] == (
        "FossID detected a file that needs identification: a.c. "
        f"Identify it in Workbench: {PENDING_LINK.url}"
    )


def test_no_links_at_all():
    finding = GitLabCodeQuality(_findings([PendingFile("a.c")], pending_link=None)).findings()[0]
    assert finding["description"] == (
        "FossID detected a file that needs identification: a.c. Identify it in Workbench."
    )


def test_policy_finding_is_one_summary_on_the_project():
    policy = GitLabCodeQuality(_findings(warnings=3)).findings()[0]
    assert policy["location"]["path"] == "."
    assert policy["description"] == (
        f"FossID Policy Warnings: 3 warnings. Review policy warnings: {POLICY_LINK.url}"
    )


def test_fingerprints_are_stable_and_ignore_the_text():
    plain = GitLabCodeQuality(_findings([PendingFile("a.c")], warnings=1)).findings()
    graded = GitLabCodeQuality(
        _findings([PendingFile("a.c", top_match=GPL)], warnings=5), grade_by_license=True
    ).findings()
    assert [f["fingerprint"] for f in plain] == [f["fingerprint"] for f in graded]
    assert plain[0]["fingerprint"] != plain[1]["fingerprint"]


def test_write_saves_a_json_array_and_returns_the_count(tmp_path):
    path = tmp_path / "report.json"
    count = GitLabCodeQuality(_findings([PendingFile("a.c")], warnings=1)).write(str(path))
    assert count == 2
    assert len(json.loads(path.read_text())) == 2
