"""The gate results builder: findings per gate, VEX, read errors, lookups and links."""

import json
import os
import threading
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from workbench_agent.api.exceptions import ApiError
from workbench_agent.services.gate_results import lookups
from workbench_agent.services.gate_results.builder import (
    add_details,
    build_summary,
)
from workbench_agent.services.gate_results.inputs import GateOptions, GateRead
from workbench_agent.services.gate_results.model import (
    GATE_APPROVALS,
    GATE_PENDING,
    GATE_POLICY,
    GATE_VULNERABILITIES,
    Location,
    Target,
)

from ..helpers import build_gate_results

#: Everything fails the job.
ALL = GateOptions(
    fail_on_pending=True,
    fail_on_policy=True,
    vuln_threshold="low",
    approval_fail_on=["rejected", "pending", "not_requested"],
)

GPL_MATCH = {
    "7": {
        "artifact": "op6",
        "version": "1.0",
        "author": "someone",
        "file_license": "GPL-2.0-only",
        "file_license_category": "strong_copyleft",
        "artifact_license": "GPL-2.0-or-later",
        "artifact_license_category": "STRONG_COPYLEFT",
        "match_type": "partial",
        "hits": "40 lines",
        "file": "drivers/vsf.c",
        "url": "https://github.com/x/op6",
    },
    "8": {"artifact": "second-best"},
}


def _read(
    status="ok",
    enabled=True,
    passed=True,
    count=0,
    items=(),
    suppressed=(),
    error="",
    by_source=None,
):
    return GateRead(
        status=status,
        enabled=enabled,
        passed=passed,
        count=count,
        items=list(items),
        suppressed=list(suppressed),
        error=error,
        by_source=by_source or {},
    )


def _reads(**overrides):
    reads = {gate: _read() for gate in (GATE_PENDING, GATE_POLICY, GATE_VULNERABILITIES)}
    reads[GATE_APPROVALS] = _read()
    reads.update(overrides)
    return reads


def _links():
    links = MagicMock()
    links.pending = {"url": "https://wb/pending", "message": "Review Pending IDs in Workbench"}
    links.policy = {"url": "https://wb/policy", "message": "Review policy warnings in Workbench"}
    links.identified = {"url": "https://wb/identified", "message": "View Identified Components"}
    links.dependencies = {"url": "https://wb/dependencies", "message": "View Dependencies"}
    links.vulnerabilities = {"url": "https://wb/vulns", "message": "Review Vulnerable Components"}
    links.project_components = {"url": "https://wb/components", "message": "Review approvals"}
    links.scan = {"url": "https://wb/scan", "message": "View this Scan in Workbench"}
    links.project_scans = {"url": "https://wb/projects", "message": "View this Project"}
    links.file.side_effect = lambda path: {"url": f"https://wb/file/{path}", "message": "Identify"}
    return links


def _matches(client, reads, scan_code="SCAN", source_root=None):
    """What the handler looks up and hands to the builder."""
    if client is None:
        return None
    return lookups.look_up_top_matches(client, scan_code, reads[GATE_PENDING].items, source_root)


def _build(reads=None, options=ALL, client=None, links=None, overall_passed=True):
    reads = reads or _reads()
    return build_gate_results(
        reads=reads,
        options=options,
        project=Target(name="Proj", code="PROJ"),
        scan=Target(name="Scan", code="SCAN", id=1),
        overall_passed=overall_passed,
        top_matches=_matches(client, reads),
        workbench_links=links,
        workbench_url="https://wb",
        workbench_version="2026.3.0",
        now=datetime(2026, 12, 14, 10, 0, tzinfo=timezone.utc),
    )


def _vuln(cve, severity, component="lib", version="1.0", vex=None):
    row = {"cve": cve, "severity": severity, "component_name": component, "version": version}
    if vex:
        row["vuln_exp_status"] = vex
    return row


# ------------------------------------------------------------ shape


def test_clean_scan_has_every_gate_ok_and_no_findings():
    results = _build()
    data = results.to_dict()

    assert list(data)[0] == "schema_version"
    assert data["schema_version"] == "1"
    assert data["generator"]["name"] == "workbench-agent"
    assert data["generated_at"] == "2026-12-14T10:00:00Z"
    assert data["workbench"] == {"url": "https://wb", "version": "2026.3.0"}
    assert data["project"] == {"name": "Proj", "code": "PROJ", "id": None, "url": ""}
    assert data["scan"] == {"name": "Scan", "code": "SCAN", "id": 1, "url": ""}
    assert set(data["gates"]) == {GATE_PENDING, GATE_POLICY, GATE_VULNERABILITIES, GATE_APPROVALS}
    assert all(g["status"] == "ok" for g in data["gates"].values())
    assert data["overall_passed"] is True
    assert data["findings"] == []
    assert data["rules"] == {}


def test_finding_fields_in_json():
    results = _build(_reads(**{GATE_PENDING: _read(count=1, items=["src/a.c"])}), links=_links())
    finding = results.to_dict()["findings"][0]

    assert set(finding) == {
        "id",
        "kind",
        "gate",
        "rule_id",
        "risk",
        "blocking",
        "title",
        "summary",
        "action",
        "message",
        "location",
        "component",
        "license",
        "links",
        "details",
    }
    assert finding["location"] == {"path": "src/a.c", "begin_line": 1, "end_line": None}
    assert finding["links"] == [{"url": "https://wb/file/src/a.c", "label": "Identify"}]
    assert finding["rule_id"] == "pending-identification/file"
    assert finding["summary"] == "This file has matches."
    assert finding["action"] == "Review it in Workbench."
    assert finding["message"] == (
        "This file has matches. [Review it in Workbench](https://wb/file/src/a.c)."
    )


def test_scan_and_project_urls_come_from_workbench_links():
    data = _build(links=_links()).to_dict()
    assert data["scan"]["url"] == "https://wb/scan"
    assert data["project"]["url"] == "https://wb/projects"


def test_rules_list_exactly_the_rules_findings_use():
    rows = [_vuln("CVE-1", "critical"), _vuln("CVE-2", "low", component="b")]
    reads = _reads(
        **{
            GATE_PENDING: _read(count=1, items=["src/a.c"]),
            GATE_VULNERABILITIES: _read(count=2, items=rows),
        }
    )
    data = _build(reads).to_dict()
    assert (
        set(data["rules"])
        == {f["rule_id"] for f in data["findings"]}
        == {
            "pending-identification/file",
            "vulnerability/critical",
            "vulnerability/low",
        }
    )
    assert data["rules"]["vulnerability/critical"]["name"] == (
        "Components with critical vulnerabilities"
    )


def test_snippet_summary_names_match_license_and_lines(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.c").write_bytes(b"int a;\nint b;\nint c;\n")
    match = {
        "3": {
            "artifact": "zlib",
            "version": "1.3",
            "match_type": "partial",
            "file_license": "Zlib",
            "highlighting": json.dumps(
                {"local_highlight": {"blocks": [{"byte_range": {"begin": 7, "end": 20}}]}}
            ),
        }
    }
    client = MagicMock()
    client.identification.get_matches.return_value = match
    reads = _reads(**{GATE_PENDING: _read(count=1, items=["src/a.c"])})
    results = build_gate_results(
        reads=reads,
        options=ALL,
        project=Target(name="Proj", code="PROJ"),
        scan=Target(name="Scan", code="SCAN", id=1),
        overall_passed=True,
        top_matches=_matches(client, reads, source_root=str(root)),
        source_root=str(root),
    )
    (finding,) = results.findings
    assert finding.rule_id == "pending-identification/snippet"
    assert finding.summary == "Part of this file matches zlib 1.3, licensed as Zlib."
    assert "**Matched lines**: 2–3" in finding.message


# ------------------------------------------------------------ pending files


def test_pending_file_finding_at_line_one_blocking_with_option():
    reads = _reads(**{GATE_PENDING: _read(enabled=True, passed=False, count=1, items=["src/a.c"])})
    (finding,) = _build(reads, GateOptions(fail_on_pending=True)).findings

    assert finding.kind == "pending_identification"
    assert finding.location == Location("src/a.c", 1, None)
    assert finding.blocking is True
    assert finding.risk == "low"  # no lookups without a client


@pytest.mark.parametrize(
    "options, gates",
    [
        (GateOptions(), set()),
        (GateOptions(fail_on_pending=True), {GATE_PENDING}),
        (GateOptions(fail_on_policy=True), {GATE_POLICY}),
        (GateOptions(vuln_threshold="high"), {GATE_VULNERABILITIES}),
        (GateOptions(vuln_threshold="critical"), set()),
        (GateOptions(approval_fail_on=["rejected"]), {GATE_APPROVALS}),
        (ALL, {GATE_PENDING, GATE_POLICY, GATE_VULNERABILITIES, GATE_APPROVALS}),
    ],
)
def test_findings_are_only_what_fails_the_job(options, gates):
    reads = _reads(
        **{
            GATE_PENDING: _read(count=1, items=["src/a.c"]),
            GATE_POLICY: _read(count=1, by_source={"files": 1}),
            GATE_VULNERABILITIES: _read(count=1, items=[_vuln("CVE-1", "high")]),
            GATE_APPROVALS: _read(count=4, items=APPROVAL_ROWS),
        }
    )
    findings = _build(reads, options).findings
    assert {f.gate for f in findings} == gates
    assert all(f.blocking for f in findings)
    assert options.can_fail is (options != GateOptions())


def test_ids_do_not_depend_on_options():
    reads = _reads(**{GATE_PENDING: _read(count=1, items=["src/a.c"])})
    alone = _build(reads, GateOptions(fail_on_pending=True)).findings[0]
    assert alone.id == _build(reads, ALL).findings[0].id


def test_copyleft_top_match_is_high_risk_and_named():
    client = MagicMock()
    client.identification.get_matches.return_value = GPL_MATCH
    reads = _reads(**{GATE_PENDING: _read(count=1, items=["src/a.c"])})
    results = _build(reads, client=client)
    (finding,) = results.findings

    assert finding.risk == "high"
    assert finding.component.name == "op6"
    assert finding.license.identifier == "GPL-2.0-only"
    assert finding.license.category == "STRONG_COPYLEFT"
    assert finding.details["top_match"].matched_file == "drivers/vsf.c"
    assert "GPL-2.0-only (STRONG_COPYLEFT)" in finding.message
    assert results.gates[GATE_PENDING].top_matches_looked_up == 1


def test_lookups_capped_and_failures_reported_without_match(monkeypatch):
    monkeypatch.setattr(lookups, "TOP_MATCH_LIMIT", 3)
    client = MagicMock()

    def get_matches(scan_code, path):
        if path == "b.c":
            raise ApiError("boom")
        return GPL_MATCH

    client.identification.get_matches.side_effect = get_matches
    paths = ["a.c", "b.c", "c.c", "d.c", "e.c"]
    results = _build(_reads(**{GATE_PENDING: _read(count=5, items=paths)}), client=client)
    risks = {f.location.path: f.risk for f in results.findings}

    assert client.identification.get_matches.call_count == 3
    assert risks == {"a.c": "high", "b.c": "low", "c.c": "high", "d.c": "low", "e.c": "low"}
    assert results.gates[GATE_PENDING].top_matches_looked_up == 3


def test_lookups_run_in_parallel():
    started = threading.Barrier(2, timeout=5)
    client = MagicMock()

    def get_matches(scan_code, path):
        started.wait()  # deadlocks unless two lookups run at once
        return {}

    client.identification.get_matches.side_effect = get_matches
    _build(_reads(**{GATE_PENDING: _read(count=2, items=["a.c", "b.c"])}), client=client)


def test_legacy_workbench_links_pending_list():
    links = _links()
    links.file.side_effect = lambda path: links.pending
    reads = _reads(**{GATE_PENDING: _read(count=1, items=["a.c"])})
    (finding,) = _build(reads, links=links).findings
    assert finding.links[0].url == "https://wb/pending"


# ------------------------------------------------------------ policy


def test_policy_findings_one_per_source():
    split = {"files": 51, "dependencies": 522}
    reads = _reads(**{GATE_POLICY: _read(enabled=True, passed=False, count=573, by_source=split)})
    findings = _build(reads, GateOptions(fail_on_policy=True), links=_links()).findings
    by_rule = {f.rule_id: f for f in findings}

    assert set(by_rule) == {"policy-warning/files", "policy-warning/dependencies"}
    files = by_rule["policy-warning/files"]
    assert files.title == "Identified files with policy warnings"
    assert files.summary == "51 files have policy warnings."
    assert files.details == {"source": "files", "count": 51}
    assert [link.url for link in files.links] == ["https://wb/identified"]
    dependencies = by_rule["policy-warning/dependencies"]
    assert dependencies.title == "Dependencies with policy warnings"
    assert dependencies.summary == "522 dependencies have policy warnings."
    assert [link.url for link in dependencies.links] == ["https://wb/dependencies"]
    assert all(f.location is None and f.blocking and f.risk == "medium" for f in findings)


def test_one_source_one_finding():
    reads = _reads(**{GATE_POLICY: _read(count=1, by_source={"files": 1, "dependencies": 0})})
    (finding,) = _build(reads, links=_links()).findings
    assert finding.summary == "1 file has policy warnings."


def test_policy_total_without_a_split():
    (finding,) = _build(_reads(**{GATE_POLICY: _read(count=3)}), links=_links()).findings
    assert finding.rule_id == "policy-warning"
    assert finding.title == "License policy warnings"
    assert finding.summary == "This scan has 3 policy warnings."
    assert finding.details == {"source": "all", "count": 3}
    assert [link.url for link in finding.links] == ["https://wb/policy"]


# ------------------------------------------------------------ vulnerabilities


def test_one_finding_per_severity_with_each_component_under_its_highest():
    rows = [
        _vuln("CVE-1", "medium"),
        _vuln("CVE-2", "critical"),
        _vuln("CVE-3", "low", component="other", version="2"),
        _vuln("CVE-4", "critical", component="third", version="3"),
    ]
    reads = _reads(**{GATE_VULNERABILITIES: _read(count=4, items=rows)})
    findings = _build(reads, GateOptions(vuln_threshold="high"), links=_links()).findings
    by_severity = {f.details["severity"]: f for f in findings}

    assert set(by_severity) == {"critical"}  # low is under the threshold
    critical = by_severity["critical"]
    assert critical.title == "Components with critical vulnerabilities"
    assert critical.risk == "critical"
    assert critical.blocking is True
    assert critical.location is None
    assert [c["name"] for c in critical.details["components"]] == ["lib", "third"]
    assert "- lib 1.0: 1 critical, 1 medium" in critical.message
    assert critical.summary == "2 components have critical vulnerabilities: lib 1.0 and third 3."
    assert critical.action == "Review them in Workbench."
    assert critical.links[0].url == "https://wb/vulns"
    assert [c["cve"] for c in critical.details["components"][0]["cves"]] == ["CVE-2", "CVE-1"]


def test_vex_suppressed_cves_counted_in_their_severity_group():
    counted = [_vuln("CVE-1", "critical")]
    suppressed = [_vuln(f"CVE-S{i}", "critical", component=f"c{i}", vex="not_affected")
                  for i in range(54)]  # fmt: skip
    reads = _reads(**{GATE_VULNERABILITIES: _read(count=1, items=counted, suppressed=suppressed)})
    (finding,) = _build(reads, GateOptions(vuln_threshold="high")).findings

    assert finding.details["suppressed_by_vex"] == 54
    assert "54 Critical CVEs are suppressed by VEX." in finding.message
    assert [c["name"] for c in finding.details["components"]] == ["lib"]


def test_a_severity_that_vex_emptied_has_no_finding():
    counted = [_vuln("CVE-1", "low")]
    suppressed = [
        _vuln("CVE-2", "critical", vex="not_affected"),
        _vuln("CVE-3", "high", component="x", vex="false_positive"),
        _vuln("CVE-4", "low", component="y", vex="not_affected"),
    ]
    reads = _reads(**{GATE_VULNERABILITIES: _read(count=1, items=counted, suppressed=suppressed)})
    results = _build(reads)
    (low,) = results.findings

    assert low.risk == "low"
    assert "1 Low CVE is suppressed by VEX." in low.message
    assert low.details["components"][0]["cves"][-1]["suppressed"] is True
    assert results.gates[GATE_VULNERABILITIES].suppressed_by_vex == 3


def test_cve_scores_and_group_summary():
    rows = [
        {**_vuln("CVE-1", "critical"), "base_score": "9.8", "cvss_version": "3.1",
         "vector_string": "CVSS:3.1/AV:N", "epss_score": 0.5, "has_kev": 1},
        {**_vuln("CVE-2", "critical", component="b"), "base_score": "9.1"},
        _vuln("CVE-3", "critical", component="c"),
        _vuln("CVE-4", "critical", component="d"),
    ]  # fmt: skip
    suppressed = [{**_vuln("CVE-9", "critical", component="e", vex="resolved"), "base_score": "10"}]
    reads = _reads(**{GATE_VULNERABILITIES: _read(count=4, items=rows, suppressed=suppressed)})
    (finding,) = _build(reads).findings
    by_name = {c["name"]: c for c in finding.details["components"]}
    lib = by_name["lib"]
    assert lib["cves"][0] == {
        "cve": "CVE-1",
        "severity": "critical",
        "base_score": 9.8,
        "cvss_version": "3.1",
        "vector": "CVSS:3.1/AV:N",
        "epss_score": 0.5,
        "kev": True,
        "vex_state": "",
        "suppressed": False,
    }
    assert lib["max_base_score"] == 9.8 and lib["kev"] is True
    assert finding.details["max_base_score"] == 9.8  # the suppressed 10 is not counted
    unscored = by_name["c"]
    assert unscored["max_base_score"] is None and unscored["kev"] is False
    assert finding.rule_id == "vulnerability/critical"
    assert finding.summary == (
        "4 components have critical vulnerabilities: b 1.0, c 1.0, d 1.0 and 1 more."
    )
    assert "1 Critical CVE is suppressed by VEX." in finding.message


def test_vulnerability_fingerprint_changes_with_its_components_only():
    one = [_vuln("CVE-1", "high")]
    two = one + [_vuln("CVE-2", "high", component="new")]

    def finding(rows, threshold="low"):
        reads = _reads(**{GATE_VULNERABILITIES: _read(count=len(rows), items=rows)})
        return _build(reads, GateOptions(vuln_threshold=threshold)).findings[0]

    assert finding(one).id == finding(one, "high").id
    assert finding(one).id != finding(two).id


def test_unscored_vulnerabilities_never_fail_the_job():
    reads = _reads(**{GATE_VULNERABILITIES: _read(count=1, items=[_vuln("CVE-1", None)])})
    results = _build(reads, GateOptions(vuln_threshold="low"))
    assert results.findings == []
    assert results.gates[GATE_VULNERABILITIES].breakdown == {"unscored": 1}


def test_component_message_is_capped():
    rows = [_vuln(f"CVE-{i}", "high", component=f"c{i:02}") for i in range(25)]
    reads = _reads(**{GATE_VULNERABILITIES: _read(count=25, items=rows)})
    (finding,) = _build(reads).findings
    assert "... and 5 more." in finding.message
    assert len(finding.details["components"]) == 25


# ------------------------------------------------------------ approvals

APPROVAL_ROWS = [
    {"id": 1, "name": "openssl", "version": "1.1.1", "approval_status": "rejected",
     "approver_username": "jdoe", "approval_comment": "GPL not allowed"},
    {"id": 2, "name": "zlib", "version": "1.3", "approval_status": "approved"},
    {"id": 3, "name": "curl", "version": "8.0"},
    {"id": 4, "name": "jq", "version": "1.7", "approval_status": "pending"},
]  # fmt: skip


def test_a_rejected_component_says_why_and_what_to_do():
    reads = _reads(**{GATE_APPROVALS: _read(count=4, items=APPROVAL_ROWS)})
    (rejected,) = _build(reads, GateOptions(approval_fail_on=["rejected"]), links=_links()).findings

    assert rejected.title == "Rejected component: openssl 1.1.1"
    assert rejected.summary == (
        'openssl 1.1.1 is rejected for use in this project: "GPL not allowed".'
    )
    assert rejected.action == "Remove or replace it."
    assert rejected.message == (
        f"{rejected.summary} Remove or replace it. [View in Workbench](https://wb/components)"
    )
    assert rejected.risk == "high" and rejected.blocking is True
    assert (rejected.component.name, rejected.component.version) == ("openssl", "1.1.1")
    assert rejected.rule_id == "component-approval/rejected"
    assert rejected.details == {
        "status": "rejected",
        "components": [
            {
                "name": "openssl",
                "version": "1.1.1",
                "approver": "jdoe",
                "comment": "GPL not allowed",
            }
        ],
    }


def _approval_findings(*rows, fail_on=("rejected", "pending")):
    rows = [{"name": n, "version": "1", **row} for n, row in rows]
    reads = _reads(**{GATE_APPROVALS: _read(count=len(rows), items=rows)})
    return _build(reads, GateOptions(approval_fail_on=list(fail_on)), links=_links()).findings


def test_each_rejected_component_has_a_finding_and_other_statuses_share_one():
    rejected, pending = {"approval_status": "rejected"}, {"approval_status": "pending"}
    findings = _approval_findings(
        ("b", rejected), ("a", rejected), *((f"p{i}", pending) for i in range(4))
    )
    assert [f.summary for f in findings] == [
        "a 1 is rejected for use in this project.",
        "b 1 is rejected for use in this project.",
        "4 components are pending approval: p0 1, p1 1, p2 1 and 1 more.",
    ]
    assert len({f.id for f in findings}) == 3
    assert "- p3 1" in findings[-1].message


def test_an_unknown_version_is_left_out_of_the_text():
    (finding,) = _approval_findings(("a", {"approval_status": "rejected", "version": "N/A"}))
    assert finding.summary == "a is rejected for use in this project."
    assert finding.component.version == "N/A"


@pytest.mark.parametrize(
    "match, summary",
    [
        ({"artifact": "zlib", "version": "1.3"}, "This file matches zlib 1.3."),
        ({"artifact": "zlib", "file_license": "N/A"}, "This file matches zlib."),
        ({"artifact": "a", "artifact_license": "MIT"}, "This file matches a, licensed as MIT."),
        ({"artifact": "", "file_license": "MIT"}, "This file has matches."),
    ],
)
def test_a_pending_files_text_leaves_out_what_is_not_known(match, summary):
    client = MagicMock()
    client.identification.get_matches.return_value = {"1": match}
    (finding,) = _build(
        _reads(**{GATE_PENDING: _read(count=1, items=["a.c"])}), client=client
    ).findings
    assert finding.summary == summary


def test_a_component_listed_twice_has_one_finding():
    """GitLab needs each fingerprint to be unique."""
    row = ("a", {"approval_status": "rejected"})
    assert len(_approval_findings(row, row)) == 1


def test_a_long_reason_is_one_short_line_and_names_no_approver():
    row = {
        "approval_status": "rejected",
        "approval_comment": "Not allowed.\nSee " + "x" * 500,
        "approver_username": "jdoe",
    }
    (finding,) = _approval_findings(("a", row))
    assert 'project: "Not allowed. See xxx' in finding.summary
    assert finding.summary.endswith('x…".') and len(finding.summary) < 260
    assert "jdoe" not in finding.summary + finding.message + finding.title
    assert finding.details["components"][0]["comment"] == row["approval_comment"]


def test_unrequested_approvals_link_the_scan_list_where_they_are_requested():
    (finding,) = _approval_findings(
        ("a", {"approval_status": "not_requested"}), fail_on=["not_requested"]
    )
    assert finding.links[0].url == "https://wb/projects"


def test_pending_approvals_are_low_risk():
    reads = _reads(**{GATE_APPROVALS: _read(count=4, items=APPROVAL_ROWS)})
    (pending,) = _build(reads, GateOptions(approval_fail_on=["pending"])).findings
    assert pending.title == "Components pending approval"
    assert pending.risk == "low"


def test_not_requested_components_when_gated():
    reads = _reads(**{GATE_APPROVALS: _read(count=4, items=APPROVAL_ROWS)})
    options = GateOptions(approval_fail_on=["rejected", "not_requested"])
    by_status = {f.details["status"]: f for f in _build(reads, options).findings}

    finding = by_status["not_requested"]
    assert finding.title == "Components without an approval request"
    assert finding.blocking is True
    assert finding.summary.startswith("1 component has no approval request: ")
    assert finding.action == "Request approval in Workbench."


def test_unsupported_approvals_gate_has_no_finding():
    reads = _reads(**{GATE_APPROVALS: _read(status="not_supported")})
    results = _build(reads)
    assert results.gates[GATE_APPROVALS].status == "not_supported"
    assert results.findings == []


# ------------------------------------------------------------ read errors


def test_failed_read_is_a_check_error_when_enforced():
    reads = _reads(
        **{
            GATE_POLICY: _read(status="failed", passed=False, error="Unable to verify"),
            GATE_PENDING: _read(status="failed", enabled=False, error="down"),
        }
    )
    results = _build(reads, GateOptions(fail_on_policy=True), links=_links())
    (error,) = results.findings

    assert results.gates[GATE_PENDING].status == results.gates[GATE_POLICY].status == "failed"
    assert error.kind == "check_error"
    assert error.details["gate"] == GATE_POLICY
    assert error.blocking is True
    assert error.location is None


# ------------------------------------------------------------ snippet lines


def _snippet_client(row, matched_lines=None):
    client = MagicMock()
    client.identification.get_matches.return_value = {"74": row}
    client.identification.get_matched_content.return_value = matched_lines or {}
    return client


def _highlighted(*blocks, match_type="partial"):
    highlight = {
        "local_highlight": {"blocks": [{"byte_range": {"begin": b, "end": e}} for b, e in blocks]}
    }
    return {"artifact": "ofp", "match_type": match_type, "highlighting": json.dumps(highlight)}


def _pending_reads(path="src/a.c"):
    return _reads(**{GATE_PENDING: _read(count=1, items=[path])})


@pytest.fixture
def checkout(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.c").write_text("".join(f"line {n:02}\n" for n in range(1, 11)))
    return tmp_path


def _build_from(client, root):
    reads = _pending_reads()
    return build_gate_results(
        reads=reads,
        options=ALL,
        project=Target(name="P", code="P"),
        scan=Target(name="S", code="S"),
        overall_passed=True,
        top_matches=_matches(client, reads, "S", str(root)),
        source_root=str(root),
    ).findings[0]


def test_snippet_located_at_its_first_block_from_highlighting(checkout):
    client = _snippet_client(_highlighted((16, 32), (56, 64)))
    finding = _build_from(client, checkout)

    assert finding.location == Location("src/a.c", 3, 4)
    assert finding.details["matched_ranges"] == [
        {"begin_line": 3, "end_line": 4},
        {"begin_line": 8, "end_line": 8},
    ]
    assert finding.details["line_source"] == "highlighting"
    assert "**Matched lines**: 3–4, 8" in finding.message
    client.identification.get_matched_content.assert_not_called()


def test_snippet_falls_back_to_local_matched_lines(tmp_path):
    lines = {"local_file": {"20": "20", "21": "21"}, "mirror_file": {"5": "5"}}
    client = _snippet_client({**_highlighted((0, 8)), "id": "74"}, lines)
    finding = _build_from(client, tmp_path)  # file not in this checkout

    client.identification.get_matched_content.assert_called_once_with("S", "src/a.c", "74")
    assert finding.location == Location("src/a.c", 20, 21)
    assert finding.details["line_source"] == "matched_lines"


def test_snippet_without_local_lines_stays_at_line_one(tmp_path):
    client = _snippet_client(_highlighted(), {"local_file": [], "mirror_file": {"5": "5"}})
    finding = _build_from(client, tmp_path)

    assert finding.location == Location("src/a.c", 1, None)
    assert finding.details["line_source"] == "unavailable"
    assert finding.details["matched_ranges"] == []


def test_matched_lines_error_stays_at_line_one(tmp_path):
    client = _snippet_client(_highlighted())
    client.identification.get_matched_content.side_effect = ApiError("no")
    finding = _build_from(client, tmp_path)
    assert finding.location.begin_line == 1
    assert finding.details["line_source"] == "unavailable"


def test_full_match_needs_no_line_lookup(checkout):
    client = _snippet_client(_highlighted((16, 32), match_type="full"))
    finding = _build_from(client, checkout)

    assert finding.location == Location("src/a.c", 1, None)
    assert "line_source" not in finding.details
    client.identification.get_matched_content.assert_not_called()


# ------------------------------------------------------------ blind-scan paths


def test_blind_scan_paths_are_made_repository_relative(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.c").write_text("int a;\n")
    stored = str(os.path.realpath(root)).lstrip("/") + "/src/a.c"
    reads = _reads(**{GATE_PENDING: _read(count=1, items=[stored])})
    results = build_gate_results(
        reads=reads,
        options=ALL,
        project=Target(name="Proj", code="PROJ"),
        scan=Target(name="Scan", code="SCAN", id=1),
        overall_passed=True,
        workbench_links=_links(),
        source_root=str(root),
    )
    (finding,) = results.findings

    assert finding.location.path == "src/a.c"
    assert finding.title == "Matches to review: src/a.c"
    assert finding.details["workbench_path"] == stored
    assert finding.links[0].url == f"https://wb/file/{stored}"  # Workbench keeps its own path


# ---------------------------------------------------------- gate entries


def test_every_finding_names_its_gate():
    reads = _reads(
        **{
            GATE_PENDING: _read(count=1, items=["a.c"]),
            GATE_POLICY: _read(status="failed", error="timeout"),
            GATE_VULNERABILITIES: _read(count=1, items=[_vuln("CVE-1", "HIGH")]),
            GATE_APPROVALS: _read(count=4, items=APPROVAL_ROWS),
        }
    )
    gates = {(f.kind, f.gate) for f in _build(reads).findings}
    assert gates == {
        ("pending_identification", GATE_PENDING),
        ("check_error", GATE_POLICY),
        ("vulnerability", GATE_VULNERABILITIES),
        ("component_approval", GATE_APPROVALS),
    }


def test_gate_summaries_actions_and_links():
    reads = _reads(
        **{
            GATE_PENDING: _read(count=2, items=["a.c", "b.c"]),
            GATE_POLICY: _read(count=3),
            GATE_VULNERABILITIES: _read(
                count=3,
                items=[_vuln("CVE-1", "CRITICAL"), _vuln("CVE-2", "HIGH"), _vuln("CVE-3", "HIGH")],
                suppressed=[_vuln("CVE-4", "LOW", vex="not_affected")],
            ),
            GATE_APPROVALS: _read(count=4, items=APPROVAL_ROWS),
        }
    )
    gates = _build(reads, links=_links()).gates

    assert gates[GATE_PENDING].summary == "2 files have matches to review."
    assert gates[GATE_POLICY].summary == "This scan has 3 policy warnings."
    assert gates[GATE_VULNERABILITIES].summary == "1 component has vulnerabilities: 1 critical."
    assert gates[GATE_VULNERABILITIES].count == 3
    assert gates[GATE_VULNERABILITIES].suppressed_by_vex == 1
    assert {entry.action for entry in gates.values()} == {"Review them in Workbench."}
    assert [link.url for link in gates[GATE_PENDING].links] == ["https://wb/pending"]
    assert [link.url for link in gates[GATE_APPROVALS].links] == ["https://wb/components"]


def _vuln_gate(items, suppressed=()):
    read = _read(count=len(items), items=items, suppressed=suppressed)
    return _build(_reads(**{GATE_VULNERABILITIES: read})).gates[GATE_VULNERABILITIES]


def test_vulnerability_summary_counts_each_component_once_by_worst_severity():
    entry = _vuln_gate(
        [
            _vuln("CVE-1", "CRITICAL", component="a"),
            _vuln("CVE-2", "MEDIUM", component="a"),
            _vuln("CVE-3", "HIGH", component="b"),
            _vuln("CVE-4", "HIGH", component="b"),
            _vuln("CVE-5", None, component="c"),
        ]
    )
    assert entry.summary == "3 components have vulnerabilities: 1 critical, 1 high, 1 unscored."
    assert entry.breakdown == {"critical": 1, "high": 1, "unscored": 1}
    assert entry.risk == "critical"


def test_vulnerability_summary_is_empty_when_vex_suppressed_everything():
    entry = _vuln_gate([], [_vuln("CVE-1", "HIGH", vex="fixed")])
    assert (entry.summary, entry.action, entry.breakdown) == ("", "", {})
    assert entry.suppressed_by_vex == 1


@pytest.mark.parametrize(
    "statuses, summary, action, risk",
    [
        (["pending"], "1 component is pending approval.", "Review it in Workbench.", "low"),
        (["pending"] * 4, "4 components are pending approval.", "Review them in Workbench.", "low"),
        (
            ["rejected"],
            "1 component is rejected for use in this project.",
            "Review it in Workbench.",
            "high",
        ),
        ([None, None], "2 components have no approval request.", "Review them in Workbench.", "low"),
        (["approved", "approved"], "2 components are approved.", "", "info"),
        (["on_hold"], "1 component is on hold.", "Review it in Workbench.", "low"),
        (
            ["approved", "on_hold", "not_requested", "pending", "rejected", "approved"],
            "6 components: 1 rejected, 1 pending approval, 1 without an approval request, "
            "1 on hold, 2 approved.",
            "Review them in Workbench.",
            "high",
        ),
        (["approved", "pending"], "2 components: 1 pending approval, 1 approved.",
         "Review it in Workbench.", "low"),
    ],
)  # fmt: skip
def test_approvals_summary_gives_every_status(statuses, summary, action, risk):
    rows = [{"name": f"c{i}", "version": "1", "approval_status": s} for i, s in enumerate(statuses)]
    reads = _reads(**{GATE_APPROVALS: _read(count=len(rows), items=rows)})
    entry = _build(reads).gates[GATE_APPROVALS]
    assert (entry.summary, entry.action, entry.risk) == (summary, action, risk)
    assert sum(entry.breakdown.values()) == len(rows)


def test_one_pending_file_is_singular():
    entry = _build(_reads(**{GATE_PENDING: _read(count=1, items=["a.c"])})).gates[GATE_PENDING]
    assert entry.summary == "1 file has matches to review."
    assert entry.action == "Review it in Workbench."


@pytest.mark.parametrize("passed", [True, False])
def test_unsupported_gate_says_what_to_do_only_when_it_fails(passed):
    read = _read(status="not_supported", enabled=not passed, passed=passed)
    entry = _build(_reads(**{GATE_APPROVALS: read}), links=_links()).gates[GATE_APPROVALS]
    assert entry.summary == "This Workbench version cannot check component approvals."
    assert entry.action == (
        "" if passed else "Upgrade Workbench, or remove --fail-on-approval-status."
    )


def test_summaries_need_no_findings():
    """The summary step gives the same entries on its own, and details do not change them."""
    reads = _reads(
        **{
            GATE_PENDING: _read(count=2, items=["a.c", "b.c"]),
            GATE_VULNERABILITIES: _read(count=1, items=[_vuln("CVE-1", "HIGH")]),
            GATE_APPROVALS: _read(count=4, items=APPROVAL_ROWS),
        }
    )
    target = Target(name="Proj", code="PROJ")
    summary = build_summary(reads=reads, project=target, scan=target, overall_passed=True)
    assert summary.findings == [] and summary.rules == {}

    detailed = add_details(summary, reads=reads, options=ALL)
    assert detailed.findings and detailed.gates == summary.gates
    assert summary.findings == []


def test_gate_without_findings_has_no_summary():
    gates = _build(links=_links()).gates
    assert all(entry.summary == "" for entry in gates.values())


def test_failed_gate_summary_says_why_and_links_the_scan():
    reads = _reads(**{GATE_VULNERABILITIES: _read(status="failed", error="timeout")})
    entry = _build(reads, links=_links()).gates[GATE_VULNERABILITIES]
    assert entry.summary == "Vulnerabilities could not be checked: timeout."
    assert entry.action == "Re-run the job. If it fails again, check Workbench."
    assert [link.url for link in entry.links] == ["https://wb/scan"]


def test_without_top_matches_pending_files_are_low_risk():
    reads = _reads(**{GATE_PENDING: _read(count=1, items=["a.c"]), GATE_POLICY: _read(count=2)})
    results = _build(reads)

    assert results.gates[GATE_PENDING].top_matches_looked_up == 0
    assert {f.risk for f in results.findings if f.gate == GATE_PENDING} == {"low"}


@pytest.mark.parametrize(
    "by_source, summary, urls",
    [
        (
            {"files": 51, "dependencies": 522},
            "51 files and 522 dependencies have policy warnings.",
            ["https://wb/identified", "https://wb/dependencies"],
        ),
        (
            {"files": 81, "dependencies": 0},
            "81 files have policy warnings.",
            ["https://wb/identified"],
        ),
        (
            {"files": 0, "dependencies": 522},
            "522 dependencies have policy warnings.",
            ["https://wb/dependencies"],
        ),
        ({}, "This scan has 573 policy warnings.", ["https://wb/policy"]),
    ],
)
def test_policy_gate_split_by_source(by_source, summary, urls):
    count = sum(by_source.values()) or 573
    reads = _reads(**{GATE_POLICY: _read(count=count, by_source=by_source)})
    results = _build(reads, links=_links())
    entry = results.gates[GATE_POLICY]
    findings = [f for f in results.findings if f.gate == GATE_POLICY]

    assert entry.summary == summary
    assert entry.breakdown == {s: n for s, n in by_source.items() if n}
    assert [link.url for link in entry.links] == urls
    assert {p.id for p in entry.parts} == {f.id for f in findings if f.details["source"] != "all"}
    assert sorted(link.url for f in findings for link in f.links) == sorted(urls)


def test_policy_links_are_labelled_by_source():
    reads = _reads(**{GATE_POLICY: _read(count=3, by_source={"files": 1, "dependencies": 2})})
    links = _build(reads, links=_links()).gates[GATE_POLICY].links
    assert [link.label for link in links] == [
        "Review policy warnings in identified files",
        "Review policy warnings in dependencies",
    ]
