"""The gate results builder: findings per gate, VEX, read errors, lookups and links."""

import json
import threading
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from workbench_agent.api.exceptions import ApiError
from workbench_agent.services.gate_results import builder
from workbench_agent.services.gate_results.builder import (
    GateOptions,
    GateRead,
    build_gate_results,
    write_gate_results,
)
from workbench_agent.services.gate_results.model import (
    GATE_APPROVALS,
    GATE_PENDING,
    GATE_POLICY,
    GATE_VULNERABILITIES,
    Location,
    Target,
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


def _read(status="ok", enabled=False, passed=True, count=0, items=(), suppressed=(), error=""):
    return GateRead(
        status=status,
        enabled=enabled,
        passed=passed,
        count=count,
        items=list(items),
        suppressed=list(suppressed),
        error=error,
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
    links.vulnerabilities = {"url": "https://wb/vulns", "message": "Review Vulnerable Components"}
    links.project_components = {"url": "https://wb/components", "message": "Review approvals"}
    links.scan = {"url": "https://wb/scan", "message": "View this Scan in Workbench"}
    links.file.side_effect = lambda path: {"url": f"https://wb/file/{path}", "message": "Identify"}
    return links


def _build(reads=None, options=None, client=None, links=None, overall_passed=True):
    return build_gate_results(
        reads=reads or _reads(),
        options=options or GateOptions(),
        project=Target(name="Proj", code="PROJ"),
        scan=Target(name="Scan", code="SCAN", id=1),
        overall_passed=overall_passed,
        client=client,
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
    assert data["project"] == {"name": "Proj", "code": "PROJ", "id": None}
    assert data["scan"] == {"name": "Scan", "code": "SCAN", "id": 1}
    assert set(data["gates"]) == {GATE_PENDING, GATE_POLICY, GATE_VULNERABILITIES, GATE_APPROVALS}
    assert all(g["status"] == "ok" for g in data["gates"].values())
    assert data["overall_passed"] is True
    assert data["findings"] == []


def test_finding_fields_in_json():
    results = _build(_reads(**{GATE_PENDING: _read(count=1, items=["src/a.c"])}), links=_links())
    finding = results.to_dict()["findings"][0]

    assert set(finding) == {
        "id",
        "kind",
        "risk",
        "blocking",
        "title",
        "message",
        "location",
        "component",
        "license",
        "links",
        "details",
    }
    assert finding["location"] == {"path": "src/a.c", "begin_line": 1, "end_line": None}
    assert finding["links"] == [{"url": "https://wb/file/src/a.c", "label": "Identify"}]


def test_write_gate_results_creates_the_directory(tmp_path):
    path = tmp_path / "out" / "results.json"
    write_gate_results(_build(), str(path))
    assert json.loads(path.read_text())["schema_version"] == "1"


# ------------------------------------------------------------ pending files


def test_pending_file_finding_at_line_one_blocking_with_option():
    reads = _reads(**{GATE_PENDING: _read(enabled=True, passed=False, count=1, items=["src/a.c"])})
    (finding,) = _build(reads, GateOptions(fail_on_pending=True)).findings

    assert finding.kind == "pending_identification"
    assert finding.location == Location("src/a.c", 1, None)
    assert finding.blocking is True
    assert finding.risk == "low"  # no lookups without a client


def test_fingerprint_does_not_depend_on_options():
    reads = _reads(**{GATE_PENDING: _read(count=1, items=["src/a.c"])})
    enforced = _build(reads, GateOptions(fail_on_pending=True)).findings[0]
    advisory = _build(reads, GateOptions()).findings[0]

    assert enforced.blocking != advisory.blocking
    assert enforced.id == advisory.id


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


def test_lookups_capped_and_failures_reported_without_match(monkeypatch, capsys):
    monkeypatch.setattr(builder, "TOP_MATCH_LIMIT", 3)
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
    assert "could not be fetched for 1 pending file" in capsys.readouterr().out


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


POLICY_RULES = {
    "policy_warnings_list": [
        {
            "id": 12,
            "type": "license_category",
            "license_category": "WEAK_COPYLEFT",
            "license_info": None,
            "action": "generate_warning",
            "findings": 2,
        },
        {
            "id": 13,
            "type": "license",
            "license_category": None,
            "license_info": {"rule_lic_identifier": "GPL-3.0-only"},
            "findings": 1,
        },
        {"id": 14, "type": "license", "findings": 0},
    ]
}


def test_policy_findings_per_rule_with_findings():
    client = MagicMock()
    client.policy.get_scan_policy_warnings_info_all.return_value = POLICY_RULES
    reads = _reads(**{GATE_POLICY: _read(enabled=True, passed=False, count=3)})
    findings = _build(reads, GateOptions(fail_on_policy=True), client=client, links=_links())

    titles = sorted(f.title for f in findings.findings)
    assert titles == [
        "License policy warning: GPL-3.0-only (1 finding)",
        "License policy warning: WEAK_COPYLEFT (2 findings)",
    ]
    assert all(f.location is None and f.blocking and f.risk == "medium" for f in findings.findings)
    assert all(f.links[0].url == "https://wb/policy" for f in findings.findings)


def test_policy_total_when_rules_cannot_be_read():
    client = MagicMock()
    client.policy.get_scan_policy_warnings_info_all.side_effect = ApiError("no")
    (finding,) = _build(_reads(**{GATE_POLICY: _read(count=3)}), client=client).findings

    assert finding.title == "License policy warnings: 3"
    assert finding.location is None
    assert finding.blocking is False


def test_no_policy_call_without_warnings():
    client = MagicMock()
    _build(client=client)
    client.policy.get_scan_policy_warnings_info_all.assert_not_called()


# ------------------------------------------------------------ vulnerabilities


def test_one_finding_per_component_with_highest_risk():
    rows = [
        _vuln("CVE-1", "medium"),
        _vuln("CVE-2", "critical"),
        _vuln("CVE-3", "low", component="other", version="2"),
    ]
    reads = _reads(**{GATE_VULNERABILITIES: _read(count=3, items=rows)})
    findings = _build(reads, GateOptions(vuln_threshold="high")).findings
    by_component = {f.component.name: f for f in findings}

    lib = by_component["lib"]
    assert lib.risk == "critical"
    assert lib.blocking is True
    assert [c["cve"] for c in lib.details["cves"]] == ["CVE-2", "CVE-1"]
    assert lib.location is None
    assert by_component["other"].blocking is False
    assert by_component["other"].risk == "low"


def test_vex_suppressed_cves_listed_but_not_counted():
    counted = [_vuln("CVE-1", "low")]
    suppressed = [_vuln("CVE-2", "critical", vex="not_affected")]
    reads = _reads(**{GATE_VULNERABILITIES: _read(count=1, items=counted, suppressed=suppressed)})
    (finding,) = _build(reads, GateOptions(vuln_threshold="high")).findings

    assert finding.risk == "low"
    assert finding.blocking is False
    assert finding.details["cves"][-1] == {
        "cve": "CVE-2",
        "severity": "critical",
        "vex_state": "not_affected",
        "suppressed": True,
    }


def test_component_with_only_suppressed_cves_has_no_finding():
    suppressed = [_vuln("CVE-2", "critical", vex="not_affected")]
    reads = _reads(**{GATE_VULNERABILITIES: _read(count=0, suppressed=suppressed)})
    assert _build(reads).findings == []


def test_unscored_vulnerability_is_info():
    reads = _reads(**{GATE_VULNERABILITIES: _read(count=1, items=[_vuln("CVE-1", None)])})
    (finding,) = _build(reads, GateOptions(vuln_threshold="low")).findings
    assert finding.risk == "info"
    assert finding.blocking is False


# ------------------------------------------------------------ approvals


def test_unapproved_components_only():
    rows = [
        {"id": 1, "name": "openssl", "version": "1.1.1", "approval_status": "rejected",
         "approver_username": "jdoe", "approval_comment": "GPL not allowed"},
        {"id": 2, "name": "zlib", "version": "1.3", "approval_status": "approved"},
        {"id": 3, "name": "curl", "version": "8.0"},
    ]  # fmt: skip
    reads = _reads(**{GATE_APPROVALS: _read(count=3, items=rows)})
    findings = _build(reads, GateOptions(approval_fail_on=["rejected"]), links=_links()).findings
    by_name = {f.component.name: f for f in findings}

    assert set(by_name) == {"openssl", "curl"}
    assert by_name["openssl"].risk == "high"
    assert by_name["openssl"].blocking is True
    assert by_name["openssl"].details["approval"] == {
        "status": "rejected",
        "approver": "jdoe",
        "comment": "GPL not allowed",
    }
    assert by_name["curl"].risk == "low"
    assert by_name["curl"].blocking is False
    assert by_name["curl"].title == "Component not requested: curl 8.0"
    assert by_name["curl"].links[0].url == "https://wb/components"


def test_unsupported_approvals_gate_has_no_finding():
    reads = _reads(**{GATE_APPROVALS: _read(status="not_supported")})
    results = _build(reads)
    assert results.gates[GATE_APPROVALS].status == "not_supported"
    assert results.findings == []


# ------------------------------------------------------------ read errors


def test_failed_read_is_a_check_error_blocking_when_enforced():
    reads = _reads(
        **{
            GATE_POLICY: _read(
                status="failed", enabled=True, passed=False, error="Unable to verify"
            ),
            GATE_PENDING: _read(status="failed", error="Pending files check failed"),
        }
    )
    results = _build(reads, GateOptions(fail_on_policy=True), links=_links())
    by_gate = {f.details["gate"]: f for f in results.findings}

    assert results.gates[GATE_POLICY].status == "failed"
    assert by_gate[GATE_POLICY].kind == "check_error"
    assert by_gate[GATE_POLICY].blocking is True
    assert by_gate[GATE_POLICY].location is None
    assert by_gate[GATE_PENDING].blocking is False
    assert results.findings[0].details["gate"] == GATE_POLICY  # blocking sorts first


def test_failed_read_makes_no_other_calls():
    client = MagicMock()
    reads = _reads(**{GATE_PENDING: _read(status="failed"), GATE_POLICY: _read(status="failed")})
    _build(reads, client=client)
    client.identification.get_matches.assert_not_called()
    client.policy.get_scan_policy_warnings_info_all.assert_not_called()


@pytest.mark.parametrize("bad", [None, [], {"data": "x"}, {"policy_warnings_list": "x"}])
def test_unexpected_policy_rules_payload_falls_back_to_total(bad):
    client = MagicMock()
    client.policy.get_scan_policy_warnings_info_all.return_value = bad
    (finding,) = _build(_reads(**{GATE_POLICY: _read(count=2)}), client=client).findings
    assert finding.title == "License policy warnings: 2"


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
    return build_gate_results(
        reads=_pending_reads(),
        options=GateOptions(),
        project=Target(name="P", code="P"),
        scan=Target(name="S", code="S"),
        overall_passed=True,
        client=client,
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
