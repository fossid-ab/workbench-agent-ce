"""SARIF from gate results: located findings only, with rules and fingerprints."""

import pytest

from workbench_agent.services.annotators import sarif
from workbench_agent.services.gate_results.model import (
    Component,
    Finding,
    FindingPart,
    GateEntry,
    GateResults,
    Link,
    Location,
    Rule,
    Target,
)


def _finding(rule_id, location=None, blocking=False, risk="low", gate="pending_files"):
    return Finding(
        id="f" * 64 if location else "0" * 64,
        kind="pending_identification" if location else "vulnerability",
        gate=gate,
        rule_id=rule_id,
        risk=risk,
        blocking=blocking,
        title="Title",
        summary="One sentence.",
        action="Review it in Workbench.",
        message="**Markdown**",
        location=location,
        links=[Link("https://wb/file", "Identify")],
    )


def _results(findings):
    return GateResults(
        generator={"name": "workbench-agent", "version": "1.2.3"},
        generated_at="2026-12-14T10:00:00Z",
        workbench={"url": "https://wb", "version": "2026.3.1"},
        project=Target(name="P", code="P"),
        scan=Target(name="S", code="S"),
        gates={"pending_files": GateEntry(status="ok", enabled=True, passed=False, count=1)},
        overall_passed=False,
        findings=findings,
        rules={
            "pending-identification/snippet": Rule(
                name="Snippet pending identification",
                description="A file with a snippet match.",
                help_url="https://help",
            ),
            "vulnerability/high": Rule(name="Vulns", description="High."),
        },
    )


def test_only_located_findings_become_results():
    findings = [
        _finding(
            "pending-identification/snippet",
            Location("Files with Snippets/a.c", begin_line=3, end_line=9),
            blocking=True,
        ),
        _finding("vulnerability/high", gate="vulnerabilities"),
    ]
    log = sarif.to_sarif(_results(findings))

    assert log["version"] == "2.1.0"
    run = log["runs"][0]
    assert run["tool"]["driver"]["name"] == "FossID Workbench Agent"
    assert run["tool"]["driver"]["version"] == "1.2.3"
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["pending-identification/snippet"]
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["shortDescription"] == {"text": "Snippet pending identification"}
    assert rule["helpUri"] == "https://help"

    (result,) = run["results"]
    assert result["ruleId"] == "pending-identification/snippet"
    assert result["ruleIndex"] == 0
    assert result["level"] == "error"
    assert result["message"] == {
        "text": "One sentence. Review it in Workbench. https://wb/file",
        "markdown": "**Markdown**",
    }
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"] == {
        "uri": "Files%20with%20Snippets/a.c",
        "uriBaseId": "%SRCROOT%",
    }
    assert location["region"] == {"startLine": 3, "endLine": 9}
    assert result["partialFingerprints"] == {"fossidFindingId/v1": "f" * 64}
    assert result["properties"]["gate"] == "pending_files"


@pytest.mark.parametrize(
    "blocking, risk, level",
    [(True, "low", "error"), (False, "high", "warning"), (False, "medium", "note")],
)
def test_levels(blocking, risk, level):
    assert sarif.level(_finding("x", Location("a.c"), blocking=blocking, risk=risk)) == level


def test_no_end_line_means_start_line_only():
    log = sarif.to_sarif(_results([_finding("pending-identification/snippet", Location("a.c"))]))
    region = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert region == {"startLine": 1}


def test_no_located_findings_is_an_empty_run():
    log = sarif.to_sarif(_results([_finding("vulnerability/high", gate="vulnerabilities")]))
    assert log["runs"][0]["results"] == []
    assert log["runs"][0]["tool"]["driver"]["rules"] == []


def test_results_stay_under_githubs_limit(monkeypatch):
    """GitHub rejects the whole file when it has more."""
    monkeypatch.setattr(sarif, "MAX_RESULTS", 2)
    results = _results([_finding("r", Location(f"{i}.c")) for i in range(5)])
    assert len(sarif.to_sarif(results)["runs"][0]["results"]) == 2
    assert sarif.left_out_note(results) == "3 more left out, over the SARIF limit"
    assert sarif.left_out_note(_results([])) == ""


def _grouped(*places):
    """A finding for the whole scan, with a part for each ``(id, path, line)``."""
    finding = _finding("vulnerability/high", blocking=True, gate="vulnerabilities", risk="high")
    finding.parts = [
        FindingPart(
            id=id_,
            component=Component("lodash", "4.17.4"),
            summary=f"Part {id_}.",
            action="Review it in Workbench.",
            message=f"**Part {id_}**",
            location=Location(path, line),
        )
        for id_, path, line in places
    ]
    return finding


def test_each_part_is_a_result_at_its_manifest():
    log = sarif.to_sarif(_results([_grouped(("a", "package.json", 8), ("b", "web/pom.xml", 3))]))
    first, second = log["runs"][0]["results"]
    assert first["message"] == {
        "text": "Part a. Review it in Workbench. https://wb/file",
        "markdown": "**Part a**",
    }
    assert first["partialFingerprints"] == {"fossidFindingId/v1": "a"}
    assert first["ruleId"] == "vulnerability/high" and first["level"] == "error"
    place = second["locations"][0]["physicalLocation"]
    assert place["artifactLocation"]["uri"] == "web/pom.xml"
    assert place["region"] == {"startLine": 3}


def test_parts_count_towards_the_limit(monkeypatch):
    monkeypatch.setattr(sarif, "MAX_RESULTS", 1)
    results = _results([_grouped(("a", "x", 1), ("b", "x", 1), ("c", "x", 1))])
    assert len(sarif.located(results)) == 1
    assert sarif.left_out_note(results) == "2 more left out, over the SARIF limit"


def test_only_vulnerability_rules_have_a_security_severity():
    log = sarif.to_sarif(
        _results(
            [_finding("pending-identification/snippet", Location("a.c")), _grouped(("a", "x", 1))]
        )
    )
    pending, vulnerability = log["runs"][0]["tool"]["driver"]["rules"]
    assert pending["properties"] == {"tags": ["fossid", "pending-identification"]}
    assert vulnerability["properties"] == {
        "tags": ["fossid", "vulnerability", "security"],
        "security-severity": "8.0",
    }


@pytest.mark.parametrize(
    "severity, low, high", [("critical", 9, 10), ("high", 7, 9), ("medium", 4, 7), ("low", 0, 4)]
)
def test_security_severity_falls_in_githubs_range(severity, low, high):
    assert low < float(sarif.SECURITY_SEVERITY[f"vulnerability/{severity}"]) < high
