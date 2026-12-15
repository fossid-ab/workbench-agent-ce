"""Gate notes: what summary mode shows, the same for every SCM."""

from workbench_agent.services.annotators import notes
from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.model import (
    Finding,
    GateEntry,
    GateResults,
    Link,
    Location,
    Target,
)


def _finding(gate, kind, rule_id, title, risk="low", blocking=False, links=(), summary="s"):
    return Finding(
        id=f"{rule_id}:{title}",
        kind=kind,
        gate=gate,
        rule_id=rule_id,
        risk=risk,
        blocking=blocking,
        title=title,
        summary=summary,
        message="m",
        location=Location(title) if kind == "pending_identification" else None,
        links=list(links),
    )


def _pending(path, risk="low", blocking=False):
    return _finding(
        "pending_files",
        "pending_identification",
        "pending-identification/file",
        path,
        risk,
        blocking,
    )


def _policy(source, count, blocking=True):
    title = "Identified files with policy warnings" if source == "files" else "Dependencies"
    return _finding(
        "policy_warnings",
        "policy_warning",
        f"policy-warning/{source}",
        title,
        "medium",
        blocking,
        [Link(f"https://wb/{source}", f"Review {source}")],
        f"{count} {source} have policy warnings.",
    )


def _error(gate, title):
    return _finding(gate, "check_error", "check-error", title, "medium", True)


def _results(findings, gates=None, scan_url="https://wb/scan"):
    return GateResults(
        generator={"name": "workbench-agent", "version": "0"},
        generated_at="2026-12-14T10:00:00Z",
        workbench={"url": "https://wb", "version": "2026.3.1"},
        project=Target(name="Proj", code="PROJ"),
        scan=Target(name="Scan", code="SCAN", id=1, url=scan_url),
        gates=gates or {},
        overall_passed=False,
        findings=list(findings),
    )


def _pending_gate(summary="2 files are pending identification."):
    return {
        "pending_files": GateEntry(
            status="ok",
            enabled=True,
            passed=False,
            count=2,
            summary=summary,
            links=[Link("https://wb/pending", "Review Pending IDs")],
        )
    }


def test_findings_are_grouped_by_gate_in_gate_order():
    findings = [
        _finding("vulnerabilities", "vulnerability", "vulnerability/high", "v"),
        _pending("a.c"),
        _error("policy_warnings", "Could not read policy warnings"),
        _finding("vulnerabilities", "vulnerability", "vulnerability/low", "w"),
    ]
    assert [(gate, len(group)) for gate, group in notes.by_gate(findings)] == [
        ("pending_files", 1),
        ("policy_warnings", 1),
        ("vulnerabilities", 2),
    ]


def test_one_note_per_gate_with_its_summary_links_and_highest_risk():
    findings = [_pending("a.c", "low", True), _pending("b.c", "high")]
    (note,) = notes.gate_notes(_results(findings, _pending_gate()))
    assert note.title == "Pending files gate failed"
    assert note.blocking is True
    assert note.risk == "high"
    assert note.summary == "2 files are pending identification."
    assert [link.url for link in note.links] == ["https://wb/pending"]
    assert note.findings == findings


def test_gate_note_id_is_stable_and_per_gate():
    (note,) = notes.gate_notes(_results([_pending("a.c")], _pending_gate()))
    (again,) = notes.gate_notes(_results([_pending("z.c"), _pending("y.c")], _pending_gate()))
    assert note.id == again.id == rules.fingerprint("gate", "pending_files")


def test_advisory_gate_title_has_no_failed():
    (note,) = notes.gate_notes(_results([_pending("a.c")], _pending_gate()))
    assert note.title == "Pending files"
    assert note.blocking is False


def test_policy_gets_one_note_per_source_files_first():
    findings = [_policy("dependencies", 522), _policy("files", 51)]
    result = notes.gate_notes(_results(findings))
    assert [note.title for note in result] == [
        "Identified files with policy warnings",
        "Dependencies",
    ]
    assert [note.id for note in result] == [findings[1].id, findings[0].id]
    assert [note.links[0].url for note in result] == ["https://wb/files", "https://wb/dependencies"]


def test_check_error_is_one_note_with_its_own_title():
    (note,) = notes.gate_notes(_results([_error("policy_warnings", "Could not read policy")]))
    assert note.title == "Could not read policy"
    assert note.blocking is True


def test_without_gate_summary_or_links_the_first_finding_and_scan_speak():
    finding = _pending("a.c")
    (note,) = notes.gate_notes(_results([finding]))
    assert note.summary == finding.summary
    assert note.links == [Link("https://wb/scan", "View this Scan in Workbench")]


def test_no_findings_no_notes():
    assert notes.gate_notes(_results([], _pending_gate())) == []


def test_link_lines():
    links = [Link("https://wb/a", "Review A"), Link("https://wb/b", "")]
    assert notes.link_lines(links) == [
        "Review A: https://wb/a",
        "Review in Workbench: https://wb/b",
    ]
