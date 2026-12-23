"""The console: every gate's block, what fails the job, and the overall result."""

import pytest

from workbench_agent.services.annotators import console
from workbench_agent.services.gate_results.model import (
    GATE_APPROVALS,
    GATE_PENDING,
    GATE_POLICY,
    GATE_VULNERABILITIES,
    STATUS_FAILED,
    STATUS_NOT_SUPPORTED,
    STATUS_OK,
    Finding,
    GateEntry,
    GateResults,
    Link,
    Location,
    Target,
)

PAGE = Link(url="https://wb/pending", label="Review Pending IDs in Workbench")


def _entry(status=STATUS_OK, enabled=True, passed=True, summary="", action="", **extra):
    return GateEntry(
        status=status,
        enabled=enabled,
        passed=passed,
        count=0,
        summary=summary,
        action=action,
        links=[PAGE],
        **extra,
    )


@pytest.mark.parametrize(
    "entry, state",
    [
        (_entry(), "✅ nothing found"),
        (_entry(passed=False, summary="3 files.", action="Review."), "❌ fails the job"),
        (_entry(summary="2 low.", action="Review."), "✅ passes"),
        (_entry(enabled=False, summary="2 low.", action="Review."), "⚠️ found, not set to fail"),
        (_entry(enabled=False, summary="3 approved."), "✅ nothing to do"),
        (_entry(STATUS_FAILED, passed=False), "❌ could not be checked"),
        (_entry(STATUS_FAILED, enabled=False), "⚠️ could not be checked"),
        (_entry(STATUS_NOT_SUPPORTED, passed=False), "❌ not supported by this Workbench"),
    ],
)
def test_each_gate_says_how_it_went(entry, state):
    assert console.gate_lines(GATE_PENDING, entry)[0].startswith(f"Pending files: {state}")


def test_a_gate_block_says_only_what_was_found():
    entry = _entry(
        passed=False, summary="3 files have matches to review.", action="Review them in Workbench."
    )
    assert console.gate_lines(GATE_PENDING, entry) == [
        "Pending files: ❌ fails the job",
        "   3 files have matches to review.",
    ]


@pytest.mark.parametrize("status", [STATUS_FAILED, STATUS_NOT_SUPPORTED])
def test_a_gate_that_was_not_read_says_what_to_do(status):
    entry = _entry(status, passed=False, summary="It was not read.", action="Do this.")
    assert console.gate_lines(GATE_PENDING, entry)[1] == "   It was not read. Do this."


def _link(name):
    return Link(url=f"https://wb/{name}", label=f"Open {name}")


def _results(gates, findings=()):
    return GateResults(
        generator={},
        generated_at="",
        workbench={},
        project=Target("P", "P"),
        scan=Target("S", "S"),
        gates=gates,
        overall_passed=all(e.passed for e in gates.values()),
        findings=list(findings),
    )


def _gate(name, **kwargs):
    entry = _entry(**kwargs)
    entry.links = [_link(name)]
    return entry


def test_next_steps_are_the_pages_of_failing_gates_and_their_findings():
    scans = _finding("2 components have no approval request.")
    scans.links = [_link("scans"), _link("components")]
    a_file = _finding("This file has matches.", Location("src/a.c"))
    a_file.links = [_link("src-a")]
    results = _results(
        {
            GATE_PENDING: _gate("pending", passed=False, summary="1 file.", action="Review."),
            GATE_VULNERABILITIES: _gate("security", summary="1 low.", action="Review."),
            GATE_APPROVALS: _gate("components", passed=False, summary="2.", action="Fix."),
        },
        [scans, a_file],
    )
    assert [link.url for link in console.next_steps(results)] == [
        "https://wb/pending",
        "https://wb/components",
        "https://wb/scans",
    ]


def test_without_failures_next_steps_are_what_there_is_to_do():
    results = _results(
        {
            GATE_PENDING: _gate("pending"),
            GATE_VULNERABILITIES: _gate("security", summary="1 low.", action="Review."),
            GATE_APPROVALS: _gate("components", enabled=False, summary="3 approved."),
        }
    )
    assert [link.url for link in console.next_steps(results)] == ["https://wb/security"]
    assert console.next_steps(_results({GATE_PENDING: _gate("pending")})) == []


def test_next_step_lines():
    assert console.next_step_lines([_link("pending")]) == [
        "Next Steps:",
        " 🔗 Open pending: https://wb/pending",
    ]
    assert console.next_step_lines([]) == []


@pytest.mark.parametrize("n, line", [(1, "   1 CVE suppressed by VEX."), (1200, "   1,200 CVEs")])
def test_vex_suppressed_cves_are_counted(n, line):
    entry = _entry(summary="1 component has vulnerabilities.", suppressed_by_vex=n)
    assert any(text.startswith(line) for text in console.gate_lines(GATE_VULNERABILITIES, entry))


def _finding(summary, location=None):
    return Finding(
        id=summary,
        kind="pending_identification",
        gate=GATE_PENDING,
        rule_id="pending-identification/file",
        risk="low",
        blocking=True,
        title="t",
        summary=summary,
        action="Review it in Workbench.",
        message=summary,
        location=location,
    )


def test_findings_say_where_they_are():
    findings = [
        _finding("Part of this file matches ply 3.10.", Location("src/a.py", 3, 9)),
        _finding("This file has matches.", Location("src/b.c", 1)),
        _finding("libb 2.0 is rejected for use in this project."),
    ]
    assert console.finding_lines(findings) == [
        "What fails the job (3):",
        " - src/a.py, lines 3–9: Part of this file matches ply 3.10.",
        " - src/b.c: This file has matches.",
        " - libb 2.0 is rejected for use in this project.",
    ]


def test_findings_past_the_limit_are_counted():
    findings = [_finding(f"F{i}") for i in range(console.FINDINGS_LIMIT + 1205)]
    lines = console.finding_lines(findings)
    assert len(lines) == console.FINDINGS_LIMIT + 2
    assert lines[-1] == " ... and 1,205 more: see the annotations or Workbench."
    assert console.finding_lines([]) == []


def test_the_gates_come_in_order_and_the_result_last(capsys):
    gates = {gate: _entry() for gate in (GATE_PENDING, GATE_POLICY, GATE_VULNERABILITIES)}
    gates[GATE_APPROVALS] = _entry(passed=False, summary="1 component is rejected.", action="Fix.")
    results = _results(gates, [_finding("libb 2.0 is rejected for use in this project.")])
    console.print_results(results)
    out = capsys.readouterr().out
    order = ["Pending files:", "Policy warnings:", "Vulnerabilities:", "Component approvals:"]
    assert [out.index(label) for label in order] == sorted(out.index(label) for label in order)
    assert out.index("What fails the job (1):") > out.index("Component approvals:")
    assert out.index("Next Steps:") > out.index("What fails the job")
    assert out.count("https://wb/pending") == 1  # once, in the next steps
    assert out.rstrip().splitlines()[-2] == "Overall Gate Status: ❌ FAILED"
