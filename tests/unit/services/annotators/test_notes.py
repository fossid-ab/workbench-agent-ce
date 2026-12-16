"""Gate notes: what summary mode shows, the same for every SCM."""

import pytest

from workbench_agent.services.annotators import notes
from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.model import (
    GATES,
    Finding,
    GateEntry,
    GatePart,
    GateResults,
    Link,
    Target,
)


def _entry(**values):
    fields = {"status": "ok", "enabled": True, "passed": True, "count": 0}
    return GateEntry(**{**fields, **values})


def _pending(passed=False, **values):
    fields = {
        "count": 2,
        "summary": "2 files have matches to review.",
        "action": "Review them in Workbench.",
        "risk": "low",
        "links": [Link("https://wb/pending", "Review Pending IDs")],
    }
    return _entry(passed=passed, **{**fields, **values})


def _part(source, count):
    return GatePart(
        id=f"id-{source}",
        name=source,
        title=f"{source.capitalize()} with policy warnings",
        summary=f"{count} {source} have policy warnings.",
        action="Review them in Workbench.",
        links=[Link(f"https://wb/{source}", f"Review {source}")],
    )


def _results(findings=(), **gates):
    return GateResults(
        generator={"name": "workbench-agent", "version": "0"},
        generated_at="2026-12-14T10:00:00Z",
        workbench={"url": "https://wb", "version": "2026.3.1"},
        project=Target(name="Proj", code="PROJ"),
        scan=Target(name="Scan", code="SCAN", id=1, url="https://wb/scan"),
        gates={gate: gates.get(gate) or _entry() for gate in GATES},
        overall_passed=False,
        findings=list(findings),
    )


def test_a_failing_gate_has_one_note_with_its_summary_action_risk_and_links():
    (note,) = notes.gate_notes(_results(pending_files=_pending(risk="high")))
    assert note.gate == "pending_files"
    assert note.title == "Pending files gate failed"
    assert note.blocking is True
    assert note.risk == "high"
    assert note.summary == "2 files have matches to review."
    assert note.action == "Review them in Workbench."
    assert [link.url for link in note.links] == ["https://wb/pending"]


def test_gate_note_id_is_stable_and_per_gate():
    (note,) = notes.gate_notes(_results(pending_files=_pending()))
    (again,) = notes.gate_notes(_results(pending_files=_pending(True, count=9, summary="x")))
    assert note.id == again.id == rules.fingerprint("gate", "pending_files")


def test_note_ids_never_change():
    """GitLab matches entries by id across runs, so new ids would show old entries as new."""
    ids = {gate: rules.fingerprint("gate", gate)[:12] for gate in GATES}
    assert ids == {
        "pending_files": "9b82f46cd32d",
        "policy_warnings": "9777163d8e80",
        "vulnerabilities": "b6432af6f0c4",
        "component_approvals": "9d7886166424",
    }
    assert rules.fingerprint("policy_warning", "files")[:12] == "f574f16d0031"
    assert rules.fingerprint("policy_warning", "dependencies")[:12] == "bee88e52daa8"


def test_advisory_gate_title_has_no_failed():
    (note,) = notes.gate_notes(_results(pending_files=_pending(passed=True)))
    assert note.title == "Pending files"
    assert note.blocking is False


def test_policy_gets_one_note_per_part():
    policy = _entry(
        passed=False,
        summary="51 files and 522 dependencies have policy warnings.",
        action="Review them in Workbench.",
        risk="medium",
        parts=[_part("files", 51), _part("dependencies", 522)],
    )
    files, dependencies = notes.gate_notes(_results(policy_warnings=policy))
    assert [files.id, dependencies.id] == ["id-files", "id-dependencies"]
    assert files.title == "Files with policy warnings"
    assert files.summary == "51 files have policy warnings."
    assert files.links[0].url == "https://wb/files"
    assert files.blocking and dependencies.blocking
    assert {files.risk, dependencies.risk} == {"medium"}


@pytest.mark.parametrize("passed", [True, False])
def test_a_gate_that_could_not_be_read_has_a_note(passed):
    entry = _entry(status="failed", passed=passed, summary="It failed.", action="Re-run the job.")
    (note,) = notes.gate_notes(_results(policy_warnings=entry))
    assert note.title == "Could not check policy warnings"
    assert note.blocking is not passed


def test_an_unsupported_gate_has_a_note_only_when_it_fails_the_job():
    entry = _entry(status="not_supported", summary="Not here.")
    assert notes.gate_notes(_results(component_approvals=entry)) == []
    entry.passed, entry.action = False, "Upgrade Workbench."
    (note,) = notes.gate_notes(_results(component_approvals=entry))
    assert note.blocking is True
    assert note.title == "Component approvals gate failed"


def test_nothing_to_do_means_no_note():
    approved = _entry(count=3, summary="3 components are approved.")
    assert notes.gate_notes(_results(component_approvals=approved)) == []


def test_findings_do_not_change_the_notes():
    finding = Finding(
        id="f",
        kind="pending_identification",
        gate="pending_files",
        rule_id="pending-identification/file",
        risk="critical",
        blocking=True,
        title="t",
        summary="s",
        action="a",
        message="m",
    )
    without = notes.gate_notes(_results(pending_files=_pending(passed=True)))
    assert notes.gate_notes(_results([finding], pending_files=_pending(passed=True))) == without
    assert notes.gate_notes(_results([finding])) == []


def _note(action="Review them in Workbench.", links=(Link("https://wb/a", "Review A"),)):
    return notes.Note(
        id="i",
        gate="pending_files",
        title="t",
        blocking=True,
        risk="low",
        summary="2 files have matches.",
        action=action,
        links=list(links),
    )


def test_plain_text_ends_with_the_url():
    assert notes.plain_text(_note()) == (
        "2 files have matches. Review them in Workbench. https://wb/a"
    )
    assert notes.plain_text(_note(links=())) == "2 files have matches. Review them in Workbench."


def test_markdown_links_the_action_in_workbench():
    assert notes.markdown(_note()) == (
        "2 files have matches. [Review them in Workbench](https://wb/a)."
    )
    assert notes.markdown(_note("Re-run the job.")) == (
        "2 files have matches. Re-run the job. [View in Workbench](https://wb/a)"
    )
    assert notes.markdown(_note(links=())) == "2 files have matches. Review them in Workbench."
