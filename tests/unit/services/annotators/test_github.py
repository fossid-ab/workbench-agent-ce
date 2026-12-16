"""The GitHub annotator: one workflow command per gate, and the step summary."""

import json

import pytest

from workbench_agent.services.annotators import (
    ANNOTATORS,
    GitHubAnnotator,
    annotator_names,
    detect_annotator,
    get_annotator,
    github,
)
from workbench_agent.services.annotators.notes import gate_notes
from workbench_agent.services.gate_results.model import (
    Finding,
    GateEntry,
    GatePart,
    GateResults,
    Link,
    Location,
    Target,
)


def _finding(
    title="Pending identification: src/a.c",
    blocking=False,
    risk="low",
    location=None,
    summary="src/a.c needs identification.",
    links=None,
    kind="pending_identification",
    details=None,
    gate="pending_files",
):
    return Finding(
        id=title,
        kind=kind,
        gate=gate,
        rule_id=kind,
        risk=risk,
        blocking=blocking,
        title=title,
        summary=summary,
        message="**markdown**",
        location=location,
        links=links or [],
        details=details or {},
    )


def _found(summary, passed=False, **values):
    """A gate that found something to review."""
    fields = {"status": "ok", "enabled": True, "count": 1, "action": "Review them in Workbench."}
    return GateEntry(**{**fields, "passed": passed, "summary": summary, **values})


FILES = _found(
    "5 files have matches to review.", links=[Link("https://wb/pending", "Review Pending IDs")]
)


def _results(findings=(), passed=True, **gates):
    return GateResults(
        generator={"name": "workbench-agent", "version": "0"},
        generated_at="2026-12-14T10:00:00Z",
        workbench={"url": "https://wb", "version": "2026.3.1"},
        project=Target(name="Proj", code="PROJ"),
        scan=Target(name="Scan", code="SCAN", id=1, url="https://wb/scan"),
        gates={
            "pending_files": GateEntry(
                status="ok",
                enabled=True,
                passed=passed,
                count=0,
                links=[Link("https://wb/pending", "Review Pending IDs")],
            ),
            "policy_warnings": GateEntry(status="ok", enabled=False, passed=True, count=0),
            "vulnerabilities": GateEntry(status="ok", enabled=True, passed=True, count=0),
            "component_approvals": GateEntry(
                status="not_supported", enabled=False, passed=True, count=0
            ),
            **gates,
        },
        overall_passed=passed,
        findings=list(findings),
    )


# ------------------------------------------------------------------ registry


def test_github_is_registered():
    assert GitHubAnnotator in ANNOTATORS
    assert "github" in annotator_names()
    assert get_annotator("github") is GitHubAnnotator
    assert get_annotator("jira") is None


@pytest.mark.parametrize("value, detected", [("true", True), ("false", False), (None, False)])
def test_detects_github_actions(value, detected):
    env = {"GITHUB_ACTIONS": value} if value else {}
    assert GitHubAnnotator.detect(env) is detected
    assert (detect_annotator(env) is GitHubAnnotator) is detected


# ------------------------------------------------------------------ gates


def _pending(path, blocking=False):
    return _finding(
        title=f"Pending identification: {path}",
        summary=f"{path} needs identification.",
        location=Location(path),
        links=[Link(f"https://wb/file?{path}", "Identify")],
        blocking=blocking,
    )


def _vulns(severity, blocking):
    return _finding(
        title=f"Components with {severity} Severity Vulnerabilities",
        summary=f"2 components have {severity.lower()} severity vulnerabilities: a 1, b 2.",
        kind="vulnerability",
        gate="vulnerabilities",
        risk=severity.lower(),
        blocking=blocking,
        links=[Link("https://wb/security", "Review")],
    )


def _note(results, gate):
    return next(note for note in gate_notes(results) if note.gate == gate)


def test_gate_annotation_uses_the_gate_summary_action_and_link():
    assert github.command(_note(_results(pending_files=FILES), "pending_files")) == (
        "::error title=FossID%3A Pending files gate failed"
        "::5 files have matches to review. Review them in Workbench. https://wb/pending"
    )


def test_advisory_gate_is_a_warning_without_failed_in_its_title():
    vulns = _found("2 components have vulnerabilities: 2 high.", passed=True)
    assert github.command(_note(_results(vulnerabilities=vulns), "vulnerabilities")) == (
        "::warning title=FossID%3A Vulnerabilities"
        "::2 components have vulnerabilities: 2 high. Review them in Workbench."
    )


def test_escaping():
    assert github.escape_data("50% done\r\nnext") == "50%25 done%0D%0Anext"
    assert github.escape_property("a,b: c%\n") == "a%2Cb%3A c%25%0A"


def test_text_cannot_start_a_new_command():
    results = _results(pending_files=_found("evil\n::error::injected"))
    assert "\n" not in github.command(_note(results, "pending_files"))


# ------------------------------------------------------------------ write


def test_one_annotation_per_gate_however_many_findings(capsys, tmp_path):
    findings = [_pending(f"f{i}.c", blocking=True) for i in range(300)] + [_vulns("High", False)]
    summary = tmp_path / "summary.md"

    outcome = GitHubAnnotator().write(
        _results(
            findings, pending_files=FILES, vulnerabilities=_found("2 components.", passed=True)
        ),
        str(tmp_path / "results.sarif"),
        {"GITHUB_STEP_SUMMARY": str(summary)},
        "detailed",
    )

    lines = capsys.readouterr().out.splitlines()
    assert [line.split(" ")[0] for line in lines] == ["::error", "::warning"]
    assert outcome.annotated == 2
    assert outcome.path == str(tmp_path / "results.sarif")
    assert "### What fails the job (301)" in summary.read_text()


def test_without_a_step_summary_only_commands_are_printed(capsys):
    outcome = GitHubAnnotator().write(_results(pending_files=FILES), None, {})
    assert len(capsys.readouterr().out.splitlines()) == 1
    assert outcome.path is None
    assert outcome.annotated == 1 and outcome.note == ""


def test_no_findings_prints_nothing(capsys):
    outcome = GitHubAnnotator().write(_results(), None, {})
    assert capsys.readouterr().out == ""
    assert outcome.annotated == 0


def test_modes_and_default_paths():
    assert GitHubAnnotator.modes == ("summary", "detailed")
    assert GitHubAnnotator.default_paths == {"detailed": "fossid-gate-results.sarif"}


def test_detailed_mode_also_writes_sarif(capsys, tmp_path):
    findings = [_pending("src/a.c", blocking=True), _vulns("High", False)]
    path = tmp_path / "out" / "results.sarif"

    outcome = GitHubAnnotator().write(
        _results(findings, pending_files=FILES), str(path), {}, "detailed"
    )

    assert len(capsys.readouterr().out.splitlines()) == 1
    sarif = json.loads(path.read_text())
    assert len(sarif["runs"][0]["results"]) == 1
    assert outcome.path == str(path)
    assert outcome.annotated == 1
    assert outcome.note == "1 finding with a file in the SARIF"


def test_summary_mode_writes_no_sarif(tmp_path):
    path = tmp_path / "results.sarif"
    GitHubAnnotator().write(_results([_pending("a.c")]), str(path), {}, "summary")
    assert not path.exists()


# ------------------------------------------------------------------ step summary


def test_step_summary_lists_result_gates_and_findings(tmp_path):
    findings = [
        _finding(
            title="Pending | identification",
            blocking=True,
            location=Location("src/a.c", begin_line=2, end_line=3),
            links=[Link("https://wb/file", "Identify this file in Workbench")],
        ),
        _finding(title="Components with High Severity Vulnerabilities", risk="high"),
    ]
    failed = GateEntry(status="failed", enabled=True, passed=True, count=0)
    text = github.step_summary(_results(findings, passed=False, vulnerabilities=failed), "detailed")

    assert "**❌ Failed** · Scan [Scan](https://wb/scan)" in text
    assert "| Pending files | ❌ Failed | 0 | Yes |" in text
    assert "| Vulnerabilities | ⚠️ Not read | 0 | Yes |" in text
    assert "| Component approvals | Not supported | 0 | No |" in text
    assert "### What fails the job (2)" in text
    assert (
        "| low | **Pending \\| identification**<br>src/a.c needs identification. "
        "| `src/a.c` line 2–3 | [Identify this file in Workbench](https://wb/file) |"
    ) in text
    assert "| high | **Components with High Severity Vulnerabilities**" in text
    assert "| Whole scan |" in text


def test_step_summary_is_appended(tmp_path):
    summary = tmp_path / "summary.md"
    summary.write_text("earlier step\n")
    GitHubAnnotator().write(_results(), None, {"GITHUB_STEP_SUMMARY": str(summary)})
    text = summary.read_text()
    assert text.startswith("earlier step\n## FossID gate results")


def test_step_summary_stays_under_githubs_limit(monkeypatch):
    monkeypatch.setattr(github, "SUMMARY_MAX_BYTES", 2000)
    findings = [_finding(title=f"finding {i}", summary="x" * 100) for i in range(50)]
    text = github.step_summary(_results(findings), "detailed")
    assert len(text.encode("utf-8")) <= 2000 + 100
    assert "more findings: see them in Workbench." in text


def test_step_summary_lists_no_findings_in_summary_mode():
    text = github.step_summary(_results([_pending("src/a.c", blocking=True)]))
    assert "What fails the job" not in text and "src/a.c" not in text


def test_gate_table_shows_summaries_and_links():
    results = _results(pending_files=FILES)
    text = github.step_summary(results)
    assert (
        "| Pending files | ❌ Failed | 5 files have matches to review. | Yes "
        "| [Review Pending IDs](https://wb/pending) |"
    ) in text
    assert "| Policy warnings | ✅ Passed | 0 | No |  |" in text


def _policy_part(source, title):
    return GatePart(
        id=source,
        name=source,
        title=title,
        summary=f"2 {source} have policy warnings.",
        action="Review them in Workbench.",
        links=[Link(f"https://wb/{source}", f"Review policy warnings in {source}")],
    )


def test_policy_gets_one_annotation_per_source():
    policy = _found(
        "2 files and 2 dependencies have policy warnings.",
        parts=[
            _policy_part("files", "Identified files with policy warnings"),
            _policy_part("dependencies", "Dependencies with policy warnings"),
        ],
    )
    assert github.commands(_results(policy_warnings=policy)) == [
        "::error title=FossID%3A Identified files with policy warnings"
        "::2 files have policy warnings. Review them in Workbench. https://wb/files",
        "::error title=FossID%3A Dependencies with policy warnings"
        "::2 dependencies have policy warnings. Review them in Workbench. https://wb/dependencies",
    ]


def test_unreadable_policy_gate_is_one_annotation():
    error = _found("Policy warnings could not be checked.", status="failed")
    (line,) = github.commands(_results(policy_warnings=error))
    assert line.startswith("::error title=FossID%3A Could not check policy warnings::")


def test_gates_table_gives_cve_counts():
    vulns = _found(
        "2 components have vulnerabilities: 2 high.",
        count=1234,
        breakdown={"high": 2},
        suppressed_by_vex=3,
    )
    text = github.step_summary(_results(vulnerabilities=vulns))
    assert (
        "| 2 components have vulnerabilities: 2 high.<br>CVEs: 1,234<br>Suppressed by VEX: 3 |"
    ) in text


def test_gates_table_counts_suppressed_cves_when_nothing_is_left():
    entry = GateEntry(status="ok", enabled=True, passed=True, count=0, suppressed_by_vex=3)
    text = github.step_summary(_results(vulnerabilities=entry))
    assert "| Vulnerabilities | ✅ Passed | 0<br>Suppressed by VEX: 3 |" in text
