"""The GitLab annotator: a Code Quality report per gate note, or per finding in detailed mode."""

import dataclasses
import json

import pytest

from workbench_agent.services.annotators import (
    ANNOTATORS,
    GitHubAnnotator,
    GitLabAnnotator,
    annotator_names,
    detect_annotator,
    get_annotator,
    gitlab,
)
from workbench_agent.services.annotators.notes import gate_notes
from workbench_agent.services.gate_results.model import (
    SCHEMA_FILE,
    Component,
    Finding,
    GateEntry,
    GatePart,
    GateResults,
    License,
    Link,
    Location,
    Target,
)

EXAMPLE = SCHEMA_FILE.with_name("gate-results.example.json")

# What GitLab needs in every entry to show it in the merge request.
REQUIRED = ("description", "check_name", "fingerprint", "severity")
GITLAB_SEVERITIES = {"info", "minor", "major", "critical", "blocker"}


def _links(raw):
    return [Link(**link) for link in raw]


def _example():
    """The schema's example file as ``GateResults``: every kind of finding."""
    data = json.loads(EXAMPLE.read_text(encoding="utf-8"))
    findings = []
    for raw in data["findings"]:
        raw = dict(raw)
        raw["location"] = Location(**raw["location"]) if raw["location"] else None
        raw["component"] = Component(**raw["component"]) if raw["component"] else None
        raw["license"] = License(**raw["license"]) if raw["license"] else None
        raw["links"] = _links(raw["links"])
        findings.append(Finding(**raw))
    gates = {
        name: GateEntry(
            **dict(
                entry,
                links=_links(entry["links"]),
                parts=[GatePart(**dict(p, links=_links(p["links"]))) for p in entry["parts"]],
            )
        )
        for name, entry in data["gates"].items()
    }
    return GateResults(
        generator=data["generator"],
        generated_at=data["generated_at"],
        workbench=data["workbench"],
        project=Target(**data["project"]),
        scan=Target(**data["scan"]),
        gates=gates,
        overall_passed=data["overall_passed"],
        findings=findings,
    )


def _finding(
    id="a" * 64,
    kind="component_approval",
    gate="component_approvals",
    risk="high",
    blocking=False,
    location=None,
    links=(),
    summary="openssl 1.0.2 is rejected for use in this project.",
):
    return Finding(
        id=id,
        kind=kind,
        gate=gate,
        rule_id=kind,
        risk=risk,
        blocking=blocking,
        title="A finding",
        summary=summary,
        action="Remove or replace it.",
        message="**markdown**",
        location=location,
        links=list(links),
    )


def _results(findings=(), gates=None):
    return GateResults(
        generator={"name": "workbench-agent", "version": "0"},
        generated_at="2026-12-15T10:00:00Z",
        workbench={"url": "https://wb", "version": "2026.3.0"},
        project=Target(name="Proj", code="PROJ"),
        scan=Target(name="Scan", code="SCAN", id=1, url="https://wb/scan"),
        gates=gates or {},
        overall_passed=not findings,
        findings=list(findings),
    )


def _assert_code_quality(path):
    """The checks GitLab's Code Quality format needs, on the written file."""
    raw = path.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    entries = json.loads(raw)
    assert isinstance(entries, list)
    for entry in entries:
        assert all(entry.get(field) for field in REQUIRED)
        assert entry["severity"] in GITLAB_SEVERITIES
        assert entry["location"]["path"]
        assert not entry["location"]["path"].startswith("./")
        assert isinstance(entry["location"]["lines"]["begin"], int)
    assert len({e["fingerprint"] for e in entries}) == len(entries)
    return entries


# ------------------------------------------------------------------ registry


def test_gitlab_is_registered_after_github():
    assert ANNOTATORS.index(GitLabAnnotator) == ANNOTATORS.index(GitHubAnnotator) + 1
    assert "gitlab" in annotator_names()
    assert get_annotator("gitlab") is GitLabAnnotator


@pytest.mark.parametrize("value, detected", [("true", True), ("false", False), (None, False)])
def test_detects_gitlab_ci(value, detected):
    env = {"GITLAB_CI": value} if value else {}
    assert GitLabAnnotator.detect(env) is detected
    assert (detect_annotator(env) is GitLabAnnotator) is detected


def test_modes_and_default_paths():
    assert GitLabAnnotator.modes == ("summary", "detailed")
    assert GitLabAnnotator.default_paths == {
        "summary": "fossid-code-quality.json",
        "detailed": "fossid-code-quality.json",
    }


# ------------------------------------------------------------------ severity


@pytest.mark.parametrize(
    "risk, expected",
    [("critical", "critical"), ("high", "major"), ("medium", "minor"), ("low", "info")]
    + [("info", "info")],
)
def test_severity_by_risk(risk, expected):
    assert gitlab.severity(False, risk) == expected
    assert gitlab.finding_entry(_finding(risk=risk))["severity"] == expected


@pytest.mark.parametrize("risk", ["critical", "high", "medium", "low", "info"])
def test_blocking_is_blocker_whatever_the_risk(risk):
    assert gitlab.finding_entry(_finding(risk=risk, blocking=True))["severity"] == "blocker"


def test_blocking_pending_file_and_advisory_rejected_component():
    pending = _finding(
        id="b" * 64,
        kind="pending_identification",
        gate="pending_files",
        risk="low",
        blocking=True,
        location=Location("src/a.c"),
    )
    entries = gitlab.report(_results([pending, _finding()]), "detailed")
    assert [e["severity"] for e in entries] == ["blocker", "major"]


def test_summary_severity_follows_the_note():
    results = _example()
    for entry, note in zip(gitlab.report(results), gate_notes(results)):
        assert entry["severity"] == gitlab.severity(note.blocking, note.risk)


# ------------------------------------------------------------------ detailed


def test_detailed_entry_fields():
    finding = _finding(
        kind="vulnerability",
        gate="vulnerabilities",
        links=[Link("https://wb/security", "Review"), Link("https://wb/other", "Other")],
    )
    entry = gitlab.finding_entry(finding)
    assert entry == {
        "type": "issue",
        "check_name": "fossid-vulnerability",
        "description": f"{finding.summary} {finding.action} https://wb/security",
        "content": {"body": "**markdown**"},
        "categories": ["Security"],
        "severity": "major",
        "fingerprint": finding.id,
        "location": {"path": ".", "lines": {"begin": 1}},
    }


def test_description_without_a_link_is_the_summary_and_action():
    entry = gitlab.finding_entry(_finding())
    assert entry["description"] == f"{_finding().summary} {_finding().action}"
    assert entry["categories"] == ["Compatibility"]


def test_snippet_keeps_its_lines_and_a_file_its_first_line():
    snippet = _finding(location=Location("src/s.c", 2, 3))
    whole_file = _finding(location=Location("src/f.c"))
    assert gitlab.finding_entry(snippet)["location"] == {
        "path": "src/s.c",
        "lines": {"begin": 2, "end": 3},
    }
    assert gitlab.finding_entry(whole_file)["location"] == {
        "path": "src/f.c",
        "lines": {"begin": 1},
    }


def test_whole_scan_findings_go_at_the_root():
    findings = [f for f in _example().findings if f.location is None]
    assert findings
    for finding in findings:
        assert gitlab.finding_entry(finding)["location"] == {"path": ".", "lines": {"begin": 1}}


def test_detailed_mode_adds_the_findings_to_the_summary_entries():
    results = _example()
    summary = gitlab.report(results)
    entries = gitlab.report(results, "detailed")

    assert entries[: len(summary)] == summary
    assert [e["fingerprint"] for e in entries[len(summary) :]] == [f.id for f in results.findings]
    assert len({e["fingerprint"] for e in entries}) == len(entries)


def test_a_finding_that_says_the_same_as_a_note_is_not_repeated():
    """A policy source without a list, or a gate that could not be read."""
    results = _example()
    note = gate_notes(results)[1]
    same = _finding(id=note.id, kind="policy_warning", summary=note.summary)
    results = dataclasses.replace(results, findings=[same])
    assert gitlab.report(results, "detailed") == gitlab.report(results)


def test_detailed_example_is_a_valid_report(tmp_path):
    path = tmp_path / "cq.json"
    outcome = GitLabAnnotator().write(_example(), str(path), {}, "detailed")
    entries = _assert_code_quality(path)
    assert outcome.annotated == len(entries) > len(gitlab.report(_example()))
    assert outcome.path == str(path)


# ------------------------------------------------------------------ summary


def test_one_summary_entry_per_note_at_the_root():
    results = _example()
    notes = gate_notes(results)
    entries = gitlab.report(results)

    assert [e["check_name"] for e in entries] == [f"fossid-{n.gate}" for n in notes]
    assert [e["fingerprint"] for e in entries] == [n.id for n in notes]
    assert all(e["location"] == {"path": ".", "lines": {"begin": 1}} for e in entries)
    assert len(entries) == 5  # pending, policy files, policy dependencies, vulns, approvals


def test_summary_entry_text():
    results = _example()
    note = gate_notes(results)[0]
    entry = gitlab.note_entry(note)

    assert entry["description"] == (
        "3 files have matches to review. Review them in Workbench. "
        "https://workbench.example.com/nui/scans/42/audit/pending"
    )
    assert entry["content"]["body"] == (
        "3 files have matches to review. [Review them in Workbench]"
        "(https://workbench.example.com/nui/scans/42/audit/pending)."
    )
    assert entry["categories"] == ["Compatibility"]


def test_summary_vulnerabilities_are_security():
    entries = gitlab.report(_example())
    vulns = next(e for e in entries if e["check_name"] == "fossid-vulnerabilities")
    assert vulns["categories"] == ["Security"]


def test_summary_fingerprints_stay_the_same_when_counts_change():
    results = _example()
    fewer = dataclasses.replace(
        results,
        findings=[f for f in results.findings if f.location is None or f.location.begin_line > 1],
        gates={
            name: dataclasses.replace(entry, count=1, summary="Something else.")
            for name, entry in results.gates.items()
        },
    )
    before = {e["check_name"]: e["fingerprint"] for e in gitlab.report(results)}
    after = {e["check_name"]: e["fingerprint"] for e in gitlab.report(fewer)}
    assert after["fossid-pending_files"] == before["fossid-pending_files"]
    assert after["fossid-vulnerabilities"] == before["fossid-vulnerabilities"]


def test_summary_example_is_a_valid_report(tmp_path):
    path = tmp_path / "cq.json"
    outcome = GitLabAnnotator().write(_example(), str(path), {})
    entries = _assert_code_quality(path)
    assert outcome.annotated == len(entries) == 5


# ------------------------------------------------------------------ both modes


@pytest.mark.parametrize("mode", ["summary", "detailed"])
def test_empty_report_is_an_empty_array(tmp_path, mode):
    path = tmp_path / "cq.json"
    outcome = GitLabAnnotator().write(_results(), str(path), {}, mode)
    assert path.read_text() == "[]\n"
    assert outcome.annotated == 0


@pytest.mark.parametrize("mode", ["summary", "detailed"])
def test_default_path_and_directories(tmp_path, monkeypatch, mode):
    monkeypatch.chdir(tmp_path)
    outcome = GitLabAnnotator().write(_results(), None, {}, mode)
    assert outcome.path == "fossid-code-quality.json"
    GitLabAnnotator().write(_results(), "out/cq.json", {}, mode)
    assert (tmp_path / "out/cq.json").exists()


def test_text_is_utf8_without_escapes(tmp_path):
    path = tmp_path / "cq.json"
    finding = _finding(summary="Lines 2–3 match zlib.")
    GitLabAnnotator().write(_results([finding]), str(path), {}, "detailed")
    assert "Lines 2–3" in path.read_text(encoding="utf-8")


def test_unreadable_vulnerabilities_are_security_in_both_modes():
    error = _finding(kind="check_error", gate="vulnerabilities", location=None)
    gate = GateEntry(
        status="failed", enabled=True, passed=False, count=0, summary="Could not be checked."
    )
    results = _results([error], gates={"vulnerabilities": gate})
    for mode in ("summary", "detailed"):
        entries = gitlab.report(results, mode)
        assert entries and all(entry["categories"] == ["Security"] for entry in entries)
