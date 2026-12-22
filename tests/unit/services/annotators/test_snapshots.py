"""
Everything each annotator writes, in every mode, compared with saved copies.

The copies in ``snapshots/`` show what a change does to the text people read. When
a change is meant, write them again and review the diff:

    UPDATE_SNAPSHOTS=1 pytest tests/unit/services/annotators/test_snapshots.py
"""

import os
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from workbench_agent.services.annotators import ANNOTATORS, run_annotator
from workbench_agent.services.annotators.base import MODE_DETAILED
from workbench_agent.services.gate_results import (
    GateOptions,
    GateRead,
    TopMatches,
    build_summary,
)
from workbench_agent.services.gate_results.lookups import (
    MatchLookup,
    PolicyDependency,
    PolicyFile,
    PolicyLists,
)
from workbench_agent.services.gate_results.model import (
    GATE_APPROVALS,
    GATE_PENDING,
    GATE_POLICY,
    GATE_VULNERABILITIES,
    GATES,
    PolicyRule,
    Target,
    TopMatch,
)

from ..helpers import build_gate_results

SNAPSHOTS = Path(__file__).parent / "snapshots"

GATED = GateOptions(
    fail_on_pending=True,
    fail_on_policy=True,
    vuln_threshold="high",
    approval_fail_on=["rejected", "not_requested"],
)


def _link(name, label):
    return {"url": f"https://wb.example.com/{name}", "message": label}


LINKS = SimpleNamespace(
    pending=_link("pending", "Review Pending IDs in Workbench"),
    policy=_link("policy", "Review policy warnings in Workbench"),
    identified=_link("identified", "View Identified Components"),
    dependencies=_link("dependencies", "View Dependencies"),
    vulnerabilities=_link("vulnerabilities", "Review Vulnerable Components in Workbench"),
    project_components=_link("components", "Review component approvals in Workbench"),
    scan=_link("scan", "View this Scan in Workbench"),
    project_scans=_link("project", "View this Project in Workbench"),
    file=lambda path: _link(f"file/{path}", "Identify this file in Workbench"),
)

MATCHES = TopMatches(
    by_path={
        "src/gpl.c": MatchLookup(
            top_match=TopMatch(
                component="op6",
                version="1.0",
                author="someone",
                match_type="full",
                hits="all",
                matched_file="drivers/vsf.c",
                source_url="https://github.com/x/op6",
                file_license="GPL-2.0-only",
                file_license_category="STRONG_COPYLEFT",
                component_license="GPL-2.0-or-later",
                component_license_category="STRONG_COPYLEFT",
            )
        ),
        "src/snippet.c": MatchLookup(
            top_match=TopMatch(
                component="zlib",
                version="1.3",
                match_type="partial",
                hits="12 (40%)",
                file_license="Zlib",
                file_license_category="PERMISSIVE",
            ),
            ranges=[(2, 3), (8, 8)],
            line_source="highlighting",
        ),
    },
    looked_up=3,
)


STRONG_COPYLEFT = PolicyRule(category="STRONG_COPYLEFT")
POLICY_LISTS = PolicyLists(
    files=[PolicyFile("src/editor.js", [STRONG_COPYLEFT], ["GPL-3.0-only"])],
    dependencies=[
        PolicyDependency(
            "ghostscript",
            "10.0.0",
            "AGPL-3.0-only",
            [PolicyRule(license="AGPL-3.0-only"), STRONG_COPYLEFT],
        ),
        PolicyDependency("readline", "8.2", "GPL-3.0-only", [STRONG_COPYLEFT]),
    ],
)


def _vuln(cve, severity, component, **extra):
    return {
        "cve": cve,
        "severity": severity,
        "component_name": component,
        "version": "1.0",
        "base_score": "9.8" if severity == "critical" else "5.0",
        **extra,
    }


def _component(name, status, **extra):
    return {"name": name, "version": "1.0", "approval_status": status, **extra}


def _something_everywhere(gated):
    """Something in every gate; ``gated`` decides whether the gates fail."""
    approvals = [
        _component("openssl", "rejected", approver_username="jdoe", approval_comment="No GPL"),
        _component("jq", "pending"),
        _component("curl", "not_requested"),
        _component("ok", "approved"),
    ]
    vulns = [
        _vuln("CVE-1", "critical", "lib", has_kev="1", epss_score="0.9"),
        _vuln("CVE-2", "medium", "lib"),
        _vuln("CVE-3", "medium", "other"),
        _vuln("CVE-4", None, "unscored"),
    ]
    suppressed = [
        _vuln("CVE-5", "critical", "lib", vuln_exp_status="not_affected"),
        _vuln("CVE-6", "low", "quiet", vuln_exp_status="false_positive"),
    ]
    files = ["src/snippet.c", "src/gpl.c", "src/none.c"]
    return {
        GATE_PENDING: GateRead("ok", gated, not gated, 3, items=files),
        GATE_POLICY: GateRead("ok", gated, not gated, 3, by_source={"files": 1, "dependencies": 2}),
        GATE_VULNERABILITIES: GateRead(
            "ok", gated, not gated, 4, items=vulns, suppressed=suppressed
        ),
        GATE_APPROVALS: GateRead("ok", gated, not gated, 4, items=approvals),
    }


def _long_lists():
    """More components than a message lists, and policy warnings without a split."""
    names = [f"lib{n:02}" for n in range(1, 24)]
    vulns = [_vuln(f"CVE-{n}", "high", name) for n, name in enumerate(names)]
    return {
        GATE_PENDING: GateRead("ok", True, True, 0),
        GATE_POLICY: GateRead("ok", True, False, 1200),
        GATE_VULNERABILITIES: GateRead("ok", True, False, 23, items=vulns),
        GATE_APPROVALS: GateRead(
            "ok", True, False, 23, items=[_component(name, "rejected") for name in names]
        ),
    }


def _unreadable():
    reads = {gate: GateRead("failed", True, False, 0, error="timeout.") for gate in GATES}
    reads[GATE_POLICY] = GateRead("failed", False, True, 0)
    reads[GATE_APPROVALS] = GateRead("not_supported", True, False, 0)
    return reads


CASES = {
    "failing_gates": (_something_everywhere(gated=True), GATED, LINKS),
    "advisory_gates": (_something_everywhere(gated=False), GateOptions(), LINKS),
    "long_lists": (_long_lists(), GATED, LINKS),
    "unreadable_gates": (_unreadable(), GATED, LINKS),
    "without_links": (_something_everywhere(gated=True), GATED, None),
    "clean_scan": ({gate: GateRead("ok", True, True, 0) for gate in GATES}, GATED, LINKS),
}


def _results(case, mode):
    reads, options, links = CASES[case]
    build = build_gate_results if mode == MODE_DETAILED else build_summary
    details = {
        "options": options,
        "top_matches": MATCHES,
        "policy_lists": POLICY_LISTS,
        "source_root": "/repo",
    }
    results = build(
        reads=reads,
        project=Target(name="Proj", code="PROJ", id=7),
        scan=Target(name="Scan", code="SCAN", id=42),
        overall_passed=all(read.passed for read in reads.values()),
        workbench_links=links,
        workbench_url="https://wb.example.com",
        workbench_version="2026.3.1",
        now=datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc),
        **(details if mode == MODE_DETAILED else {}),
    )
    results.generator["version"] = "0.0.0"  # not a difference worth a new copy
    return results


def _render(case, folder, capsys):
    """What every annotator prints and writes for one case, as one text."""
    sections, seen = [], {}
    for annotator in ANNOTATORS:
        for mode in annotator.modes:
            out = folder / f"{annotator.name}-{mode}"
            job_summary = folder / f"{annotator.name}-{mode}.md"
            env = {"GITHUB_STEP_SUMMARY": str(job_summary)}
            results = _results(case, mode)
            assert run_annotator(results, annotator, mode, str(out), env)
            parts = {"console": capsys.readouterr().out.replace(str(folder), "<folder>")}
            for name, path in (("job summary", job_summary), ("file", out)):
                if path.exists():
                    parts[name] = path.read_text(encoding="utf-8")
            for name, text in parts.items():
                heading = f"{annotator.name} {mode}: {name}"
                same = seen.setdefault(text, heading)
                body = text.strip("\n") if same == heading else f"(same as {same})"
                sections.append(f"===== {heading} =====\n{body}\n")
    return "\n".join(sections)


@pytest.mark.parametrize("case", CASES)
def test_output_matches_the_saved_copy(case, tmp_path, capsys):
    rendered = _render(case, tmp_path, capsys)
    saved = SNAPSHOTS / f"{case}.txt"
    if os.environ.get("UPDATE_SNAPSHOTS"):
        saved.parent.mkdir(exist_ok=True)
        saved.write_text(rendered, encoding="utf-8")
    assert rendered == saved.read_text(encoding="utf-8")


def test_every_saved_copy_has_a_case():
    assert {path.stem for path in SNAPSHOTS.glob("*.txt")} == set(CASES)
