# workbench_agent/services/annotators/notes.py

"""
Gate notes: what ``summary`` mode shows, the same for every SCM.

One note per gate with findings, in gate order, except policy warnings: one
note per source (identified files first, then dependencies), each linking to
its Workbench tab. A gate that could not be read is one note with the check
error's title. So there are at most five notes, whatever the scan's size.

Each annotator renders notes its own way: GitHub as workflow commands, GitLab as
Code Quality entries. A note's ``id`` is stable across runs, for SCMs that
track entries by fingerprint.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.model import (
    GATE_APPROVALS,
    GATE_PENDING,
    GATE_POLICY,
    GATE_VULNERABILITIES,
    GATES,
    KIND_CHECK_ERROR,
    RISKS,
    Finding,
    GateResults,
    Link,
)

GATE_LABELS = {
    GATE_PENDING: "Pending files",
    GATE_POLICY: "Policy warnings",
    GATE_VULNERABILITIES: "Vulnerabilities",
    GATE_APPROVALS: "Component approvals",
}

#: Gates noted once per finding instead of once per gate: policy warnings,
#: whose findings are its sources (identified files, dependencies), each with its tab.
PER_FINDING_GATES = (GATE_POLICY,)
#: Noted first among a gate's per-finding notes: FossID's own finding.
FIRST_RULE = "policy-warning/files"
#: The ``kind`` given to ``rules.fingerprint`` for a gate note's ``id``.
NOTE_KIND = "gate"


@dataclass(frozen=True)
class Note:
    """One summary annotation: what a gate (or a policy source) found and where to act."""

    #: Stable across runs: the gate's fingerprint, or the finding's ``id``.
    id: str
    gate: str
    #: Plain text, without an SCM prefix: ``Pending files gate failed``.
    title: str
    #: Any of its findings fails the job.
    blocking: bool
    #: The highest risk among its findings.
    risk: str
    #: Plain text: one sentence on what was found.
    summary: str
    links: List[Link] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)


def by_gate(findings: List[Finding]) -> List[Tuple[str, List[Finding]]]:
    """Findings grouped by gate, in gate order, leaving out gates with none."""
    groups: Dict[str, List[Finding]] = {}
    for finding in findings:
        groups.setdefault(finding.gate, []).append(finding)
    order = list(GATES) + sorted(g for g in groups if g not in GATES)
    return [(gate, groups[gate]) for gate in order if gate in groups]


def _highest_risk(findings: List[Finding]) -> str:
    return min((f.risk for f in findings), key=RISKS.index)


def _gate_note(results: GateResults, gate: str, findings: List[Finding]) -> Note:
    entry = results.gates.get(gate)
    blocking = any(f.blocking for f in findings)
    if len(findings) == 1 and findings[0].kind == KIND_CHECK_ERROR:
        title = findings[0].title
    else:
        label = GATE_LABELS.get(gate, gate)
        title = f"{label} gate failed" if blocking else label
    links = list(entry.links) if entry and entry.links else findings[0].links[:1]
    if not links and results.scan.url:
        links = [Link(url=results.scan.url, label="View this Scan in Workbench")]
    return Note(
        id=rules.fingerprint(NOTE_KIND, gate),
        gate=gate,
        title=title,
        blocking=blocking,
        risk=_highest_risk(findings),
        summary=(entry.summary if entry else "") or findings[0].summary,
        links=links,
        findings=list(findings),
    )


def _finding_note(finding: Finding) -> Note:
    return Note(
        id=finding.id,
        gate=finding.gate,
        title=finding.title,
        blocking=finding.blocking,
        risk=finding.risk,
        summary=finding.summary,
        links=list(finding.links),
        findings=[finding],
    )


def gate_notes(results: GateResults) -> List[Note]:
    """The notes for ``results``, in gate order (see the module docstring)."""
    notes: List[Note] = []
    for gate, findings in by_gate(results.findings):
        if gate in PER_FINDING_GATES and all(f.kind != KIND_CHECK_ERROR for f in findings):
            ordered = sorted(findings, key=lambda f: f.rule_id != FIRST_RULE)
            notes += [_finding_note(f) for f in ordered]
        else:
            notes.append(_gate_note(results, gate, findings))
    return notes


def link_lines(links: List[Link]) -> List[str]:
    """``<label>: <url>`` for each link, as plain text."""
    return [f"{link.label or 'Review in Workbench'}: {link.url}" for link in links]


__all__ = [
    "GATE_LABELS",
    "Note",
    "by_gate",
    "gate_notes",
    "link_lines",
]
