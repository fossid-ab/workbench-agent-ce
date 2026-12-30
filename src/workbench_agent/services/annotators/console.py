# workbench_agent/services/annotators/console.py

"""
The console: what every ``evaluate-gates`` run prints, from its ``GateResults``.

One block per gate, in gate order: whether it passes and what it found, in the
same words as the annotations. When the run fails, what fails the job follows,
as detailed as the run made it. Then one list of Workbench pages, each once, so
the next step is a click away. This is not an ``--annotate`` target: it always
runs, whatever SCM there is.
"""

from typing import Dict, List

from workbench_agent.services.gate_results.model import (
    GATE_LABELS,
    STATUS_FAILED,
    STATUS_NOT_SUPPORTED,
    STATUS_OK,
    Finding,
    GateEntry,
    GateResults,
    Link,
)

RULE = "=" * 50
#: Findings listed in the console; the annotations have all of them.
FINDINGS_LIMIT = 20


def _state(entry: GateEntry) -> str:
    """``❌ fails the job``: an icon and a few words on how the gate went."""
    if entry.status == STATUS_FAILED:
        return f"{'❌' if entry.enabled else '⚠️'} could not be checked"
    if entry.status == STATUS_NOT_SUPPORTED:
        return f"{'❌' if entry.enabled else '⚠️'} not supported by this Workbench"
    if not entry.passed:
        return "❌ fails the job"
    if not entry.checked:
        return f"{'⚠️' if entry.enabled else '➖'} not checked"
    if not entry.summary:
        return "✅ nothing found"
    if entry.enabled:
        return "✅ passes"
    return "⚠️ found, not set to fail the job" if entry.action else "✅ nothing to do"


def gate_lines(gate: str, entry: GateEntry) -> List[str]:
    """
    A gate's block: its state, then what it found.

    What to do in Workbench is left to the next steps. A gate that read nothing
    says what to do here, since no Workbench page fixes that.
    """
    lines = [f"{GATE_LABELS.get(gate, gate)}: {_state(entry)}"]
    action = "" if entry.status == STATUS_OK and entry.checked else entry.action
    said = " ".join(part for part in (entry.summary, action) if part)
    if said:
        lines.append(f"   {said}")
    if entry.suppressed_by_vex:
        n = entry.suppressed_by_vex
        lines.append(f"   {n:,} CVE{'' if n == 1 else 's'} suppressed by VEX.")
    if entry.coverage:
        lines.append(f"   {entry.coverage}")
    return lines


def _finding_line(finding: Finding) -> str:
    """`` - src/a.c, lines 3–9: Part of this file matches ...``, or the summary alone."""
    location = finding.location
    if not location:
        return f" - {finding.summary}"
    where = location.path
    if location.end_line and location.end_line != location.begin_line:
        where += f", lines {location.begin_line}–{location.end_line}"
    return f" - {where}: {finding.summary}"


def finding_lines(findings: List[Finding]) -> List[str]:
    """What fails the job, up to ``FINDINGS_LIMIT`` of them."""
    if not findings:
        return []
    lines = [f"What fails the job ({len(findings):,}):"]
    lines += [_finding_line(f) for f in findings[:FINDINGS_LIMIT]]
    rest = len(findings) - FINDINGS_LIMIT
    if rest > 0:
        lines.append(f" ... and {rest:,} more: see the annotations or Workbench.")
    return lines


def next_steps(results: GateResults) -> List[Link]:
    """
    The Workbench pages to open next, each once, in gate order.

    When gates fail, the pages of those gates and of what fails them, other than
    files; otherwise
    the pages of gates that found something to do, though it does not fail the job.
    """
    failing = [entry for entry in results.gates.values() if not entry.passed]
    if failing:
        links = [link for entry in failing for link in entry.links]
        # A file's own page is in its annotation; here only the pages of the rest.
        links += [link for f in results.findings if not f.location for link in f.links]
    else:
        links = [link for e in results.gates.values() if e.action for link in e.links]
    unique: Dict[str, Link] = {}
    for link in links:
        unique.setdefault(link.url, link)
    return list(unique.values())


def next_step_lines(links: List[Link]) -> List[str]:
    """``Next Steps:`` and one line per page."""
    if not links:
        return []
    return ["Next Steps:"] + [
        f" 🔗 {link.label or 'Open in Workbench'}: {link.url}" for link in links
    ]


def print_results(results: GateResults) -> None:
    """Print every gate's block, what fails the job, the next steps and the overall result."""
    print(f"\n{RULE}\nGate Evaluation Summary:\n{RULE}")
    for gate, entry in results.gates.items():
        print("\n".join(gate_lines(gate, entry)))
    found = finding_lines(results.findings)
    if found:
        print("\n" + "\n".join(found))
    steps = next_step_lines(next_steps(results))
    if steps:
        print("\n" + "\n".join(steps))
    status = "✅ PASSED" if results.overall_passed else "❌ FAILED"
    print(f"{RULE}\nOverall Gate Status: {status}\n{RULE}")


__all__ = [
    "FINDINGS_LIMIT",
    "finding_lines",
    "gate_lines",
    "next_step_lines",
    "next_steps",
    "print_results",
]
