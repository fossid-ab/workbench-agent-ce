# workbench_agent/services/annotators/console.py

"""
The console: what every ``evaluate-gates`` run prints, from its ``GateResults``.

One block per gate, in gate order: whether it passes and what it found, with the
same words as the annotations and the Workbench pages to act on. When the run
fails, what fails the job follows, as detailed as the run made it. This is not
an ``--annotate`` target: it always runs, whatever SCM there is.
"""

from typing import List

from workbench_agent.services.gate_results.model import (
    GATE_LABELS,
    STATUS_FAILED,
    STATUS_NOT_SUPPORTED,
    Finding,
    GateEntry,
    GateResults,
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
    if not entry.summary:
        return "✅ nothing found"
    if entry.enabled:
        return "✅ passes"
    return "⚠️ found, not set to fail the job" if entry.action else "✅ nothing to do"


def gate_lines(gate: str, entry: GateEntry) -> List[str]:
    """A gate's block: its state, what it found and what to do, then its Workbench pages."""
    lines = [f"{GATE_LABELS.get(gate, gate)}: {_state(entry)}"]
    said = " ".join(part for part in (entry.summary, entry.action) if part)
    if said:
        lines.append(f"   {said}")
    if entry.suppressed_by_vex:
        n = entry.suppressed_by_vex
        lines.append(f"   {n:,} CVE{'' if n == 1 else 's'} suppressed by VEX.")
    if entry.action:
        lines += [f"   🔗 {link.label or 'Open in Workbench'}: {link.url}" for link in entry.links]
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


def print_results(results: GateResults) -> None:
    """Print every gate's block, the findings when there are any, and the overall result."""
    print(f"\n{RULE}\nGate Evaluation Summary:\n{RULE}")
    for gate, entry in results.gates.items():
        print("\n".join(gate_lines(gate, entry)))
    found = finding_lines(results.findings)
    if found:
        print("\n" + "\n".join(found))
    status = "✅ PASSED" if results.overall_passed else "❌ FAILED"
    print(f"{RULE}\nOverall Gate Status: {status}\n{RULE}")


__all__ = ["FINDINGS_LIMIT", "finding_lines", "gate_lines", "print_results"]
