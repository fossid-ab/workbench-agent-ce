# workbench_agent/services/gates/results.py

"""
Build ``GateResults`` from what the ``evaluate-gates`` gates read.

The gates' own reads come in as ``GateRead`` values, and what was looked up as
``TopMatches`` and ``PolicyLists``. There are two steps: ``build_summary`` describes
every gate from its read, and ``add_details`` adds the findings that fail the job.
Each gate's words and findings come from its module in ``gates``. Nothing here
calls Workbench.
"""

from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from workbench_agent import __version__
from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.model import (
    GATE_APPROVALS,
    GATE_PENDING,
    GATE_POLICY,
    GATE_VULNERABILITIES,
    GATES,
    STATUS_FAILED,
    STATUS_NOT_SUPPORTED,
    STATUS_OK,
    Finding,
    GateEntry,
    GateResults,
    Target,
)
from workbench_agent.services.gates import approvals, pending, policy, vulnerabilities
from workbench_agent.services.gates.base import GateOptions, GateRead, GateRun, in_threads
from workbench_agent.services.gates.common import (
    check_error_finding,
    failed_summary,
    unsupported_summary,
    with_coverage,
    workbench_link,
)
from workbench_agent.services.gates.pending import TopMatches

#: Each gate's module: see the package's docstring for what each has.
GATE_MODULES: Dict[str, Any] = {
    GATE_PENDING: pending,
    GATE_POLICY: policy,
    GATE_VULNERABILITIES: vulnerabilities,
    GATE_APPROVALS: approvals,
}


def read_gates(run: GateRun) -> Dict[str, GateRead]:
    """Every gate's read, in gate order. They do not depend on each other, so they run at once."""
    reads: Dict[str, GateRead] = {}
    for gate, read, error in in_threads(lambda g: GATE_MODULES[g].read(run), list(GATES)):
        if error is not None:
            raise error
        reads[gate] = read  # type: ignore[assignment]
    return {gate: reads[gate] for gate in GATES}


def look_up_details(run: GateRun, reads: Dict[str, GateRead]) -> Dict[str, Any]:
    """What each gate's findings need beyond its read; ``None`` for a gate with nothing to add."""
    return {gate: GATE_MODULES[gate].look_up(run, reads[gate]) for gate in GATES}


def _gate_findings(
    gate: str,
    read: GateRead,
    details: Any,
    options: GateOptions,
    workbench_links: Any,
    source_root: Optional[str],
) -> List[Finding]:
    """What makes a gate fail the job; nothing for a gate that is not supported."""
    if read.status == STATUS_FAILED:
        return [check_error_finding(gate, read, workbench_links)] if read.enabled else []
    if read.status != STATUS_OK:
        return []
    return GATE_MODULES[gate].build_findings(read, details, options, workbench_links, source_root)


def _gate_entry(
    gate: str, read: GateRead, workbench_links: Any, not_scanned: Sequence[str]
) -> GateEntry:
    """A gate's entry, from its own read and what was never scanned."""
    if read.status == STATUS_FAILED:
        found = failed_summary(gate, read, workbench_links)
    elif read.status == STATUS_NOT_SUPPORTED:
        found = unsupported_summary(gate, read)
    else:
        found = GATE_MODULES[gate].summarize(read, workbench_links)
        found = with_coverage(gate, read, found, not_scanned)
    readable = read.status == STATUS_OK
    return GateEntry(
        status=read.status,
        enabled=read.enabled,
        passed=read.passed,
        count=read.count,
        summary=found.summary,
        action=found.action,
        risk=found.risk,
        breakdown=found.breakdown,
        parts=found.parts,
        links=found.links,
        top_matches_looked_up=0 if gate == GATE_PENDING and readable else None,
        suppressed_by_vex=(
            len(read.suppressed) if gate == GATE_VULNERABILITIES and readable else None
        ),
        checked=found.checked,
        coverage=found.coverage,
    )


def build_summary(
    *,
    reads: Dict[str, GateRead],
    project: Target,
    scan: Target,
    overall_passed: bool,
    workbench_links: Any = None,
    workbench_url: str = "",
    workbench_version: str = "",
    not_scanned: Sequence[str] = (),
    now: Optional[datetime] = None,
) -> GateResults:
    """
    ``GateResults`` with every gate's entry and no findings. ``reads`` holds a
    ``GateRead`` per gate name. ``not_scanned`` is what no scan ever covered:
    ``files`` without a KB scan, ``dependencies`` without a dependency analysis.
    """
    generated = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return GateResults(
        generator={"name": "workbench-agent", "version": __version__},
        generated_at=generated.isoformat(timespec="seconds").replace("+00:00", "Z"),
        workbench={"url": workbench_url, "version": workbench_version},
        project=_with_url(project, workbench_links, "project_scans"),
        scan=_with_url(scan, workbench_links, "scan"),
        gates={
            gate: _gate_entry(gate, reads[gate], workbench_links, not_scanned) for gate in GATES
        },
        overall_passed=overall_passed,
    )


def add_details(
    results: GateResults,
    *,
    reads: Dict[str, GateRead],
    options: GateOptions,
    details: Optional[Dict[str, Any]] = None,
    workbench_links: Any = None,
    source_root: Optional[str] = None,
) -> GateResults:
    """
    A copy of ``results`` with the findings: what fails the job under ``options``,
    and nothing else. The summaries stay as they are.

    ``details`` is what ``look_up_details`` returned, by gate; without it, the
    gates' own reads are all that is used. ``source_root`` (default: the working
    directory) is the checkout that file paths are made relative to.
    """
    found = details or {}
    findings: List[Finding] = []
    for gate in GATES:
        read = reads[gate]
        findings += _gate_findings(
            gate, read, found.get(gate), options, workbench_links, source_root
        )
    gates = dict(results.gates)
    matches = found.get(GATE_PENDING)
    if reads[GATE_PENDING].status == STATUS_OK:
        looked_up = matches.looked_up if isinstance(matches, TopMatches) else 0
        gates[GATE_PENDING] = replace(gates[GATE_PENDING], top_matches_looked_up=looked_up)
    return replace(
        results,
        gates=gates,
        findings=rules.sort_findings(findings),
        rules={rule_id: rules.rule(rule_id) for rule_id in sorted({f.rule_id for f in findings})},
    )


def _with_url(target: Target, workbench_links: Any, link_name: str) -> Target:
    """``target`` with its Workbench page, unless it already has one."""
    if target.url:
        return target
    link = workbench_link(workbench_links, link_name)
    return replace(target, url=link.url) if link else target


__all__ = [
    "GATE_MODULES",
    "add_details",
    "build_summary",
    "look_up_details",
    "read_gates",
]
