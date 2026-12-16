# workbench_agent/services/gate_results/builder.py

"""
Build ``GateResults`` from what the ``evaluate-gates`` gates read.

The gates' own reads come in as ``GateRead`` values and the top KB matches, when
looked up, as ``TopMatches``. There are two steps: ``build_summary`` describes every
gate from its read, and ``add_details`` adds the findings. Each gate's words and
findings come from its module in ``gates``. Nothing here calls Workbench.
"""

from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from workbench_agent import __version__
from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.gates import approvals, pending, policy, vulnerabilities
from workbench_agent.services.gate_results.gates.common import (
    check_error_finding,
    failed_summary,
    unsupported_summary,
    workbench_link,
)
from workbench_agent.services.gate_results.inputs import GateOptions, GateRead
from workbench_agent.services.gate_results.lookups import TopMatches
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

#: The module that words each gate's results.
GATE_MODULES: Dict[str, Any] = {
    GATE_PENDING: pending,
    GATE_POLICY: policy,
    GATE_VULNERABILITIES: vulnerabilities,
    GATE_APPROVALS: approvals,
}


def _gate_findings(
    gate: str,
    read: GateRead,
    options: GateOptions,
    matches: TopMatches,
    workbench_links: Any,
    source_root: Optional[str],
) -> List[Finding]:
    """A gate's findings: its check error when the read failed, none when not supported."""
    if read.status == STATUS_FAILED:
        return [check_error_finding(gate, read, workbench_links)]
    if read.status != STATUS_OK:
        return []
    if gate == GATE_PENDING:
        return pending.build_findings(read, options, workbench_links, matches, source_root)
    return GATE_MODULES[gate].build_findings(read, options, workbench_links)


def _gate_entry(gate: str, read: GateRead, workbench_links: Any) -> GateEntry:
    """A gate's entry, from its own read."""
    if read.status == STATUS_FAILED:
        found = failed_summary(gate, read, workbench_links)
    elif read.status == STATUS_NOT_SUPPORTED:
        found = unsupported_summary(gate, read)
    else:
        found = GATE_MODULES[gate].summarize(read, workbench_links)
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
    now: Optional[datetime] = None,
) -> GateResults:
    """
    ``GateResults`` with every gate's entry and no findings. ``reads`` holds a
    ``GateRead`` per gate name; nothing else is needed.
    """
    generated = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return GateResults(
        generator={"name": "workbench-agent", "version": __version__},
        generated_at=generated.isoformat(timespec="seconds").replace("+00:00", "Z"),
        workbench={"url": workbench_url, "version": workbench_version},
        project=_with_url(project, workbench_links, "project_scans"),
        scan=_with_url(scan, workbench_links, "scan"),
        gates={gate: _gate_entry(gate, reads[gate], workbench_links) for gate in GATES},
        overall_passed=overall_passed,
    )


def add_details(
    results: GateResults,
    *,
    reads: Dict[str, GateRead],
    options: GateOptions,
    top_matches: Optional[TopMatches] = None,
    workbench_links: Any = None,
    source_root: Optional[str] = None,
) -> GateResults:
    """
    A copy of ``results`` with the gates' findings; the summaries stay as they are.

    ``top_matches`` (see ``lookups``) adds each pending file's best KB match;
    without it, the gates' own reads are all that is used.
    ``source_root`` (default: the working directory) is the checkout that file
    paths are made relative to.
    """
    matches = top_matches or TopMatches()
    findings: List[Finding] = []
    for gate in GATES:
        findings += _gate_findings(
            gate, reads[gate], options, matches, workbench_links, source_root
        )
    gates = dict(results.gates)
    if reads[GATE_PENDING].status == STATUS_OK:
        gates[GATE_PENDING] = replace(gates[GATE_PENDING], top_matches_looked_up=matches.looked_up)
    return replace(
        results,
        gates=gates,
        findings=rules.sort_findings(findings),
        rules={rule_id: rules.rule(rule_id) for rule_id in sorted({f.rule_id for f in findings})},
    )


def build_gate_results(
    *,
    reads: Dict[str, GateRead],
    options: GateOptions,
    project: Target,
    scan: Target,
    overall_passed: bool,
    top_matches: Optional[TopMatches] = None,
    workbench_links: Any = None,
    workbench_url: str = "",
    workbench_version: str = "",
    source_root: Optional[str] = None,
    now: Optional[datetime] = None,
) -> GateResults:
    """``build_summary``, then ``add_details``."""
    results = build_summary(
        reads=reads,
        project=project,
        scan=scan,
        overall_passed=overall_passed,
        workbench_links=workbench_links,
        workbench_url=workbench_url,
        workbench_version=workbench_version,
        now=now,
    )
    return add_details(
        results,
        reads=reads,
        options=options,
        top_matches=top_matches,
        workbench_links=workbench_links,
        source_root=source_root,
    )


def _with_url(target: Target, workbench_links: Any, link_name: str) -> Target:
    """``target`` with its Workbench page, unless it already has one."""
    if target.url:
        return target
    link = workbench_link(workbench_links, link_name)
    return replace(target, url=link.url) if link else target


__all__ = ["GATE_MODULES", "add_details", "build_gate_results", "build_summary"]
