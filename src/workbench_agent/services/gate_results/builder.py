# workbench_agent/services/gate_results/builder.py

"""
Build ``GateResults`` from what the ``evaluate-gates`` gates read.

The gates' own reads come in as ``GateRead`` values and the top KB matches, when
looked up, as ``TopMatches``. Each gate's findings and words come from its module
in ``gates``; this one puts them together. It makes no Workbench calls.
"""

from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from workbench_agent import __version__
from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.gates import approvals, pending, policy, vulnerabilities
from workbench_agent.services.gate_results.gates.common import (
    check_error_finding,
    page_links,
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


def _gate_entry(
    gate: str, read: GateRead, findings: List[Finding], workbench_links: Any
) -> GateEntry:
    """A gate's entry, with a summary only when it has findings."""
    module = GATE_MODULES[gate]
    if read.status == STATUS_FAILED:
        summary = findings[0].summary
        links = page_links(workbench_links, "scan")
    else:
        summary = module.gate_summary(read, findings) if findings else ""
        links = module.gate_links(read, workbench_links)
    return GateEntry(
        status=read.status,
        enabled=read.enabled,
        passed=read.passed,
        count=read.count,
        summary=summary,
        links=links,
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
    """
    ``GateResults`` for one run. ``reads`` holds a ``GateRead`` per gate name.

    ``top_matches`` (see ``lookups``) adds each pending file's best KB match;
    without it, the gates' own reads are all that is used.
    ``source_root`` (default: the working directory) is the checkout that file
    paths are made relative to.
    """
    matches = top_matches or TopMatches()
    findings: List[Finding] = []
    entries: Dict[str, GateEntry] = {}
    for gate in GATES:
        read = reads[gate]
        found = _gate_findings(gate, read, options, matches, workbench_links, source_root)
        entries[gate] = _gate_entry(gate, read, found, workbench_links)
        findings += found
    if reads[GATE_PENDING].status == STATUS_OK:
        entries[GATE_PENDING].top_matches_looked_up = matches.looked_up

    generated = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return GateResults(
        generator={"name": "workbench-agent", "version": __version__},
        generated_at=generated.isoformat(timespec="seconds").replace("+00:00", "Z"),
        workbench={"url": workbench_url, "version": workbench_version},
        project=_with_url(project, workbench_links, "project_scans"),
        scan=_with_url(scan, workbench_links, "scan"),
        gates=entries,
        overall_passed=overall_passed,
        findings=rules.sort_findings(findings),
        rules={rule_id: rules.rule(rule_id) for rule_id in sorted({f.rule_id for f in findings})},
    )


def _with_url(target: Target, workbench_links: Any, link_name: str) -> Target:
    """``target`` with its Workbench page, unless it already has one."""
    if target.url:
        return target
    link = workbench_link(workbench_links, link_name)
    return replace(target, url=link.url) if link else target


__all__ = ["GATE_MODULES", "build_gate_results"]
