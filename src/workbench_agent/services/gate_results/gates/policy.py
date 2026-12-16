# workbench_agent/services/gate_results/gates/policy.py

"""
The policy warnings gate: one finding per source, identified files and dependencies.
"""

from typing import Any, Dict, List

from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.gates.common import (
    page_links,
    plural,
    with_link,
    workbench_link,
)
from workbench_agent.services.gate_results.inputs import GateOptions, GateRead
from workbench_agent.services.gate_results.model import GATE_POLICY, KIND_POLICY, Finding, Link

#: Policy findings by source: rule id, what the count is of (one, many), and the
#: Workbench tab where they are reviewed, with its label.
POLICY_SOURCES = {
    "files": (
        rules.POLICY_FILES_RULE,
        ("identified file has", "identified files have"),
        "identified",
        "Review policy warnings in identified files",
    ),
    "dependencies": (
        "policy-warning/dependencies",
        ("dependency has", "dependencies have"),
        "dependencies",
        "Review policy warnings in dependencies",
    ),
}


def _source_links(read: GateRead, workbench_links: Any) -> Dict[str, Link]:
    """The Identified or Dependencies tab, by source, for the sources with warnings."""
    links = {}
    for source, (_, _, name, label) in POLICY_SOURCES.items():
        link = workbench_link(workbench_links, name) if read.by_source.get(source) else None
        if link:
            links[source] = Link(url=link.url, label=label)
    return links


def gate_links(read: GateRead, workbench_links: Any) -> List[Link]:
    """The tabs of the sources with warnings; the license review when Workbench gives none."""
    links = list(_source_links(read, workbench_links).values())
    return links or page_links(workbench_links, "policy")


def _scan_total(read: GateRead) -> str:
    """``This scan has 573 policy warnings: 51 in identified files, 522 in dependencies.``"""
    text = f"This scan has {plural(read.count, 'policy warning', 'policy warnings')}"
    files, dependencies = read.by_source.get("files", 0), read.by_source.get("dependencies", 0)
    if files and dependencies:
        return f"{text}: {files:,} in identified files, {dependencies:,} in dependencies."
    if files or dependencies:
        return f"{text}, all in {'identified files' if files else 'dependencies'}."
    return text + "."


def build_findings(read: GateRead, options: GateOptions, workbench_links: Any) -> List[Finding]:
    """
    One finding per source with warnings, identified files and dependencies, each
    linking to its Workbench tab; which rule each one triggers is listed there.
    Without Workbench's split, one finding for the total.
    """
    if read.count <= 0:
        return []
    links = _source_links(read, workbench_links)
    counts = [(s, n) for s, n in read.by_source.items() if n > 0 and s in POLICY_SOURCES]
    if not counts:
        counts = [("all", read.count)]
    findings = []
    for source, count in counts:
        if source == "all":
            rule_id = "policy-warning"
            summary = _scan_total(read)
            source_links = gate_links(read, workbench_links)
        else:
            rule_id, (one, many), _, _ = POLICY_SOURCES[source]
            summary = f"{plural(count, one, many)} policy warnings."
            source_links = [links[source]] if source in links else []
        lines = [
            summary,
            "**What to do**: review them in Workbench, which shows the policy rule each one "
            "triggers.",
        ]
        findings.append(
            Finding(
                id=rules.fingerprint(KIND_POLICY, source),
                kind=KIND_POLICY,
                gate=GATE_POLICY,
                rule_id=rule_id,
                risk=rules.POLICY_RISK,
                blocking=options.fail_on_policy,
                title=rules.rule(rule_id).name,
                summary=summary,
                message=with_link(lines, source_links),
                links=source_links,
                details={"source": source, "count": count},
            )
        )
    return findings


def gate_summary(read: GateRead, findings: List[Finding]) -> str:
    """The total, with how many are in identified files and in dependencies."""
    return _scan_total(read)
