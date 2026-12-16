# workbench_agent/services/gate_results/gates/approvals.py

"""
The component approvals gate: one finding per unapproved status.
"""

from typing import Any, Dict, List

from workbench_agent.api.services.component_approval_service import approval_status
from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.gates.common import (
    COMPONENT_MESSAGE_LIMIT,
    component_label,
    count_list,
    name_list,
    page_links,
    plural,
    with_link,
)
from workbench_agent.services.gate_results.inputs import GateOptions, GateRead
from workbench_agent.services.gate_results.lookups import row_text
from workbench_agent.services.gate_results.model import GATE_APPROVALS, KIND_APPROVAL, Finding, Link

#: Approval statuses reported even when not gated; others only when gated.
REPORTED_APPROVAL_STATUSES = ("rejected", "pending")


def build_findings(read: GateRead, options: GateOptions, workbench_links: Any) -> List[Finding]:
    """One finding per unapproved status: rejected, pending, and any other status gated."""
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for row in read.items:
        status = approval_status(row)
        if status == "approved":
            continue
        if status not in REPORTED_APPROVAL_STATUSES and status not in options.approval_fail_on:
            continue
        groups.setdefault(status, []).append(
            {
                "name": row_text(row, "name") or "unknown component",
                "version": row_text(row, "version"),
                "approver": row_text(row, "approver_username"),
                "comment": row_text(row, "approval_comment"),
            }
        )
    links = page_links(workbench_links, "project_components")
    findings = []
    for status, components in groups.items():
        components.sort(key=lambda c: (c["name"], c["version"]))
        status_label = status.replace("_", " ")
        n = len(components)
        verb = "is" if n == 1 else "are"
        if status == "not_requested":
            lines = [f"{plural(n, 'component has', 'components have')} no approval request:"]
        else:
            lines = [f"{plural(n, 'component', 'components')} {verb} {status_label} in Workbench:"]
        shown = components[:COMPONENT_MESSAGE_LIMIT]
        entries = []
        for c in shown:
            entry = f"- {component_label(c['name'], c['version'])}"
            note = ", ".join(
                part
                for part in (
                    c["approver"] and status == "rejected" and f"by {c['approver']}",
                    c["comment"] and f"“{c['comment']}”",
                )
                if part
            )
            entries.append(f"{entry} ({note})" if note else entry)
        lines.append("\n".join(entries))
        if n > len(shown):
            lines.append(f"... and {n - len(shown)} more.")
        lines.append("**What to do**: please review them in Workbench.")
        rule_id = f"component-approval/{rules.slug(status)}"
        if status == "not_requested":
            summary = f"{plural(n, 'component has', 'components have')} no approval request"
        else:
            summary = f"{plural(n, 'component', 'components')} {verb} {status_label} in Workbench"
        findings.append(
            Finding(
                id=rules.fingerprint(
                    KIND_APPROVAL,
                    status,
                    *(f"{c['name']}@{c['version']}" for c in components),
                ),
                kind=KIND_APPROVAL,
                gate=GATE_APPROVALS,
                rule_id=rule_id,
                risk=rules.approval_risk(status),
                blocking=status in options.approval_fail_on,
                title=rules.rule(rule_id).name,
                summary=f"{summary}: {name_list(components)}.",
                message=with_link(lines, links),
                links=links,
                details={"status": status, "components": components},
            )
        )
    return findings


def gate_summary(read: GateRead, findings: List[Finding]) -> str:
    """How many components are not approved, by status."""
    statuses = {f.details.get("status", ""): len(f.details.get("components", [])) for f in findings}
    total = sum(statuses.values())
    labels = {status.replace("_", " "): n for status, n in statuses.items()}
    return f"{plural(total, 'component is', 'components are')} not approved: {count_list(labels)}."


def gate_links(read: GateRead, workbench_links: Any) -> List[Link]:
    """The project's components."""
    return page_links(workbench_links, "project_components")
