# workbench_agent/services/gates/approvals.py

"""
The component approvals gate: one finding per rejected component, and one per
other status that fails the job.
"""

import logging
from typing import Any, Dict, List, Optional, Sequence, Tuple

from workbench_agent.api.services.component_approval_service import approval_status
from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.model import (
    GATE_APPROVALS,
    KIND_APPROVAL,
    STATUS_NOT_SUPPORTED,
    STATUS_OK,
    Component,
    Finding,
    Link,
)
from workbench_agent.services.gates.base import (
    READ_ERRORS,
    GateOptions,
    GateRead,
    GateRun,
    failed_read,
    row_text,
)
from workbench_agent.services.gates.common import (
    GateSummary,
    bullets,
    component_label,
    count_list,
    message,
    name_list,
    page_links,
    plural,
    review_action,
)

logger = logging.getLogger("workbench-agent")


def _components(n: int) -> str:
    return plural(n, "component", "components")


def _request(run: GateRun) -> bool:
    """Request approval for the scan's components that have none; whether that worked."""
    try:
        created = run.client.approvals.request_approvals(run.scan_code)
    except READ_ERRORS as e:
        # Keep going: the components without a request show as not requested.
        print(f"\n⚠️ Warning: Failed to request component approvals: {e}")
        logger.debug("Failed to request component approvals", exc_info=True)
        return False
    if created:
        print(f"Requested approval for {_components(len(created))} of this scan.")
    else:
        print("No new approval requests were needed for this scan.")
    return True


def read(run: GateRun) -> GateRead:
    """
    The approval status of each of the scan's components; any in a status of
    ``--fail-on-approval-status`` fail the gate.
    """
    fail_on = list(run.options.approval_fail_on)
    enabled = bool(fail_on)
    approvals = run.client.approvals
    if not approvals.is_supported():
        return GateRead(status=STATUS_NOT_SUPPORTED, enabled=enabled, passed=not enabled, count=0)
    requested = _request(run) if run.options.request_approvals else False
    try:
        scan_approvals = approvals.get_scan_approvals(run.project_code, run.scan_code)
    except READ_ERRORS as e:
        return failed_read("component approvals", e, enabled)
    if scan_approvals.missing_ids:
        print(
            f"\n⚠️ Warning: {_components(len(scan_approvals.missing_ids))} of this scan "
            "not found in the project's component list; not counted."
        )
    rows = list(scan_approvals.components)
    not_requested = scan_approvals.counts().get("not_requested", 0)
    if not_requested and run.options.request_approvals and not requested:
        print("Note: approval could not be requested, so these components show as not requested.")
    elif not_requested and not run.options.request_approvals:
        print(
            f"Note: {_components(not_requested)} without an approval request. Request "
            "approvals in Workbench, or re-run with --request-approvals."
        )
    return GateRead(
        status=STATUS_OK,
        enabled=enabled,
        passed=not any(approval_status(row) in fail_on for row in rows),
        count=len(rows),
        items=rows,
    )


def look_up(run: GateRun, read: GateRead) -> None:
    """Nothing: the read has everything the findings need."""
    return None


#: How a summary words each status: alone (one, many), and in a list of several.
#: Any other status goes by its own name, between these and ``approved``.
STATUS_WORDS = {
    "rejected": (
        ("is rejected for use in this project", "are rejected for use in this project"),
        "rejected",
    ),
    "pending": (("is pending approval", "are pending approval"), "pending approval"),
    "not_requested": (
        ("has no approval request", "have no approval request"),
        "without an approval request",
    ),
}


#: The longest reject reason shown in a text; the whole reason is in the details.
REASON_LIMIT = 200


def _status_words(status: str, n: int) -> str:
    """``4 components are pending approval``."""
    name = status.replace("_", " ")
    one, many = STATUS_WORDS.get(status, ((f"is {name}", f"are {name}"), ""))[0]
    return plural(n, f"component {one}", f"components {many}")


def _reason(comment: str) -> str:
    """``: "GPL not allowed"``, on one line; empty without a comment."""
    text = " ".join(comment.split()).rstrip(".")
    if len(text) > REASON_LIMIT:
        text = text[:REASON_LIMIT].rstrip() + "…"
    return f': "{text}"' if text else ""


def _finding(
    status: str,
    components: List[Dict[str, Any]],
    texts: Tuple[str, str],
    links: List[Link],
    extra: Sequence[str] = (),
    **fields: Any,
) -> Finding:
    rule_id = f"component-approval/{rules.slug(status)}"
    summary, action = texts
    return Finding(
        id=rules.fingerprint(
            KIND_APPROVAL, status, *(f"{c['name']}@{c['version']}" for c in components)
        ),
        kind=KIND_APPROVAL,
        gate=GATE_APPROVALS,
        rule_id=rule_id,
        risk=rules.approval_risk(status),
        blocking=True,
        title=fields.pop("title", rules.rule(rule_id).name),
        summary=summary,
        action=action,
        message=message(summary, action, links, extra),
        links=links,
        details={"status": status, "components": components},
        **fields,
    )


def _rejected_finding(component: Dict[str, Any], links: List[Link]) -> Finding:
    label = component_label(component["name"], component["version"])
    summary = f"{label} is rejected for use in this project{_reason(component['comment'])}."
    return _finding(
        "rejected",
        [component],
        (summary, "Remove or replace it."),
        links,
        title=f"Rejected component: {label}",
        component=Component(component["name"], component["version"]),
    )


def _status_finding(status: str, components: List[Dict[str, Any]], workbench_links: Any) -> Finding:
    """One finding for every component in a status other than ``rejected``."""
    n = len(components)
    links = page_links(workbench_links, "project_components")
    action = review_action(n)
    if status == "not_requested":
        # Approval is requested from the scan list, not from the components.
        links = page_links(workbench_links, "project_scans") or links
        action = "Request approval in Workbench."
    labels = [component_label(c["name"], c["version"]) for c in components]
    notes = [_reason(c["comment"]) for c in components]
    return _finding(
        status,
        components,
        (f"{_status_words(status, n)}: {name_list(components)}.", action),
        links,
        bullets([label + note for label, note in zip(labels, notes)]),
    )


def build_findings(
    read: GateRead,
    details: None,
    options: GateOptions,
    workbench_links: Any,
    source_root: Optional[str] = None,
) -> List[Finding]:
    """
    For the statuses that fail the job: one finding per rejected component, which
    each need their own fix, and one per other status, listing its components.
    """
    groups: Dict[str, Dict[Tuple[str, str], Dict[str, Any]]] = {}
    for row in read.items:
        status = approval_status(row)
        if status not in options.approval_fail_on:
            continue
        name, version = row_text(row, "name") or "unknown component", row_text(row, "version")
        groups.setdefault(status, {}).setdefault(
            (name, version),
            {
                "name": name,
                "version": version,
                "approver": row_text(row, "approver_username"),
                "comment": row_text(row, "approval_comment"),
            },
        )
    findings = []
    for status, by_name in groups.items():
        components = [by_name[key] for key in sorted(by_name)]
        if status == "rejected":
            links = page_links(workbench_links, "project_components")
            findings += [_rejected_finding(component, links) for component in components]
        else:
            findings.append(_status_finding(status, components, workbench_links))
    return findings


def summarize(read: GateRead, workbench_links: Any) -> GateSummary:
    """How many components have each approval status, the approved ones included."""
    links = page_links(workbench_links, "project_components")
    found = [approval_status(row) for row in read.items]
    if not found:
        return GateSummary(links=links)
    others = sorted(set(found) - set(STATUS_WORDS) - {"approved"})
    counts = {s: found.count(s) for s in (*STATUS_WORDS, *others, "approved") if s in found}
    waiting = len(found) - counts.get("approved", 0)
    if len(counts) == 1:
        (status,) = counts
        summary = f"{_status_words(status, len(found))}."
    else:
        labels = {
            STATUS_WORDS[s][1] if s in STATUS_WORDS else s.replace("_", " "): n
            for s, n in counts.items()
        }
        summary = f"{plural(len(found), 'component', 'components')}: {count_list(labels)}."
    return GateSummary(
        summary=summary,
        action=review_action(waiting) if waiting else "",
        risk=rules.approval_risk(next(iter(counts))) if waiting else "info",
        breakdown=counts,
        links=links,
    )
