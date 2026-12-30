# workbench_agent/services/gates/vulnerabilities.py

"""
The vulnerabilities gate: one finding per severity that fails the job.
"""

import logging
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Tuple

from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.model import (
    GATE_VULNERABILITIES,
    KIND_VULNERABILITY,
    STATUS_OK,
    Finding,
    FindingPart,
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
    and_list,
    bullets,
    component_label,
    count_list,
    dependency_part,
    message,
    name_list,
    page_links,
    plural,
    review_action,
)
from workbench_agent.services.gates.manifests import Manifests

logger = logging.getLogger("workbench-agent")

# Scan-level VEX states (``vuln_exp_status``) that take a vulnerability out of
# the gate: CycloneDX ``not_affected``, ``false_positive``, ``resolved`` and
# ``resolved_with_pedigree``, plus ``fixed`` from VEX imported into Workbench.
# Everything else counts, ``exploitable`` included whatever its response:
# accepting an exploitable risk is the CI/CD system's call.
VEX_SUPPRESSING_STATES = frozenset(
    {"not_affected", "false_positive", "resolved", "resolved_with_pedigree", "fixed"}
)


def _split_by_vex(
    vulnerabilities: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Separate rows whose VEX state suppresses them from the rows the gate counts.

    Returns ``(counted_rows, suppressed_rows)``.
    """
    if vulnerabilities and not any("vuln_exp_status" in v for v in vulnerabilities):
        logger.debug("Vulnerability rows carry no VEX fields; every row counts.")
    counted: List[Dict[str, Any]] = []
    suppressed: List[Dict[str, Any]] = []
    for vuln in vulnerabilities:
        state = rules.vex_state(vuln)
        if state in VEX_SUPPRESSING_STATES:
            suppressed.append(vuln)
            logger.debug(
                "Suppressed by VEX: %s in %s %s (state=%s, justification=%s)",
                vuln.get("cve") or "unknown CVE",
                vuln.get("component_name") or vuln.get("name") or "unknown component",
                vuln.get("version") or "",
                state,
                vuln.get("vuln_exp_justification") or "none",
            )
        else:
            counted.append(vuln)
    return counted, suppressed


def read(run: GateRun) -> GateRead:
    """
    The scan's CVEs that count; any at or above ``--fail-on-vuln-severity`` fail
    the gate.
    """
    threshold = run.options.vuln_threshold
    try:
        rows = run.client.vulnerability.list_scan_vulnerabilities(run.scan_code, require_all=True)
    except READ_ERRORS as e:
        return failed_read("for vulnerabilities", e, bool(threshold))
    suppressed: List[Dict[str, Any]] = []
    if not run.options.ignore_vex:
        rows, suppressed = _split_by_vex(rows)
    if suppressed:
        by_state = Counter(rules.vex_state(row) for row in suppressed)
        states = ", ".join(f"{state} {n}" for state, n in sorted(by_state.items()))
        print(f"Suppressed by VEX: {len(suppressed)} ({states})")
    failing = any(rules.vulnerability_blocking(rules.vuln_severity(r), threshold) for r in rows)
    return GateRead(
        status=STATUS_OK,
        enabled=bool(threshold),
        passed=not failing,
        count=len(rows),
        items=rows,
        suppressed=suppressed,
    )


def look_up(run: GateRun, read: GateRead) -> Optional[List[Dict[str, Any]]]:
    """The scan's dependencies, to tell where the vulnerable ones are declared."""
    if read.status != STATUS_OK or read.passed:
        return None
    try:
        return run.client.dependencies.list_dependencies(run.scan_code)
    except READ_ERRORS as e:
        print(
            f"⚠️ Warning: The scan's dependencies could not be listed ({e}); "
            "vulnerabilities are reported without the manifest they come from."
        )
        return None


def _vuln_component(row: Dict[str, Any]) -> Tuple[str, str]:
    return (
        row_text(row, "component_name", "component", "name"),
        row_text(row, "version", "component_version"),
    )


def _as_float(value: Any) -> Optional[float]:
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _cve(row: Dict[str, Any], suppressed: bool) -> Dict[str, Any]:
    return {
        "cve": row_text(row, "cve") or "unknown CVE",
        "severity": rules.vuln_severity(row),
        "base_score": _as_float(row.get("base_score")),
        "cvss_version": row_text(row, "cvss_version"),
        "vector": row_text(row, "vector_string"),
        "epss_score": _as_float(row.get("epss_score")),
        "kev": str(row.get("has_kev") or "").strip().lower() in ("1", "true"),
        "vex_state": rules.vex_state(row),
        "suppressed": suppressed,
    }


def _max_score(cves: Iterable[Dict[str, Any]]) -> Optional[float]:
    scores = [c["base_score"] for c in cves if c["base_score"] is not None]
    return max(scores) if scores else None


def _breakdown(cves: List[Dict[str, Any]]) -> str:
    """``1 critical, 2 high`` for a component's counted CVEs."""
    counts = {s: sum(1 for c in cves if c["severity"] == s) for s in rules.SEVERITIES}
    return ", ".join(f"{n} {s}" for s, n in counts.items() if n)


def _component_part(
    component: Dict[str, Any], component_id: str, manifests: Manifests, links: List[Link]
) -> List[FindingPart]:
    """``lodash 4.17.4 has 1 critical and 2 high vulnerabilities.``, with its CVEs."""
    name, version = component["name"], component["version"]
    n = component["counted"]
    summary = (
        f"{component_label(name, version)} has {and_list(component['breakdown'].split(', '))} "
        f"{'vulnerability' if n == 1 else 'vulnerabilities'}."
    )
    cves = [
        f"{c['cve']}: {c['severity']}"
        + (f", CVSS {c['base_score']:g}" if c["base_score"] is not None else "")
        for c in component["cves"]
        if not c["suppressed"]
    ]
    declaration = manifests.declaration(name, version, component_id)
    return dependency_part(
        KIND_VULNERABILITY, name, version, (summary, bullets(cves)), declaration, links
    )


def _vex_line(severity: str, n: int) -> str:
    label = severity.capitalize()
    return f"{plural(n, f'{label} CVE is', f'{label} CVEs are')} suppressed by VEX."


def build_findings(
    read: GateRead,
    details: Optional[List[Dict[str, Any]]],
    options: GateOptions,
    workbench_links: Any,
    source_root: Optional[str] = None,
) -> List[Finding]:
    """
    One finding per severity that fails the job: the components whose highest
    counted CVE has it.

    Each component appears once, under its highest severity. CVEs that VEX took
    out of the gate are counted by their own severity, in the group of that severity.
    ``details`` has the scan's dependencies: those with a known manifest get a part.
    """
    manifests = Manifests(details or [], source_root)
    component_ids = {_vuln_component(row): row_text(row, "component_id") for row in read.items}
    counted, suppressed = read.items, read.suppressed
    components: Dict[Tuple[str, str], Dict[str, List[Dict[str, Any]]]] = {}
    for rows, key in ((counted, "counted"), (suppressed, "suppressed")):
        for row in rows:
            group = components.setdefault(_vuln_component(row), {"counted": [], "suppressed": []})
            group[key].append(_cve(row, key == "suppressed"))
    by_severity: Dict[str, List[Dict[str, Any]]] = {s: [] for s in rules.SEVERITIES}
    for (name, version), group in components.items():
        cves = sorted(
            group["counted"] + group["suppressed"],
            key=lambda c: (c["suppressed"], rules.SEVERITIES.index(c["severity"]), c["cve"]),
        )
        if group["counted"]:
            worst = min(rules.SEVERITIES.index(c["severity"]) for c in group["counted"])
            by_severity[rules.SEVERITIES[worst]].append(
                {
                    "name": name or "unknown component",
                    "version": version,
                    "counted": len(group["counted"]),
                    "breakdown": _breakdown(group["counted"]),
                    "max_base_score": _max_score(group["counted"]),
                    "kev": any(c["kev"] for c in group["counted"]),
                    "cves": cves,
                }
            )
    vex_counts = {
        s: sum(1 for r in suppressed if rules.vuln_severity(r) == s) for s in rules.SEVERITIES
    }
    links = page_links(workbench_links, "vulnerabilities")

    findings = []
    for severity in rules.VULN_SEVERITIES:
        group_rows = by_severity[severity]
        if not group_rows or not rules.vulnerability_blocking(severity, options.vuln_threshold):
            continue
        group_rows.sort(key=lambda c: (-c["counted"], c["name"], c["version"]))
        n = len(group_rows)
        summary = (
            f"{plural(n, 'component has', 'components have')} {severity} vulnerabilities: "
            f"{name_list(group_rows)}."
        )
        action = review_action(n)
        extra = bullets(
            [f"{component_label(c['name'], c['version'])}: {c['breakdown']}" for c in group_rows]
        )
        if vex_counts[severity]:
            extra.append(_vex_line(severity, vex_counts[severity]))
        rule_id = f"vulnerability/{severity}"
        findings.append(
            Finding(
                id=rules.fingerprint(
                    KIND_VULNERABILITY,
                    severity,
                    *sorted(f"{c['name']}@{c['version']}" for c in group_rows),
                ),
                kind=KIND_VULNERABILITY,
                gate=GATE_VULNERABILITIES,
                rule_id=rule_id,
                risk=rules.vulnerability_risk(severity),
                blocking=True,
                title=rules.rule(rule_id).name,
                summary=summary,
                action=action,
                message=message(summary, action, links, extra),
                links=links,
                details={
                    "severity": severity,
                    "suppressed_by_vex": vex_counts[severity],
                    "max_base_score": _max_score(
                        cve for c in group_rows for cve in c["cves"] if not cve["suppressed"]
                    ),
                    "components": group_rows,
                },
                parts=[
                    part
                    for c in group_rows
                    for part in _component_part(
                        c, component_ids.get((c["name"], c["version"]), ""), manifests, links
                    )
                ],
            )
        )
    return findings


def summarize(read: GateRead, workbench_links: Any) -> GateSummary:
    """``5 components have vulnerabilities: 2 critical, 3 high.``, by highest counted severity."""
    links = page_links(workbench_links, "vulnerabilities")
    worst: Dict[Tuple[str, str], int] = {}
    for row in read.items:
        component, rank = _vuln_component(row), rules.SEVERITIES.index(rules.vuln_severity(row))
        worst[component] = min(rank, worst.get(component, rank))
    if not worst:
        return GateSummary(links=links)
    ranks = list(worst.values())
    breakdown = {s: ranks.count(i) for i, s in enumerate(rules.SEVERITIES) if i in ranks}
    return GateSummary(
        summary=(
            f"{plural(len(worst), 'component has', 'components have')} vulnerabilities: "
            f"{count_list(breakdown)}."
        ),
        action="Review them in Workbench.",
        risk=rules.vulnerability_risk(rules.SEVERITIES[min(ranks)]),
        breakdown=breakdown,
        links=links,
    )
