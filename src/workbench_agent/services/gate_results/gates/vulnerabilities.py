# workbench_agent/services/gate_results/gates/vulnerabilities.py

"""
The vulnerabilities gate: one finding per severity, and what VEX took out.
"""

from typing import Any, Dict, Iterable, List, Optional, Tuple

from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.gates.common import (
    COMPONENT_MESSAGE_LIMIT,
    GateSummary,
    component_label,
    count_list,
    name_list,
    page_links,
    plural,
    with_link,
)
from workbench_agent.services.gate_results.inputs import GateOptions, GateRead
from workbench_agent.services.gate_results.lookups import row_text
from workbench_agent.services.gate_results.model import (
    GATE_VULNERABILITIES,
    KIND_VULNERABILITY,
    Finding,
)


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


def _vex_line(severity: str, n: int) -> str:
    label = severity.capitalize()
    return f"{plural(n, f'{label} CVE is', f'{label} CVEs are')} suppressed by VEX."


def build_findings(read: GateRead, options: GateOptions, workbench_links: Any) -> List[Finding]:
    """
    One finding per severity: the components whose highest counted CVE has it.

    Each component appears once, under its highest severity. CVEs that VEX took
    out of the gate are counted by their own severity, in the group of that
    severity or, when it has no components, in one non-blocking VEX finding.
    """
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
    leftover_vex = {}
    for severity in rules.SEVERITIES:
        group_rows = by_severity[severity]
        if not group_rows:
            if vex_counts[severity]:
                leftover_vex[severity] = vex_counts[severity]
            continue
        group_rows.sort(key=lambda c: (-c["counted"], c["name"], c["version"]))
        n = len(group_rows)
        total = sum(c["counted"] for c in group_rows)
        kind_label = severity if severity == rules.UNSCORED else f"{severity} severity"
        lines = [
            f"{plural(n, 'component has', 'components have')} {kind_label} "
            f"vulnerabilities ({plural(total, 'counted CVE', 'counted CVEs')} in all):"
        ]
        shown = group_rows[:COMPONENT_MESSAGE_LIMIT]
        lines.append(
            "\n".join(
                f"- {component_label(c['name'], c['version'])}: {c['breakdown']}" for c in shown
            )
        )
        if n > len(shown):
            lines.append(f"... and {n - len(shown)} more.")
        summary = (
            f"{plural(n, 'component has', 'components have')} {kind_label} "
            f"vulnerabilities: {name_list(group_rows)}"
        )
        if vex_counts[severity]:
            lines.append(_vex_line(severity, vex_counts[severity]))
            summary += f"; {_vex_line(severity, vex_counts[severity])[:-1]}"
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
                blocking=rules.vulnerability_blocking(severity, options.vuln_threshold),
                title=rules.rule(rule_id).name,
                summary=summary + ".",
                message=with_link(lines, links),
                links=links,
                details={
                    "severity": severity,
                    "suppressed_by_vex": vex_counts[severity],
                    "max_base_score": _max_score(
                        cve for c in group_rows for cve in c["cves"] if not cve["suppressed"]
                    ),
                    "components": group_rows,
                },
            )
        )
    if leftover_vex:
        lines = [_vex_line(s, n) for s, n in leftover_vex.items()]
        lines.append("No component has a counted vulnerability of these severities.")
        findings.append(
            Finding(
                id=rules.fingerprint(KIND_VULNERABILITY, "vex", *sorted(leftover_vex)),
                kind=KIND_VULNERABILITY,
                gate=GATE_VULNERABILITIES,
                rule_id="vulnerability/vex-suppressed",
                risk="info",
                blocking=False,
                title=rules.rule("vulnerability/vex-suppressed").name,
                summary=" ".join(lines[:-1]),
                message=with_link(lines, links),
                links=links,
                details={"suppressed_by_vex": leftover_vex},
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
