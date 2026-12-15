# workbench_agent/services/gate_results/builder.py

"""
Build ``GateResults`` from what the ``evaluate-gates`` gates read.

The gates' own reads come in as ``GateRead`` values. The builder makes two
kinds of extra Workbench call, both optional and both degrading quietly: the
top KB match of up to ``TOP_MATCH_LIMIT`` pending files, and the scan's
policy rules with findings.
"""

import json
import logging
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Sequence, Tuple

from workbench_agent import __version__
from workbench_agent.api.exceptions import ApiError, NetworkError
from workbench_agent.api.services.component_approval_service import approval_status
from workbench_agent.services.gate_results import rules, snippets
from workbench_agent.services.gate_results.model import (
    GATE_APPROVALS,
    GATE_PENDING,
    GATE_POLICY,
    GATE_VULNERABILITIES,
    GATES,
    KIND_APPROVAL,
    KIND_CHECK_ERROR,
    KIND_PENDING,
    KIND_POLICY,
    KIND_VULNERABILITY,
    STATUS_FAILED,
    STATUS_OK,
    Component,
    Finding,
    GateEntry,
    GateResults,
    License,
    Link,
    Location,
    Target,
    TopMatch,
)
from workbench_agent.services.gate_results.paths import repository_path

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")

#: Pending files whose top KB match is looked up; the rest are reported without one.
TOP_MATCH_LIMIT = 100
#: Lookups in flight at once. Below the requests session's pool of 10 per host.
TOP_MATCH_WORKERS = 8
#: Components written into a grouped finding's message; all are in its details.
COMPONENT_MESSAGE_LIMIT = 20

GATE_LABELS = {
    GATE_PENDING: "pending files",
    GATE_POLICY: "policy warnings",
    GATE_VULNERABILITIES: "vulnerabilities",
    GATE_APPROVALS: "component approvals",
}


@dataclass
class GateRead:
    """What one gate read, as the handler hands it over."""

    #: ``ok``, ``failed`` or ``not_supported``.
    status: str
    #: Whether its ``--fail-on-*`` option was given.
    enabled: bool
    passed: bool
    count: int
    #: Pending: paths. Vulnerabilities: counted rows. Approvals: component rows.
    items: List[Any] = field(default_factory=list)
    #: Vulnerabilities only: rows VEX took out of the gate.
    suppressed: List[Dict[str, Any]] = field(default_factory=list)
    #: The gate's message when its read failed.
    error: str = ""


@dataclass
class GateOptions:
    """The ``--fail-on-*`` options in effect."""

    fail_on_pending: bool = False
    fail_on_policy: bool = False
    vuln_threshold: Optional[str] = None
    approval_fail_on: Sequence[str] = ()


# ---------------------------------------------------------------- helpers


def _text(row: Dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return str(value).strip()
    return ""


def _link(value: Any) -> Optional[Link]:
    if isinstance(value, dict) and value.get("url"):
        return Link(url=value["url"], label=value.get("message") or "")
    return None


def _links_attr(workbench_links: Any, name: str) -> Optional[Link]:
    if workbench_links is None:
        return None
    try:
        return _link(getattr(workbench_links, name, None))
    except Exception as e:  # a link is never worth failing the output for
        logger.debug("Could not build Workbench link '%s': %s", name, e)
        return None


def _file_link(workbench_links: Any, path: str) -> Optional[Link]:
    file_link = getattr(workbench_links, "file", None) if workbench_links else None
    if callable(file_link):
        try:
            link = _link(file_link(path))
            if link:
                return link
        except Exception as e:
            logger.debug("Could not build Workbench file link for '%s': %s", path, e)
    return _links_attr(workbench_links, "pending")


def _with_link(lines: List[str], links: List[Link]) -> str:
    if links:
        link = links[0]
        lines.append(f"**Workbench**: [{link.label or link.url}]({link.url})")
    return "\n\n".join(lines)


def _component_label(name: str, version: str) -> str:
    return " ".join(part for part in (name, version) if part) or "unknown component"


#: Components named in a grouped finding's plain-text summary.
SUMMARY_NAME_LIMIT = 3


def _names(components: List[Dict[str, Any]]) -> str:
    """``a 1.0, b 2.0, c 3.0 and 4 more``."""
    labels = [_component_label(c["name"], c["version"]) for c in components]
    shown = labels[:SUMMARY_NAME_LIMIT]
    rest = len(labels) - len(shown)
    return ", ".join(shown) + (f" and {rest} more" if rest else "")


# ---------------------------------------------------------- top matches


def parse_top_match(match: Dict[str, Any]) -> TopMatch:
    """A ``TopMatch`` from one ``identification.get_matches`` row."""
    return TopMatch(
        component=_text(match, "artifact"),
        version=_text(match, "version"),
        author=_text(match, "author"),
        match_type=_text(match, "match_type"),
        hits=_text(match, "hits"),
        matched_file=_text(match, "file"),
        source_url=_text(match, "url"),
        file_license=_text(match, "file_license"),
        file_license_category=_text(match, "file_license_category").upper(),
        component_license=_text(match, "artifact_license"),
        component_license_category=_text(match, "artifact_license_category").upper(),
    )


@dataclass
class MatchLookup:
    """A pending file's top match and, for a snippet, where it lies in the file."""

    top_match: TopMatch
    #: Inclusive line ranges of a partial match, merged and sorted; empty otherwise.
    ranges: List[snippets.LineRange] = field(default_factory=list)
    #: Partial matches only: ``highlighting``, ``matched_lines`` or ``unavailable``.
    line_source: str = ""


def _first_match(results: Any) -> Tuple[str, Optional[Dict[str, Any]]]:
    """The first (best) match row and its id, which is its ``client_result_id``."""
    items = results.items() if isinstance(results, dict) else enumerate(results or [])
    for key, row in items:
        if isinstance(row, dict):
            return str(row.get("id") or key), row
    return "", None


def _snippet_ranges(
    client: "WorkbenchClient",
    scan_code: str,
    path: str,
    match_id: str,
    row: Dict[str, Any],
    source_root: str,
) -> Tuple[List[snippets.LineRange], str]:
    local_path = repository_path(path, source_root)
    ranges = snippets.ranges_from_highlighting(row, source_root, local_path)
    if ranges:
        return ranges, snippets.SOURCE_HIGHLIGHTING
    if match_id:
        try:
            matched = client.identification.get_matched_content(scan_code, path, match_id)
            ranges = snippets.ranges_from_matched_lines(matched)
        except (ApiError, NetworkError) as e:
            logger.debug("Error fetching matched lines for '%s' in '%s': %s", path, scan_code, e)
        if ranges:
            return ranges, snippets.SOURCE_MATCHED_LINES
    return [], snippets.SOURCE_UNAVAILABLE


def look_up_top_matches(
    client: "WorkbenchClient",
    scan_code: str,
    paths: Iterable[str],
    source_root: Optional[str] = None,
) -> Tuple[Dict[str, MatchLookup], int, int]:
    """
    Each file's best KB match, which Workbench lists first, and for a partial
    match the lines it covers in the file (see ``snippets``).

    Workbench has no call that returns these for a whole scan, so each file is
    looked up on its own, ``TOP_MATCH_WORKERS`` at a time, for the first
    ``TOP_MATCH_LIMIT`` paths. Returns ``(lookups, looked_up, failed)``.
    """
    root = source_root or os.getcwd()

    def lookup(path: str) -> Optional[MatchLookup]:
        match_id, row = _first_match(client.identification.get_matches(scan_code, path))
        if row is None:
            return None
        top = parse_top_match(row)
        if top.match_type != "partial":
            return MatchLookup(top)
        ranges, source = _snippet_ranges(client, scan_code, path, match_id, row, root)
        return MatchLookup(top, ranges, source)

    selected = sorted({p for p in paths if p})[:TOP_MATCH_LIMIT]
    lookups: Dict[str, MatchLookup] = {}
    failed = 0
    if not selected:
        return lookups, 0, 0
    with ThreadPoolExecutor(max_workers=TOP_MATCH_WORKERS) as pool:
        futures = {path: pool.submit(lookup, path) for path in selected}
        for path, future in futures.items():
            try:
                found = future.result()
            except (ApiError, NetworkError) as e:
                failed += 1
                logger.debug("Error fetching KB matches for '%s' in '%s': %s", path, scan_code, e)
                continue
            if found:
                lookups[path] = found
    return lookups, len(selected), failed


def _license_pairs(match: TopMatch) -> List[Tuple[str, str]]:
    """``(identifier, category)`` of the file's license, then the component's, when known."""
    pairs = [
        (match.file_license, match.file_license_category),
        (match.component_license, match.component_license_category),
    ]
    return [(i, c) for i, c in pairs if i or c]


def _licenses(match: TopMatch) -> List[str]:
    """``IDENTIFIER (CATEGORY)`` for the file's license, then the component's if different."""
    labels: List[str] = []
    for identifier, category in _license_pairs(match):
        if identifier:
            label = f"{identifier} ({category})" if category else identifier
            if label not in labels:
                labels.append(label)
    return labels


def _match_lines(match: TopMatch) -> List[str]:
    summary = _component_label(match.component, match.version)
    if match.author:
        summary += f" by {match.author}"
    extra = ", ".join(
        v for v in (match.match_type and f"{match.match_type} match", match.hits) if v
    )
    if extra:
        summary += f" ({extra})"
    lines = [f"**Top match**: {summary}"]
    licenses = _licenses(match)
    if licenses:
        lines.append(f"**License**: {', '.join(licenses)}")
    if match.matched_file:
        lines.append(f"**Matched file**: `{match.matched_file}`")
    if match.source_url:
        lines.append(f"**Source**: {match.source_url}")
    return lines


def _match_license(match: Optional[TopMatch]) -> Optional[License]:
    """The license behind the risk: a copyleft one first, else the file's, then the component's."""
    pairs = _license_pairs(match) if match else []
    if not pairs:
        return None
    copyleft = [p for p in pairs if p[1] in rules.COPYLEFT_CATEGORIES]
    identifier, category = (copyleft or pairs)[0]
    return License(identifier=identifier, category=category)


# ---------------------------------------------------------- findings


def _range_label(begin: int, end: int) -> str:
    return f"{begin}" if begin == end else f"{begin}–{end}"


def _pending_findings(
    paths: Iterable[str],
    lookups: Dict[str, MatchLookup],
    options: GateOptions,
    workbench_links: Any,
    source_root: Optional[str] = None,
) -> List[Finding]:
    findings = []
    for workbench_path in sorted({p for p in paths if p}):
        found = lookups.get(workbench_path)
        match = found.top_match if found else None
        links = [link for link in (_file_link(workbench_links, workbench_path),) if link]
        path = repository_path(workbench_path, source_root)
        title = f"Pending identification: {path}"
        summary = f"{path} needs identification"
        lines = [f"FossID found a file that needs identification: `{path}`."]
        component = None
        location = Location(path=path)
        license_ = _match_license(match)
        if match:
            lines += _match_lines(match)
            if match.component:
                component = Component(match.component, match.version)
                extra = ", ".join(
                    v
                    for v in (
                        match.match_type and f"{match.match_type} match",
                        license_.identifier if license_ else "",
                    )
                    if v
                )
                summary += f"; top match {_component_label(match.component, match.version)}"
                summary += f" ({extra})" if extra else ""
        if found and found.ranges:
            begin, end = found.ranges[0]
            location = Location(path=path, begin_line=begin, end_line=end)
            labels = ", ".join(_range_label(b, e) for b, e in found.ranges)
            lines.append(f"**Matched lines**: {labels}")
            summary += f" at line{'s' if labels != str(begin) else ''} {labels}"
        lines.append(
            "**What to do**: confirm which component this file comes from, "
            "or mark it as your own code."
        )
        details: Dict[str, Any] = {}
        if path != workbench_path:
            details["workbench_path"] = workbench_path
        if match:
            details["top_match"] = match
        if found and found.line_source:
            details["line_source"] = found.line_source
            details["matched_ranges"] = [{"begin_line": b, "end_line": e} for b, e in found.ranges]
        findings.append(
            Finding(
                id=rules.fingerprint(KIND_PENDING, path),
                kind=KIND_PENDING,
                gate=GATE_PENDING,
                rule_id=(
                    "pending-identification/snippet"
                    if match and match.match_type == "partial"
                    else "pending-identification/file"
                ),
                risk=rules.pending_risk(match),
                blocking=options.fail_on_pending,
                title=title,
                summary=summary + ".",
                message=_with_link(lines, links),
                location=location,
                component=component,
                license=license_,
                links=links,
                details=details,
            )
        )
    return findings


def _policy_rules(client: Optional["WorkbenchClient"], scan_code: str) -> Optional[List[Dict]]:
    """The scan's policy rules with findings; ``None`` when they cannot be read."""
    if client is None:
        return None
    try:
        data = client.policy.get_scan_policy_warnings_info_all(scan_code)
    except (ApiError, NetworkError) as e:
        logger.debug("Could not read policy rules for scan '%s': %s", scan_code, e)
        return None
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        data = data["data"]
    rows = data.get("policy_warnings_list") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return None
    return [r for r in rows if isinstance(r, dict) and _as_int(r.get("findings")) > 0]


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _rule_license(rule: Dict[str, Any]) -> License:
    raw_info = rule.get("license_info")
    info: Dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
    identifier = _text(info, "rule_lic_identifier", "identifier", "name") or _text(
        rule, "license_identifier"
    )
    return License(identifier=identifier, category=_text(rule, "license_category").upper())


def _policy_findings(
    count: int,
    rules_with_findings: Optional[List[Dict[str, Any]]],
    options: GateOptions,
    workbench_links: Any,
) -> List[Finding]:
    links = [link for link in (_links_attr(workbench_links, "policy"),) if link]
    if rules_with_findings:
        findings = []
        for rule in rules_with_findings:
            license_ = _rule_license(rule)
            target = license_.identifier or license_.category or f"rule {rule.get('id')}"
            n = _as_int(rule.get("findings"))
            title = f"License policy warning: {target} ({n} finding{'s' if n != 1 else ''})"
            lines = [f"A license policy rule for **{target}** has {n} finding(s) in this scan."]
            description = _text(rule, "description")
            if description:
                lines.append(f"**Rule**: {description}")
            lines.append("**What to do**: review the policy warnings in Workbench.")
            findings.append(
                Finding(
                    id=rules.fingerprint(KIND_POLICY, "rule", rule.get("id")),
                    kind=KIND_POLICY,
                    gate=GATE_POLICY,
                    rule_id="policy-warning",
                    risk=rules.POLICY_RISK,
                    blocking=options.fail_on_policy,
                    title=title,
                    summary=f"A license policy rule for {target} has "
                    f"{_plural(n, 'finding', 'findings')} in this scan.",
                    message=_with_link(lines, links),
                    license=license_ if (license_.identifier or license_.category) else None,
                    links=links,
                    details={
                        "rule": {
                            "id": rule.get("id"),
                            "type": _text(rule, "type"),
                            "action": _text(rule, "action"),
                            "findings": n,
                        }
                    },
                )
            )
        return findings
    if count <= 0:
        return []
    # The rules could not be read, but the gate counted warnings: report the total.
    title = f"License policy warnings: {count}"
    lines = [f"This scan has {count} license policy warning(s).", "Review them in Workbench."]
    return [
        Finding(
            id=rules.fingerprint(KIND_POLICY, "total"),
            kind=KIND_POLICY,
            gate=GATE_POLICY,
            rule_id="policy-warning",
            risk=rules.POLICY_RISK,
            blocking=options.fail_on_policy,
            title=title,
            summary=f"This scan has {_plural(count, 'policy warning', 'policy warnings')}.",
            message=_with_link(lines, links),
            links=links,
            details={"total": count},
        )
    ]


def _vuln_component(row: Dict[str, Any]) -> Tuple[str, str]:
    return (
        _text(row, "component_name", "component", "name"),
        _text(row, "version", "component_version"),
    )


def _as_float(value: Any) -> Optional[float]:
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _cve(row: Dict[str, Any], suppressed: bool) -> Dict[str, Any]:
    return {
        "cve": _text(row, "cve") or "unknown CVE",
        "severity": rules.vuln_severity(row),
        "base_score": _as_float(row.get("base_score")),
        "cvss_version": _text(row, "cvss_version"),
        "vector": _text(row, "vector_string"),
        "epss_score": _as_float(row.get("epss_score")),
        "kev": str(row.get("has_kev") or "").strip().lower() in ("1", "true"),
        "vex_state": str(row.get("vuln_exp_status") or "").strip().lower(),
        "suppressed": suppressed,
    }


def _max_score(cves: Iterable[Dict[str, Any]]) -> Optional[float]:
    scores = [c["base_score"] for c in cves if c["base_score"] is not None]
    return max(scores) if scores else None


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _breakdown(cves: List[Dict[str, Any]]) -> str:
    """``1 critical, 2 high`` for a component's counted CVEs."""
    counts = {s: sum(1 for c in cves if c["severity"] == s) for s in rules.SEVERITIES}
    return ", ".join(f"{n} {s}" for s, n in counts.items() if n)


def _vex_line(severity: str, n: int) -> str:
    label = severity.capitalize()
    return f"{_plural(n, f'{label} CVE is', f'{label} CVEs are')} suppressed by VEX."


def _vulnerability_findings(
    counted: List[Dict[str, Any]],
    suppressed: List[Dict[str, Any]],
    options: GateOptions,
    workbench_links: Any,
) -> List[Finding]:
    """
    One finding per severity: the components whose highest counted CVE has it.

    Each component appears once, under its highest severity. CVEs that VEX took
    out of the gate are counted by their own severity, in the group of that
    severity or, when it has no components, in one non-blocking VEX finding.
    """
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
    links = [link for link in (_links_attr(workbench_links, "vulnerabilities"),) if link]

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
            f"{_plural(n, 'component has', 'components have')} {kind_label} "
            f"vulnerabilities ({_plural(total, 'counted CVE', 'counted CVEs')} in all):"
        ]
        shown = group_rows[:COMPONENT_MESSAGE_LIMIT]
        lines.append(
            "\n".join(
                f"- {_component_label(c['name'], c['version'])}: {c['breakdown']}" for c in shown
            )
        )
        if n > len(shown):
            lines.append(f"... and {n - len(shown)} more.")
        summary = (
            f"{_plural(n, 'component has', 'components have')} {kind_label} "
            f"vulnerabilities: {_names(group_rows)}"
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
                message=_with_link(lines, links),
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
                message=_with_link(lines, links),
                links=links,
                details={"suppressed_by_vex": leftover_vex},
            )
        )
    return findings


#: Approval statuses reported even when not gated; others only when gated.
REPORTED_APPROVAL_STATUSES = ("rejected", "pending")


def _approval_findings(
    rows: List[Dict[str, Any]], options: GateOptions, workbench_links: Any
) -> List[Finding]:
    """One finding per unapproved status: rejected, pending, and any other status gated."""
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        status = approval_status(row)
        if status == "approved":
            continue
        if status not in REPORTED_APPROVAL_STATUSES and status not in options.approval_fail_on:
            continue
        groups.setdefault(status, []).append(
            {
                "name": _text(row, "name") or "unknown component",
                "version": _text(row, "version"),
                "approver": _text(row, "approver_username"),
                "comment": _text(row, "approval_comment"),
            }
        )
    links = [link for link in (_links_attr(workbench_links, "project_components"),) if link]
    findings = []
    for status, components in groups.items():
        components.sort(key=lambda c: (c["name"], c["version"]))
        status_label = status.replace("_", " ")
        n = len(components)
        verb = "is" if n == 1 else "are"
        if status == "not_requested":
            lines = [f"{_plural(n, 'component has', 'components have')} no approval request:"]
        else:
            lines = [f"{_plural(n, 'component', 'components')} {verb} {status_label} in Workbench:"]
        shown = components[:COMPONENT_MESSAGE_LIMIT]
        entries = []
        for c in shown:
            entry = f"- {_component_label(c['name'], c['version'])}"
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
            summary = f"{_plural(n, 'component has', 'components have')} no approval request"
        else:
            summary = f"{_plural(n, 'component', 'components')} {verb} {status_label} in Workbench"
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
                summary=f"{summary}: {_names(components)}.",
                message=_with_link(lines, links),
                links=links,
                details={"status": status, "components": components},
            )
        )
    return findings


def _check_error_finding(gate: str, read: GateRead, workbench_links: Any) -> Finding:
    label = GATE_LABELS[gate]
    links = [link for link in (_links_attr(workbench_links, "scan"),) if link]
    lines = [
        f"FossID could not read the scan's {label}, so they are not in this report.",
        f"**Error**: {read.error}" if read.error else "",
    ]
    return Finding(
        id=rules.fingerprint(KIND_CHECK_ERROR, gate),
        kind=KIND_CHECK_ERROR,
        gate=gate,
        rule_id="check-error",
        risk=rules.CHECK_ERROR_RISK,
        blocking=read.enabled,
        title=f"Could not read {label}",
        summary=f"FossID could not read the scan's {label}"
        + (f": {read.error.rstrip('.')}." if read.error else "."),
        message=_with_link([line for line in lines if line], links),
        links=links,
        details={"gate": gate, "error": read.error},
    )


# ---------------------------------------------------------- gate entries

#: The Workbench page where each gate's findings are handled.
GATE_LINKS = {
    GATE_PENDING: "pending",
    GATE_POLICY: "policy",
    GATE_VULNERABILITIES: "vulnerabilities",
    GATE_APPROVALS: "project_components",
}


def _gate_links(gate: str, read: GateRead, workbench_links: Any) -> List[Link]:
    name = "scan" if read.status == STATUS_FAILED else GATE_LINKS[gate]
    return [link for link in (_links_attr(workbench_links, name),) if link]


def _counts(counts: Dict[str, int]) -> str:
    """``12 critical, 31 high`` for the non-zero counts, in order."""
    return ", ".join(f"{n} {label}" for label, n in counts.items() if n)


def _gate_summary(gate: str, read: GateRead, findings: List[Finding]) -> str:
    """One plain sentence on what the gate found, from its own reads; empty for nothing."""
    gate_findings = [f for f in findings if f.gate == gate]
    if not gate_findings:
        return ""
    if read.status == STATUS_FAILED:
        return gate_findings[0].summary
    if gate == GATE_PENDING:
        return f"{_plural(len(gate_findings), 'file is', 'files are')} pending identification."
    if gate == GATE_POLICY:
        return f"This scan has {_plural(read.count, 'policy warning', 'policy warnings')}."
    if gate == GATE_VULNERABILITIES:
        severities = [rules.vuln_severity(r) for r in read.items if isinstance(r, dict)]
        vex = len(read.suppressed)
        text = f"{_plural(len(severities), 'counted vulnerability', 'counted vulnerabilities')}"
        if severities:
            text += f": {_counts({s: severities.count(s) for s in rules.SEVERITIES})}"
        if vex:
            text += f"; {vex} suppressed by VEX"
        return text + "."
    statuses = {
        f.details.get("status", ""): len(f.details.get("components", [])) for f in gate_findings
    }
    total = sum(statuses.values())
    labels = {status.replace("_", " "): n for status, n in statuses.items()}
    return f"{_plural(total, 'component is', 'components are')} not approved: {_counts(labels)}."


# ---------------------------------------------------------- entry points


def build_gate_results(
    *,
    reads: Dict[str, GateRead],
    options: GateOptions,
    project: Target,
    scan: Target,
    overall_passed: bool,
    client: Optional["WorkbenchClient"] = None,
    workbench_links: Any = None,
    workbench_url: str = "",
    workbench_version: str = "",
    source_root: Optional[str] = None,
    look_up: bool = True,
    now: Optional[datetime] = None,
) -> GateResults:
    """
    ``GateResults`` for one run. ``reads`` holds a ``GateRead`` per gate name.

    With ``client`` and ``look_up``, pending files get their top KB match looked
    up and policy warnings are reported per rule; otherwise neither extra call is
    made, and the gates' own reads are all that is used.
    ``source_root`` (default: the working directory) is where the scanned files
    are read to place snippet matches on their lines.
    """
    if not look_up:
        client = None
    findings: List[Finding] = []
    entries: Dict[str, GateEntry] = {}
    for gate in GATES:
        read = reads[gate]
        entries[gate] = GateEntry(
            status=read.status, enabled=read.enabled, passed=read.passed, count=read.count
        )
        if read.status == STATUS_FAILED:
            findings.append(_check_error_finding(gate, read, workbench_links))

    pending = reads[GATE_PENDING]
    if pending.status == STATUS_OK:
        lookups: Dict[str, MatchLookup] = {}
        looked_up = 0
        if client is not None and pending.items:
            lookups, looked_up, failed = look_up_top_matches(
                client, scan.code, pending.items, source_root
            )
            if failed:
                print(
                    f"⚠️ Warning: KB matches could not be fetched for {failed} pending "
                    "file(s); they are reported without a top match."
                )
        entries[GATE_PENDING].top_matches_looked_up = looked_up
        findings += _pending_findings(pending.items, lookups, options, workbench_links, source_root)

    policy = reads[GATE_POLICY]
    if policy.status == STATUS_OK and policy.count > 0:
        rules_with_findings = _policy_rules(client, scan.code)
        findings += _policy_findings(policy.count, rules_with_findings, options, workbench_links)

    vulns = reads[GATE_VULNERABILITIES]
    if vulns.status == STATUS_OK:
        findings += _vulnerability_findings(vulns.items, vulns.suppressed, options, workbench_links)

    approvals = reads[GATE_APPROVALS]
    if approvals.status == STATUS_OK:
        findings += _approval_findings(approvals.items, options, workbench_links)

    for gate, entry in entries.items():
        entry.summary = _gate_summary(gate, reads[gate], findings)
        entry.links = _gate_links(gate, reads[gate], workbench_links)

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
    link = _links_attr(workbench_links, link_name)
    return replace(target, url=link.url) if link else target


def write_gate_results(results: GateResults, path: str) -> None:
    """Write the results as JSON to ``path``, creating its directory. Raises ``OSError``."""
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(results.to_dict(), handle, indent=2, ensure_ascii=False)
        handle.write("\n")
