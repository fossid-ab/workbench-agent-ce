# workbench_agent/services/gate_results/gates/policy.py

"""
The policy warnings gate: one finding per identified file, and one for the dependencies.
"""

from typing import Any, Dict, List, Optional, Sequence

from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.gates.common import (
    GateSummary,
    and_list,
    bullets,
    component_label,
    file_link,
    message,
    name_list,
    page_links,
    plural,
    review_action,
    workbench_link,
)
from workbench_agent.services.gate_results.inputs import GateOptions, GateRead
from workbench_agent.services.gate_results.lookups import (
    PolicyDependency,
    PolicyFile,
    PolicyLists,
)
from workbench_agent.services.gate_results.model import (
    GATE_POLICY,
    KIND_POLICY,
    Finding,
    GatePart,
    Link,
    Location,
    PolicyRule,
)
from workbench_agent.services.gate_results.paths import repository_path

#: Policy findings by source: rule id, and the
#: Workbench tab where they are reviewed, with its label.
POLICY_SOURCES = {
    "files": (
        rules.POLICY_FILES_RULE,
        "identified",
        "Review policy warnings in identified files",
    ),
    "dependencies": (
        "policy-warning/dependencies",
        "dependencies",
        "Review policy warnings in dependencies",
    ),
}


def _source_links(read: GateRead, workbench_links: Any) -> Dict[str, Link]:
    """The Identified or Dependencies tab, by source, for the sources with warnings."""
    links = {}
    for source, (_, name, label) in POLICY_SOURCES.items():
        link = workbench_link(workbench_links, name) if read.by_source.get(source) else None
        if link:
            links[source] = Link(url=link.url, label=label)
    return links


def _all_links(read: GateRead, workbench_links: Any) -> List[Link]:
    """The tabs of the sources with warnings; the license review when Workbench gives none."""
    links = list(_source_links(read, workbench_links).values())
    return links or page_links(workbench_links, "policy")


def _scan_total(read: GateRead) -> str:
    return f"This scan has {plural(read.count, 'policy warning', 'policy warnings')}."


def _rule_label(rule: PolicyRule) -> str:
    """``GPL-2.0-only``, or ``strong copyleft licenses`` for a category."""
    return rule.license or f"{rule.category.replace('_', ' ').lower()} licenses"


def _rule_labels(policy_rules: List[PolicyRule]) -> str:
    return and_list([_rule_label(rule) for rule in policy_rules])


def _finding(
    source: str,
    summary: str,
    n: int,
    links: List[Link],
    details: Dict[str, Any],
    extra: Sequence[str] = (),
    **fields: Any,
) -> Finding:
    """A policy finding about ``n`` things; ``fields`` replace what it has by default."""
    rule_id = POLICY_SOURCES[source][0] if source in POLICY_SOURCES else "policy-warning"
    action = review_action(n)
    values: Dict[str, Any] = {
        "id": rules.fingerprint(KIND_POLICY, source),
        "title": rules.rule(rule_id).name,
        **fields,
    }
    return Finding(
        kind=KIND_POLICY,
        gate=GATE_POLICY,
        rule_id=rule_id,
        risk=rules.POLICY_RISK,
        blocking=True,
        summary=summary,
        action=action,
        message=message(summary, action, links, extra),
        links=links,
        details=details,
        **values,
    )


def _file_finding(
    file: PolicyFile,
    identified: Optional[Link],
    workbench_links: Any,
    source_root: Optional[str],
) -> Finding:
    path = repository_path(file.path, source_root)
    link = file_link(workbench_links, file.path)
    pending = workbench_link(workbench_links, "pending")
    if link and pending and link.url == pending.url:
        link = identified  # no page per file, and this one is not pending
    elif link:
        link = Link(url=link.url, label="Review this file in Workbench")
    details: Dict[str, Any] = {"source": "files", "rules": file.rules}
    if path != file.path:
        details["workbench_path"] = file.path
    warnings = "a policy warning" if len(file.rules) == 1 else "policy warnings"
    return _finding(
        "files",
        f"This file has {warnings} for {_rule_labels(file.rules)}.",
        1,
        [link] if link else [],
        details,
        id=rules.fingerprint(KIND_POLICY, "file", path),
        title=f"Policy warning: {path}",
        location=Location(path=path),
    )


def _dependencies_finding(dependencies: List[PolicyDependency], links: List[Link]) -> Finding:
    """One finding for them all: they have no file to show a finding at."""
    n = len(dependencies)
    names = name_list([{"name": d.name, "version": d.version} for d in dependencies])
    return _finding(
        "dependencies",
        f"{plural(n, 'dependency has', 'dependencies have')} policy warnings: {names}.",
        n,
        links,
        {"source": "dependencies", "count": n, "dependencies": dependencies},
        bullets(
            [
                component_label(d.name, d.version)
                + (f" ({d.license})" if d.license else "")
                + f": policy warning for {_rule_labels(d.rules)}"
                for d in dependencies
            ]
        ),
        id=rules.fingerprint(
            KIND_POLICY, "dependencies", *sorted(f"{d.name}@{d.version}" for d in dependencies)
        ),
    )


def build_findings(
    read: GateRead,
    options: GateOptions,
    workbench_links: Any,
    lists: PolicyLists,
    source_root: Optional[str] = None,
) -> List[Finding]:
    """
    One finding per identified file with a policy warning, at that file, and one
    for all dependencies, each with the rules they trigger.

    A source that ``lists`` does not have is one finding with its count, as is
    the total when Workbench does not count the sources apart.
    """
    if not options.fail_on_policy or read.count <= 0:
        return []
    links = _source_links(read, workbench_links)
    counts = {s: n for s, n in read.by_source.items() if n > 0 and s in POLICY_SOURCES}
    if not counts:
        total_links = _all_links(read, workbench_links)
        details = {"source": "all", "count": read.count}
        return [_finding("all", _scan_total(read), read.count, total_links, details)]
    findings = []
    for source, count in counts.items():
        source_links = [links[source]] if source in links else []
        if source == "files" and lists.files:
            findings += [
                _file_finding(file, links.get(source), workbench_links, source_root)
                for file in lists.files
            ]
        elif source == "dependencies" and lists.dependencies:
            findings.append(_dependencies_finding(lists.dependencies, source_links))
        else:
            summary = _have_warnings({source: count})
            details = {"source": source, "count": count}
            findings.append(_finding(source, summary, count, source_links, details))
    return findings


def summarize(read: GateRead, workbench_links: Any) -> GateSummary:
    """
    ``6 files and 27 dependencies have policy warnings.``, with a part for each
    of the two; without Workbench's split, the total.
    """
    links = _all_links(read, workbench_links)
    if read.count <= 0:
        return GateSummary(links=links)
    counts = {s: read.by_source[s] for s in POLICY_SOURCES if read.by_source.get(s, 0) > 0}
    if not counts:
        return GateSummary(
            summary=_scan_total(read),
            action=review_action(read.count),
            risk=rules.POLICY_RISK,
            links=links,
        )
    source_links = _source_links(read, workbench_links)
    return GateSummary(
        summary=_have_warnings(counts),
        action=review_action(sum(counts.values())),
        risk=rules.POLICY_RISK,
        breakdown=counts,
        links=links,
        parts=[
            GatePart(
                id=rules.fingerprint(KIND_POLICY, source),
                name=source,
                title=rules.rule(POLICY_SOURCES[source][0]).name,
                summary=_have_warnings({source: n}),
                action=review_action(n),
                links=[source_links[source]] if source in source_links else [],
            )
            for source, n in counts.items()
        ],
    )


def _have_warnings(counts: Dict[str, int]) -> str:
    """``6 files and 27 dependencies have policy warnings.``"""
    nouns = {"files": ("file", "files"), "dependencies": ("dependency", "dependencies")}
    parts = [plural(n, *nouns[source]) for source, n in counts.items()]
    verb = "has" if sum(counts.values()) == 1 else "have"
    return f"{' and '.join(parts)} {verb} policy warnings."
