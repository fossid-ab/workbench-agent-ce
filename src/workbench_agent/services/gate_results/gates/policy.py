# workbench_agent/services/gate_results/gates/policy.py

"""
The policy warnings gate: one finding per identified file, and one for the dependencies.
"""

from typing import Any, Dict, List, Optional

from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.gates.common import (
    COMPONENT_MESSAGE_LIMIT,
    GateSummary,
    component_label,
    file_link,
    name_list,
    page_links,
    plural,
    review_action,
    with_link,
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
    labels = [_rule_label(rule) for rule in policy_rules]
    return " and ".join(part for part in (", ".join(labels[:-1]), labels[-1]) if part)


def _finding(source: str, links: List[Link], lines: List[str], **fields: Any) -> Finding:
    rule_id = POLICY_SOURCES[source][0] if source in POLICY_SOURCES else "policy-warning"
    return Finding(
        **{
            "id": rules.fingerprint(KIND_POLICY, source),
            "kind": KIND_POLICY,
            "gate": GATE_POLICY,
            "rule_id": rule_id,
            "risk": rules.POLICY_RISK,
            "blocking": True,
            "title": rules.rule(rule_id).name,
            "summary": lines[0],
            "message": with_link(lines, links),
            "links": links,
            **fields,
        }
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
    one = len(file.rules) == 1
    return _finding(
        "files",
        [link] if link else [],
        [
            f"This file has {'a policy warning' if one else 'policy warnings'} "
            f"for {_rule_labels(file.rules)}.",
            "**What to do**: review it in Workbench.",
        ],
        id=rules.fingerprint(KIND_POLICY, "file", path),
        title=f"Policy warning: {path}",
        location=Location(path=path),
        details=details,
    )


def _dependencies_finding(dependencies: List[PolicyDependency], links: List[Link]) -> Finding:
    """One finding for them all: they have no file to show a finding at."""
    names = [{"name": d.name, "version": d.version} for d in dependencies]
    n = len(dependencies)
    shown = [
        f"- {component_label(d.name, d.version)}"
        + (f" ({d.license})" if d.license else "")
        + f": policy warning for {_rule_labels(d.rules)}"
        for d in dependencies[:COMPONENT_MESSAGE_LIMIT]
    ]
    summary = f"{plural(n, 'dependency has', 'dependencies have')} policy warnings: "
    lines = [f"{summary}{name_list(names)}.", "\n".join(shown)]
    if n > len(shown):
        lines.append(f"... and {n - len(shown)} more.")
    lines.append(f"**What to do**: {review_action(n)[0].lower()}{review_action(n)[1:]}")
    return _finding(
        "dependencies",
        links,
        lines,
        id=rules.fingerprint(
            KIND_POLICY, "dependencies", *sorted(f"{d.name}@{d.version}" for d in dependencies)
        ),
        details={"source": "dependencies", "count": n, "dependencies": dependencies},
    )


def _count_finding(source: str, summary: str, links: List[Link], count: int) -> Finding:
    """What is known without a list: how many."""
    return _finding(
        source,
        links,
        [
            summary,
            "**What to do**: review them in Workbench, which shows the policy rule each one "
            "triggers.",
        ],
        details={"source": source, "count": count},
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
        return [
            _count_finding("all", _scan_total(read), _all_links(read, workbench_links), read.count)
        ]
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
            _, (one, many), _, _ = POLICY_SOURCES[source]
            summary = f"{plural(count, one, many)} policy warnings."
            findings.append(_count_finding(source, summary, source_links, count))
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
