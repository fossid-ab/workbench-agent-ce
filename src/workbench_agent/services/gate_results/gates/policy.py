# workbench_agent/services/gate_results/gates/policy.py

"""
The policy warnings gate: one finding per source, identified files and dependencies.
"""

from typing import Any, Dict, List

from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.gates.common import (
    GateSummary,
    page_links,
    plural,
    review_action,
    with_link,
    workbench_link,
)
from workbench_agent.services.gate_results.inputs import GateOptions, GateRead
from workbench_agent.services.gate_results.model import (
    GATE_POLICY,
    KIND_POLICY,
    Finding,
    GatePart,
    Link,
)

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
    if not options.fail_on_policy or read.count <= 0:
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
            source_links = _all_links(read, workbench_links)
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
                blocking=True,
                title=rules.rule(rule_id).name,
                summary=summary,
                message=with_link(lines, source_links),
                links=source_links,
                details={"source": source, "count": count},
            )
        )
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
            summary=f"This scan has {plural(read.count, 'policy warning', 'policy warnings')}.",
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
