# workbench_agent/services/gate_results/gates/pending.py

"""
The pending files gate: one finding per file, with its top KB match when looked up.
"""

import logging
from typing import Any, Dict, List, Optional, Tuple

from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.gates.common import (
    GateSummary,
    as_link,
    component_label,
    page_links,
    plural,
    review_action,
    with_link,
    workbench_link,
)
from workbench_agent.services.gate_results.inputs import GateOptions, GateRead
from workbench_agent.services.gate_results.lookups import TopMatches
from workbench_agent.services.gate_results.model import (
    GATE_PENDING,
    KIND_PENDING,
    Component,
    Finding,
    License,
    Link,
    Location,
    TopMatch,
)
from workbench_agent.services.gate_results.paths import repository_path

logger = logging.getLogger("workbench-agent")


def _file_link(workbench_links: Any, path: str) -> Optional[Link]:
    file_link = getattr(workbench_links, "file", None) if workbench_links else None
    if callable(file_link):
        try:
            link = as_link(file_link(path))
            if link:
                return link
        except Exception as e:
            logger.debug("Could not build Workbench file link for '%s': %s", path, e)
    return workbench_link(workbench_links, "pending")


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
    summary = component_label(match.component, match.version)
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


def _range_label(begin: int, end: int) -> str:
    return f"{begin}" if begin == end else f"{begin}–{end}"


def build_findings(
    read: GateRead,
    options: GateOptions,
    workbench_links: Any,
    top_matches: TopMatches,
    source_root: Optional[str] = None,
) -> List[Finding]:
    """One finding per pending file, with its best KB match when it was looked up."""
    if not options.fail_on_pending:
        return []
    findings = []
    for workbench_path in sorted({p for p in read.items if p}):
        found = top_matches.by_path.get(workbench_path)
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
                summary += f"; top match {component_label(match.component, match.version)}"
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
                blocking=True,
                title=title,
                summary=summary + ".",
                message=with_link(lines, links),
                location=location,
                component=component,
                license=license_,
                links=links,
                details=details,
            )
        )
    return findings


def summarize(read: GateRead, workbench_links: Any) -> GateSummary:
    """``3 files have matches to review.``, with the scan's pending list."""
    links = page_links(workbench_links, "pending")
    if not read.count:
        return GateSummary(links=links)
    return GateSummary(
        summary=f"{plural(read.count, 'file has', 'files have')} matches to review.",
        action=review_action(read.count),
        risk=rules.pending_risk(None),
        links=links,
    )
