# workbench_agent/services/gates/common.py

"""
What the gate modules share: Workbench links, wording helpers and read errors.
"""

import logging
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Tuple

from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.model import (
    GATE_APPROVALS,
    GATE_LABELS,
    GATE_PENDING,
    GATE_POLICY,
    GATE_SOURCES,
    GATE_VULNERABILITIES,
    KIND_CHECK_ERROR,
    SOURCE_FILES,
    Component,
    Finding,
    FindingPart,
    GatePart,
    Link,
)
from workbench_agent.services.gate_results.text import markdown_text
from workbench_agent.services.gates.base import GateRead

if TYPE_CHECKING:
    from workbench_agent.services.gates.manifests import Declaration

logger = logging.getLogger("workbench-agent")


#: Components written into a grouped finding's message; all are in its details.
COMPONENT_MESSAGE_LIMIT = 20

#: Components named in a grouped finding's plain-text summary.
SUMMARY_NAME_LIMIT = 3


#: The option that makes each gate fail the job.
GATE_OPTIONS = {
    GATE_PENDING: "--fail-on-pending",
    GATE_POLICY: "--fail-on-policy",
    GATE_VULNERABILITIES: "--fail-on-vuln-severity",
    GATE_APPROVALS: "--fail-on-approval-status",
}


@dataclass
class GateSummary:
    """What a gate found, in words and numbers: the fields of its ``GateEntry``."""

    summary: str = ""
    action: str = ""
    risk: str = "info"
    breakdown: Dict[str, int] = field(default_factory=dict)
    links: List[Link] = field(default_factory=list)
    parts: List[GatePart] = field(default_factory=list)
    checked: bool = True
    coverage: str = ""


def review_action(n: int) -> str:
    """The next step for ``n`` things that are handled in Workbench."""
    return f"Review {'it' if n == 1 else 'them'} in Workbench."


def failed_summary(gate: str, read: GateRead, workbench_links: Any) -> GateSummary:
    """A gate whose read failed."""
    reason = f": {read.error.rstrip('.')}" if read.error else ""
    return GateSummary(
        summary=f"{GATE_LABELS[gate]} could not be checked{reason}.",
        action="Re-run the job. If it fails again, check Workbench.",
        risk=rules.CHECK_ERROR_RISK,
        links=page_links(workbench_links, "scan"),
    )


def unsupported_summary(gate: str, read: GateRead) -> GateSummary:
    """A gate this Workbench version does not have; there is only something to do if it fails."""
    return GateSummary(
        summary=f"This Workbench version cannot check {GATE_LABELS[gate].lower()}.",
        action="" if read.passed else f"Upgrade Workbench, or remove {GATE_OPTIONS[gate]}.",
        risk=rules.CHECK_ERROR_RISK,
    )


def with_coverage(
    gate: str, read: GateRead, found: GateSummary, not_scanned: Sequence[str]
) -> GateSummary:
    """
    ``found``, with what it could not cover because no scan ever did. Scanning
    only files or only dependencies is a normal choice, so it never fails the job,
    but it must not read as nothing found either.
    """
    missing = [source for source in GATE_SOURCES[gate] if source in not_scanned]
    if read.count and len(missing) == len(GATE_SOURCES[gate]):
        return found  # what it found shows that something was scanned
    if not missing:
        return found
    if len(missing) < len(GATE_SOURCES[gate]):
        scan, rest = (
            ("KB scan", "dependencies")
            if missing == [SOURCE_FILES]
            else ("dependency analysis", "files")
        )
        return replace(found, coverage=f"No {scan} has run: only {rest} were checked.")
    if len(missing) > 1:
        summary = "Neither a KB scan nor a dependency analysis has run, so nothing was checked."
        action = "Run a KB scan or a dependency analysis to use this gate."
    else:
        summary = "No KB scan has run, so no files were checked."
        action = "Run a KB scan to use this gate."
    return GateSummary(summary=summary, action=action if read.enabled else "", checked=False)


def as_link(value: Any) -> Optional[Link]:
    if isinstance(value, dict) and value.get("url"):
        return Link(url=value["url"], label=value.get("message") or "")
    return None


def workbench_link(workbench_links: Any, name: str) -> Optional[Link]:
    """The Workbench page called ``name``, when it has one."""
    if workbench_links is None:
        return None
    try:
        return as_link(getattr(workbench_links, name, None))
    except Exception as e:  # a link is never worth failing the output for
        logger.debug("Could not build Workbench link '%s': %s", name, e)
        return None


def page_links(workbench_links: Any, name: str) -> List[Link]:
    """The Workbench page called ``name`` as a list, empty when there is none."""
    link = workbench_link(workbench_links, name)
    return [link] if link else []


def file_link(workbench_links: Any, path: str) -> Optional[Link]:
    """A file's page in Workbench; the pending list where Workbench has no page per file."""
    link_to = getattr(workbench_links, "file", None) if workbench_links else None
    if callable(link_to):
        try:
            link = as_link(link_to(path))
            if link:
                return link
        except Exception as e:
            logger.debug("Could not build Workbench file link for '%s': %s", path, e)
    return workbench_link(workbench_links, "pending")


def message(summary: str, action: str, links: List[Link], extra: Sequence[str] = ()) -> str:
    """A finding's markdown: its summary and action, then the ``extra`` paragraphs."""
    return "\n\n".join([markdown_text(summary, action, links), *(e for e in extra if e)])


def dependency_part(
    kind: str,
    name: str,
    version: str,
    found: Tuple[str, Sequence[str]],
    declaration: Optional["Declaration"],
    links: List[Link],
) -> List[FindingPart]:
    """
    A dependency's own part of a finding, as a list: empty when nothing says where
    it is declared. ``found`` is its summary and the message's extra paragraphs.
    """
    if not declaration:
        return []
    summary, extra = found
    if declaration.brought_in_by:
        summary += f" {declaration.brought_in_by} brings it in."
    action, location = review_action(1), declaration.location
    return [
        FindingPart(
            id=rules.fingerprint(kind, "dependency", location.path, f"{name}@{version}"),
            component=Component(name, version),
            summary=summary,
            action=action,
            message=message(summary, action, links, extra),
            location=location,
        )
    ]


def bullets(entries: List[str]) -> List[str]:
    """A markdown list of at most ``COMPONENT_MESSAGE_LIMIT`` entries, and how many are left."""
    shown = entries[:COMPONENT_MESSAGE_LIMIT]
    rest = len(entries) - len(shown)
    return ["\n".join(f"- {entry}" for entry in shown)] + (
        [f"... and {rest:,} more."] if rest else []
    )


def component_label(name: str, version: str) -> str:
    """``zlib 1.3``, or just the name when Workbench has no version (``N/A``)."""
    known = "" if version.upper() == "N/A" else version
    return " ".join(part for part in (name, known) if part) or "unknown component"


def name_list(components: List[Dict[str, Any]]) -> str:
    """``a 1.0 and b 2.0``, or ``a 1.0, b 2.0, c 3.0 and 4 more``."""
    return short_list([component_label(c["name"], c["version"]) for c in components])


def short_list(items: List[str]) -> str:
    """The first ``SUMMARY_NAME_LIMIT`` items, and how many are left."""
    rest = len(items) - SUMMARY_NAME_LIMIT
    return and_list(items[:SUMMARY_NAME_LIMIT] + [f"{rest:,} more"] if rest > 0 else items)


def and_list(items: List[str]) -> str:
    """``a``, ``a and b``, ``a, b and c``."""
    return " and ".join(part for part in (", ".join(items[:-1]), *items[-1:]) if part)


def plural(n: int, one: str, many: str) -> str:
    """``1 file`` or ``6,888 files``."""
    return f"{n:,} {one if n == 1 else many}"


def count_list(counts: Dict[str, int]) -> str:
    """``12 critical, 31 high`` for the non-zero counts, in order."""
    return ", ".join(f"{n:,} {label}" for label, n in counts.items() if n)


def check_error_finding(gate: str, read: GateRead, workbench_links: Any) -> Finding:
    """The read error of a gate that can fail the job: it fails because of it."""
    found = failed_summary(gate, read, workbench_links)
    return Finding(
        id=rules.fingerprint(KIND_CHECK_ERROR, gate),
        kind=KIND_CHECK_ERROR,
        gate=gate,
        rule_id="check-error",
        risk=found.risk,
        blocking=True,
        title=f"Could not check {GATE_LABELS[gate].lower()}",
        summary=found.summary,
        action=found.action,
        message=message(found.summary, found.action, found.links),
        links=found.links,
        details={"gate": gate, "error": read.error},
    )
