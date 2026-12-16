# workbench_agent/services/gate_results/gates/common.py

"""
What the gate modules share: Workbench links, wording helpers and read errors.
"""

import logging
from typing import Any, Dict, List, Optional

from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.inputs import GateRead
from workbench_agent.services.gate_results.model import (
    GATE_LABELS,
    KIND_CHECK_ERROR,
    Finding,
    Link,
)

logger = logging.getLogger("workbench-agent")


#: Components written into a grouped finding's message; all are in its details.
COMPONENT_MESSAGE_LIMIT = 20

#: Components named in a grouped finding's plain-text summary.
SUMMARY_NAME_LIMIT = 3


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


def with_link(lines: List[str], links: List[Link]) -> str:
    if links:
        link = links[0]
        lines.append(f"**Workbench**: [{link.label or link.url}]({link.url})")
    return "\n\n".join(lines)


def component_label(name: str, version: str) -> str:
    return " ".join(part for part in (name, version) if part) or "unknown component"


def name_list(components: List[Dict[str, Any]]) -> str:
    """``a 1.0, b 2.0, c 3.0 and 4 more``."""
    labels = [component_label(c["name"], c["version"]) for c in components]
    shown = labels[:SUMMARY_NAME_LIMIT]
    rest = len(labels) - len(shown)
    return ", ".join(shown) + (f" and {rest} more" if rest else "")


def plural(n: int, one: str, many: str) -> str:
    """``1 file`` or ``6,888 files``."""
    return f"{n:,} {one if n == 1 else many}"


def count_list(counts: Dict[str, int]) -> str:
    """``12 critical, 31 high`` for the non-zero counts, in order."""
    return ", ".join(f"{n:,} {label}" for label, n in counts.items() if n)


def check_error_finding(gate: str, read: GateRead, workbench_links: Any) -> Finding:
    label = GATE_LABELS[gate].lower()
    links = page_links(workbench_links, "scan")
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
        message=with_link([line for line in lines if line], links),
        links=links,
        details={"gate": gate, "error": read.error},
    )
