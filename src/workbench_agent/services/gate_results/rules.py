# workbench_agent/services/gate_results/rules.py

"""
Risk, blocking, fingerprint and order rules for gate results findings.

Risk comes from a finding's content and never from the gate options; blocking
says whether the finding fails its gate under the options given. Annotators map
the pair to their platform's scale. Fingerprints use neither, so changing an
option never makes a finding look new.
"""

import hashlib
from typing import Any, Dict, Iterable, List, Optional, Tuple

from workbench_agent.services.gate_results.model import KINDS, RISKS, Finding, TopMatch

COPYLEFT_CATEGORIES = frozenset({"STRONG_COPYLEFT", "WEAK_COPYLEFT"})

#: Workbench vulnerability severities, highest first. Anything else is ``other``.
VULN_SEVERITIES = ("critical", "high", "medium", "low")


def fingerprint(kind: str, *subject: Any) -> str:
    """SHA-256 of the finding's kind and subject (path, component, rule or gate)."""
    text = "|".join(str(part) for part in (kind, *subject))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def vuln_severity(row: Dict[str, Any]) -> str:
    """A vulnerability row's severity, normalized; ``other`` when missing or unknown."""
    severity = str(row.get("severity") or "").strip().lower()
    return severity if severity in VULN_SEVERITIES else "other"


def pending_risk(match: Optional[TopMatch]) -> str:
    """``high`` for a copyleft top match, ``low`` otherwise (including none)."""
    if match is None:
        return "low"
    categories = {match.file_license_category, match.component_license_category}
    return "high" if categories & COPYLEFT_CATEGORIES else "low"


def vulnerability_risk(severities: Iterable[str]) -> str:
    """The highest counted severity; ``other`` is ``info``."""
    present = set(severities)
    for severity in VULN_SEVERITIES:
        if severity in present:
            return severity
    return "info"


def vulnerability_blocking(severities: Iterable[str], threshold: Optional[str]) -> bool:
    """Whether any counted severity is at or above the threshold (``other`` never is)."""
    if not threshold or threshold not in VULN_SEVERITIES:
        return False
    gated = set(VULN_SEVERITIES[: VULN_SEVERITIES.index(threshold) + 1])
    return any(severity in gated for severity in severities)


def approval_risk(status: str) -> str:
    """``high`` for rejected, ``low`` for any other unapproved status."""
    return "high" if status == "rejected" else "low"


POLICY_RISK = "medium"
CHECK_ERROR_RISK = "medium"


def _sort_key(finding: Finding) -> Tuple[bool, int, int, str, str]:
    path = finding.location.path if finding.location else ""
    return (
        not finding.blocking,
        RISKS.index(finding.risk),
        KINDS.index(finding.kind),
        path,
        finding.title,
    )


def sort_findings(findings: Iterable[Finding]) -> List[Finding]:
    """Blocking first, then by risk, kind, location path and title."""
    return sorted(findings, key=_sort_key)
