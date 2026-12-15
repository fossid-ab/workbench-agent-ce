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

from workbench_agent.services.gate_results.model import KINDS, RISKS, Finding, Rule, TopMatch

COPYLEFT_CATEGORIES = frozenset({"STRONG_COPYLEFT", "WEAK_COPYLEFT"})

#: Workbench vulnerability severities, highest first. Anything else is ``unscored``.
VULN_SEVERITIES = ("critical", "high", "medium", "low")
UNSCORED = "unscored"
#: Every severity a finding can carry, highest first.
SEVERITIES = VULN_SEVERITIES + (UNSCORED,)


def fingerprint(kind: str, *subject: Any) -> str:
    """SHA-256 of the finding's kind and subject (path, component, rule or gate)."""
    text = "|".join(str(part) for part in (kind, *subject))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def vuln_severity(row: Dict[str, Any]) -> str:
    """A vulnerability row's severity, normalized; ``unscored`` when missing or unknown."""
    severity = str(row.get("severity") or "").strip().lower()
    return severity if severity in VULN_SEVERITIES else UNSCORED


def vex_state(row: Dict[str, Any]) -> str:
    """A vulnerability row's scan-level VEX state, normalized; empty when it has none."""
    return str(row.get("vuln_exp_status") or "").strip().lower()


def pending_risk(match: Optional[TopMatch]) -> str:
    """``high`` for a copyleft top match, ``low`` otherwise (including none)."""
    if match is None:
        return "low"
    categories = {match.file_license_category, match.component_license_category}
    return "high" if categories & COPYLEFT_CATEGORIES else "low"


def vulnerability_risk(severity: str) -> str:
    """A severity group's risk: the severity itself; ``unscored`` is ``info``."""
    return severity if severity in VULN_SEVERITIES else "info"


def vulnerability_blocking(severity: str, threshold: Optional[str]) -> bool:
    """Whether the severity is at or above the threshold (``unscored`` never is)."""
    if threshold not in VULN_SEVERITIES or severity not in VULN_SEVERITIES:
        return False
    return VULN_SEVERITIES.index(severity) <= VULN_SEVERITIES.index(threshold)


def approval_risk(status: str) -> str:
    """``high`` for rejected, ``low`` for any other unapproved status."""
    return "high" if status == "rejected" else "low"


POLICY_RISK = "medium"
CHECK_ERROR_RISK = "medium"

# ---------------------------------------------------------------- rules

#: Where the rules are explained.
HELP_URL = "https://github.com/fossid-ab/workbench-agent-ce/wiki/evaluate-gates"

#: Titles of approval findings, which are also their rules' names.
APPROVAL_TITLES = {
    "rejected": "Components rejected in Workbench are found in this scan",
    "pending": "Components pending approval in Workbench",
    "not_requested": "Components without an approval request in Workbench",
}

_PENDING_TODO = "Confirm which component it comes from in Workbench, or mark it as your own code."

#: Rule of the policy finding for identified files, which annotators show first.
POLICY_FILES_RULE = "policy-warning/files"

#: ``Finding.rule_id`` to name and description (plain text).
RULE_CATALOGUE: Dict[str, Tuple[str, str]] = {
    "pending-identification/file": (
        "Pending identification",
        "A file matches code in the FossID knowledge base and needs identification. "
        + _PENDING_TODO,
    ),
    "pending-identification/snippet": (
        "Pending snippet identification",
        "Part of a file matches code in the FossID knowledge base and needs identification. "
        + _PENDING_TODO,
    ),
    POLICY_FILES_RULE: (
        "Identified files with policy warnings",
        "Files identified in Workbench trigger a license policy rule. Review them in Workbench's "
        "Identified tab, which shows the rule each one triggers.",
    ),
    "policy-warning/dependencies": (
        "Dependencies with policy warnings",
        "Dependencies found by dependency analysis trigger a license policy rule. Review them in "
        "Workbench's Dependencies tab, which shows the rule each one triggers.",
    ),
    "policy-warning": (
        "License policy warnings",
        "Components in this scan trigger license policy rules in Workbench. Review them in "
        "Workbench.",
    ),
    **{
        f"vulnerability/{label.lower()}": (
            f"Components with {label} Severity Vulnerabilities",
            f"Components in this scan whose highest counted vulnerability (after VEX) is "
            f"{label.lower()} severity. Review them in Workbench's security review.",
        )
        for label in ("Critical", "High", "Medium", "Low")
    },
    "vulnerability/unscored": (
        "Components with Unscored Vulnerabilities",
        "Components in this scan whose counted vulnerabilities have no severity score.",
    ),
    "vulnerability/vex-suppressed": (
        "Vulnerabilities suppressed by VEX",
        "Vulnerabilities whose VEX state takes them out of the gate, of severities no component "
        "has counted vulnerabilities in. Informational.",
    ),
    "component-approval/rejected": (
        APPROVAL_TITLES["rejected"],
        "Components rejected for this project in Workbench are part of this scan.",
    ),
    "component-approval/pending": (
        APPROVAL_TITLES["pending"],
        "Components of this scan await an approval decision in Workbench.",
    ),
    "component-approval/not-requested": (
        APPROVAL_TITLES["not_requested"],
        "Components of this scan have no approval request in Workbench.",
    ),
    "check-error": (
        "Gate could not be read",
        "evaluate-gates could not read one of its checks from Workbench, so its findings are "
        "missing from this report.",
    ),
}


def slug(value: str) -> str:
    """``not_requested`` -> ``not-requested``, for rule ids."""
    return value.strip().lower().replace("_", "-").replace(" ", "-")


def rule(rule_id: str) -> Rule:
    """
    The ``Rule`` for an id. Its name is the title of the findings that use it.
    An approval status without its own entry gets a generic one.
    """
    if rule_id in RULE_CATALOGUE:
        name, description = RULE_CATALOGUE[rule_id]
    else:
        status = rule_id.rpartition("/")[2].replace("-", " ")
        name = f"Components {status} in Workbench"
        description = f"Components of this scan are {status} for approval in Workbench."
    return Rule(name=name, description=description, help_url=HELP_URL)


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
