# workbench_agent/gitlab/code_quality.py

"""
GitLab Code Quality report of a scan's pending files and policy warnings.

The report is the CodeClimate JSON array GitLab reads from
``artifacts:reports:codequality``: one finding per pending file, at that file,
and one for the policy warnings, at ``.`` (the project as a whole, which GitLab
links to the repository's file list). GitLab links findings only to repository
files, so the Workbench page where each one is resolved is part of its text.

Severity:
- graded by license (``--gitlab-code-quality``): a pending file is ``critical`` when
  its top match carries a strong or weak copyleft license and ``minor``
  otherwise, so files with license obligations sort first.
- not graded (``--gitlab-code-quality-fast``): every pending file is ``major``.
- the policy finding is ``major`` either way.
"""

import hashlib
import json
import logging
from typing import Any, Dict, List, Optional

from workbench_agent.gitlab.model import Link, PendingFile, ScanFindings, TopMatch

logger = logging.getLogger("workbench-agent")

CHECK_PENDING = "workbench-pending-identification"
CHECK_POLICY = "workbench-policy"

PROJECT_PATH = "."

COPYLEFT_CATEGORIES = frozenset({"STRONG_COPYLEFT", "WEAK_COPYLEFT"})


def _fingerprint(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()


def _licenses(match: TopMatch) -> List[str]:
    """
    The match's licenses as "IDENTIFIER (CATEGORY)": the license in the
    matched file, then the component's license if it differs.
    """
    labels: List[str] = []
    for identifier, category in (
        (match.file_license, match.file_license_category),
        (match.component_license, match.component_license_category),
    ):
        if not identifier:
            continue
        label = f"{identifier} ({category})" if category else identifier
        if label not in labels:
            labels.append(label)
    return labels


def _is_copyleft(match: Optional[TopMatch]) -> bool:
    if match is None:
        return False
    categories = {match.file_license_category, match.component_license_category}
    return bool(categories & COPYLEFT_CATEGORIES)


def _match_details(match: TopMatch) -> List[str]:
    summary = " ".join(v for v in (match.component, match.version) if v) or "unknown component"
    if match.author:
        summary += f" by {match.author}"
    match_type = f"{match.match_type} match" if match.match_type else ""
    extra = ", ".join(v for v in (match_type, match.hits) if v)
    if extra:
        summary += f" ({extra})"
    details = [f"**Top match**: {summary}"]
    licenses = _licenses(match)
    if licenses:
        details.append(f"**License**: {', '.join(licenses)}")
    if match.matched_file:
        details.append(f"**Matched file**: `{match.matched_file}`")
    if match.source_url:
        details.append(f"**Source**: {match.source_url}")
    return details


class GitLabCodeQuality:
    """
    Render ``ScanFindings`` as a GitLab Code Quality report.

    ``grade_by_license`` sets pending-file severity from each file's top
    match; it needs ``ScanFindings`` collected with top matches.
    """

    def __init__(self, findings: ScanFindings, grade_by_license: bool = False):
        self._findings = findings
        self._grade_by_license = grade_by_license

    def findings(self) -> List[Dict[str, Any]]:
        """The report's findings, pending files first, in path order."""
        report = [self._pending_finding(f) for f in self._findings.pending_files if f.path]
        report.sort(key=lambda f: f["location"]["path"])
        if self._findings.policy.warnings > 0:
            report.append(self._policy_finding())
        return report

    def write(self, path: str) -> int:
        """Write the report as a JSON array to ``path``; return its finding count."""
        report = self.findings()
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
            handle.write("\n")
        logger.debug("Wrote %d Code Quality finding(s) to %s", len(report), path)
        return len(report)

    def _severity(self, match: Optional[TopMatch]) -> str:
        if not self._grade_by_license:
            return "major"
        return "critical" if _is_copyleft(match) else "minor"

    def _pending_finding(self, pending: PendingFile) -> Dict[str, Any]:
        match = pending.top_match
        detected = f"a file that needs identification: {pending.path}"
        details = [f"**File**: `{pending.path}`"]
        if match:
            if match.component:
                detected += f", matching {match.component}"
                licenses = _licenses(match)
                if licenses:
                    detected += f" under {licenses[0]}"
            details += _match_details(match)
        details.append(
            "**What to do**: confirm which component this file comes from, "
            "or mark it as your own code."
        )
        link = pending.link or self._findings.pending_link
        action = "Identify it in Workbench"
        description = f"FossID detected {detected}. " + (
            f"{action}: {link.url}" if link else f"{action}."
        )
        body = [f"**FossID detected**: {detected}", f"**Recommendation**: {action}."]
        if link:
            body.append(f"**Workbench**: {link.url}")
        return {
            "type": "issue",
            "check_name": CHECK_PENDING,
            "description": description,
            "content": {"body": "\n\n".join(body + details)},
            "categories": ["Compatibility"],
            "severity": self._severity(match),
            "fingerprint": _fingerprint(CHECK_PENDING, pending.path),
            "location": {"path": pending.path, "lines": {"begin": 1}},
        }

    def _policy_finding(self) -> Dict[str, Any]:
        policy = self._findings.policy
        summary = f"FossID Policy Warnings: {policy.warnings} warnings"
        link: Optional[Link] = policy.link
        message = (link.message if link else "") or "Review policy warnings in Workbench"
        next_step = f"{message}: {link.url}" if link else f"{message}."
        return {
            "type": "issue",
            "check_name": CHECK_POLICY,
            "description": f"{summary}. {next_step}",
            "content": {"body": f"{summary}\n\n{next_step}"},
            "categories": ["Compatibility"],
            "severity": "major",
            "fingerprint": _fingerprint(CHECK_POLICY, PROJECT_PATH),
            "location": {"path": PROJECT_PATH, "lines": {"begin": 1}},
        }
