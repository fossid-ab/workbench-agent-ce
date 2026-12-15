# workbench_agent/services/annotators/gitlab.py

"""
GitLab Code Quality report of gate results.

GitLab reads a CodeClimate JSON array from ``artifacts:reports:codequality`` and
shows its entries in the merge request's Code Quality widget and, on Ultimate,
in its diff. The widget lists entries that are new or resolved compared with the
target branch's report, matched by ``fingerprint``.

- ``summary`` mode: one entry per gate note (see ``notes``: one per gate, policy
  warnings per source), so at most five, at the repository root.
- ``detailed`` mode: one entry per finding, at its file and lines; whole-scan
  findings at the repository root.

GitLab links an entry only to a repository file, so the Workbench page where it
is resolved goes into its text. The widget shows ``description`` as plain text,
so it uses ``summary`` texts; ``content.body`` is rendered as markdown.
"""

import json
import os
from typing import Any, Dict, List, Mapping, Optional

from workbench_agent.services.annotators.base import (
    MODE_DETAILED,
    MODE_SUMMARY,
    AnnotationOutcome,
    Annotator,
)
from workbench_agent.services.annotators.notes import Note, gate_notes, link_lines
from workbench_agent.services.gate_results.model import (
    GATE_VULNERABILITIES,
    KIND_VULNERABILITY,
    Finding,
    GateResults,
    Link,
)

#: GitLab severity by risk, for findings and notes that do not fail the job.
SEVERITY_BY_RISK = {
    "critical": "critical",
    "high": "major",
    "medium": "minor",
    "low": "info",
    "info": "info",
}

#: Where whole-scan entries go: GitLab needs a path, and ``.`` is the repository root.
ROOT_PATH = "."

DEFAULT_PATH = "fossid-code-quality.json"


def severity(blocking: bool, risk: str) -> str:
    """``blocker`` when it fails the job, else by risk."""
    if blocking:
        return "blocker"
    return SEVERITY_BY_RISK.get(risk, "info")


def _description(summary: str, links: List[Link]) -> str:
    """The plain-text summary, then the first Workbench link's URL."""
    return f"{summary} {links[0].url}" if links else summary


def _root() -> Dict[str, Any]:
    return {"path": ROOT_PATH, "lines": {"begin": 1}}


def _location(finding: Finding) -> Dict[str, Any]:
    location = finding.location
    if location is None:
        return _root()
    path = location.path
    while path.startswith("./"):
        path = path[2:]
    lines: Dict[str, int] = {"begin": location.begin_line}
    if location.end_line is not None:
        lines["end"] = location.end_line
    return {"path": path or ROOT_PATH, "lines": lines}


def finding_entry(finding: Finding) -> Dict[str, Any]:
    """The ``detailed`` entry for one finding."""
    return {
        "type": "issue",
        "check_name": f"fossid-{finding.kind}",
        "description": _description(finding.summary, finding.links),
        "content": {"body": finding.message},
        "categories": ["Security" if finding.kind == KIND_VULNERABILITY else "Compatibility"],
        "severity": severity(finding.blocking, finding.risk),
        "fingerprint": finding.id,
        "location": _location(finding),
    }


def note_entry(note: Note) -> Dict[str, Any]:
    """The ``summary`` entry for one gate note, at the repository root."""
    return {
        "type": "issue",
        "check_name": f"fossid-{note.gate}",
        "description": _description(note.summary, note.links),
        "content": {"body": "\n\n".join([note.summary, *link_lines(note.links)])},
        "categories": ["Security" if note.gate == GATE_VULNERABILITIES else "Compatibility"],
        "severity": severity(note.blocking, note.risk),
        "fingerprint": note.id,
        "location": _root(),
    }


def report(results: GateResults, mode: str = MODE_SUMMARY) -> List[Dict[str, Any]]:
    """The Code Quality entries: one per finding in ``detailed`` mode, else one per note."""
    if mode == MODE_DETAILED:
        return [finding_entry(finding) for finding in results.findings]
    return [note_entry(note) for note in gate_notes(results)]


class GitLabAnnotator(Annotator):
    """A Code Quality report: one entry per gate, or per finding in ``detailed`` mode."""

    name = "gitlab"
    modes = (MODE_SUMMARY, MODE_DETAILED)
    default_paths = {MODE_SUMMARY: DEFAULT_PATH, MODE_DETAILED: DEFAULT_PATH}

    @classmethod
    def detect(cls, env: Mapping[str, str]) -> bool:
        return env.get("GITLAB_CI") == "true"

    def write(
        self,
        results: GateResults,
        path: Optional[str],
        env: Mapping[str, str],
        mode: str = MODE_SUMMARY,
    ) -> AnnotationOutcome:
        target = path or self.default_paths[mode if mode in self.modes else MODE_SUMMARY]
        entries = report(results, mode)
        if os.path.dirname(target):
            os.makedirs(os.path.dirname(target), exist_ok=True)
        # UTF-8 without a byte-order mark: GitLab does not parse a report that starts with one.
        with open(target, "w", encoding="utf-8") as handle:
            json.dump(entries, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        return AnnotationOutcome(annotated=len(entries), path=target)


__all__ = [
    "GitLabAnnotator",
    "finding_entry",
    "note_entry",
    "report",
    "severity",
]
