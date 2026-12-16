# workbench_agent/services/annotators/gitlab.py

"""
GitLab Code Quality report of gate results.

GitLab reads a CodeClimate JSON array from ``artifacts:reports:codequality`` and
shows its entries in the merge request's Code Quality widget and, on Ultimate,
in its diff. The widget lists entries that are new or resolved compared with the
target branch's report, matched by ``fingerprint``.

- ``summary`` mode: one entry per gate note (see ``notes``: one per gate, policy
  warnings per source), so at most five, at the repository root.
- ``detailed`` mode: also one entry per finding, which is what fails the job, at
  its file and lines; whole-scan findings at the repository root.

GitLab links an entry only to a repository file, so the Workbench page where it
is resolved goes into its text. The widget shows ``description`` as plain text,
so it uses ``summary`` texts; ``content.body`` is rendered as markdown.
"""

from typing import Any, Dict, List, Mapping, Optional, Union

from workbench_agent.services.annotators.base import (
    MODE_DETAILED,
    MODE_SUMMARY,
    AnnotationOutcome,
    Annotator,
)
from workbench_agent.services.annotators.notes import Note, gate_notes, markdown, plain_text
from workbench_agent.services.gate_results.model import (
    GATE_VULNERABILITIES,
    Finding,
    GateResults,
    Link,
)
from workbench_agent.services.json_output import write_json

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
    lines: Dict[str, int] = {"begin": location.begin_line}
    if location.end_line is not None:
        lines["end"] = location.end_line
    return {"path": location.path, "lines": lines}


def _entry(
    source: Union[Finding, Note],
    check: str,
    description: str,
    body: str,
    location: Dict[str, Any],
) -> Dict[str, Any]:
    """A Code Quality entry: the one place that knows its fields."""
    return {
        "type": "issue",
        "check_name": f"fossid-{check}",
        "description": description,
        "content": {"body": body},
        "categories": ["Security" if source.gate == GATE_VULNERABILITIES else "Compatibility"],
        "severity": severity(source.blocking, source.risk),
        "fingerprint": source.id,
        "location": location,
    }


def finding_entry(finding: Finding) -> Dict[str, Any]:
    """The ``detailed`` entry for one finding."""
    description = _description(finding.summary, finding.links)
    return _entry(finding, finding.kind, description, finding.message, _location(finding))


def note_entry(note: Note) -> Dict[str, Any]:
    """The ``summary`` entry for one gate note, at the repository root."""
    return _entry(note, note.gate, plain_text(note), markdown(note), _root())


def report(results: GateResults, mode: str = MODE_SUMMARY) -> List[Dict[str, Any]]:
    """
    The Code Quality entries: one per note, then in ``detailed`` mode one per finding.

    A finding with a note's id (a policy source's) says the same as that note, and
    GitLab needs each fingerprint to be unique, so it has no entry of its own.
    """
    notes = gate_notes(results)
    entries = [note_entry(note) for note in notes]
    if mode == MODE_DETAILED:
        shown = {note.id for note in notes}
        entries += [finding_entry(f) for f in results.findings if f.id not in shown]
    return entries


class GitLabAnnotator(Annotator):
    """A Code Quality report: one entry per gate, plus one per finding in ``detailed`` mode."""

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
        target = path or DEFAULT_PATH
        entries = report(results, mode)
        write_json(target, entries)
        return AnnotationOutcome(annotated=len(entries), path=target)


__all__ = [
    "GitLabAnnotator",
    "finding_entry",
    "note_entry",
    "report",
    "severity",
]
