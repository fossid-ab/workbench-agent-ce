# workbench_agent/services/annotators/notes.py

"""
Gate notes: what ``summary`` mode shows, the same for every SCM.

A gate has a note when it fails the job or leaves something to do: it found
something, or could not be read. Notes come in gate order, one per gate, except
policy warnings: one per source (identified files first, then dependencies), each
linking to its Workbench tab. So there are at most five, whatever the scan's size.

Notes are made from the gate entries alone, never from findings. Each annotator
renders them its own way: GitHub as workflow commands, GitLab as Code Quality
entries. A note's ``id`` is stable across runs, for SCMs that track entries by
fingerprint.
"""

from dataclasses import dataclass, field
from typing import List

from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.model import (
    GATE_LABELS,
    STATUS_FAILED,
    GateEntry,
    GateResults,
    Link,
)

#: The ``kind`` given to ``rules.fingerprint`` for a gate note's ``id``.
NOTE_KIND = "gate"


@dataclass(frozen=True)
class Note:
    """One summary annotation: what a gate (or a policy source) found and where to act."""

    #: Stable across runs: the gate's fingerprint, or the part's ``id``.
    id: str
    gate: str
    #: Plain text, without an SCM prefix: ``Pending files gate failed``.
    title: str
    #: Its gate fails the job.
    blocking: bool
    #: The highest risk of what the gate found.
    risk: str
    #: Plain text: one sentence on what was found.
    summary: str
    #: Plain text: one sentence on what to do.
    action: str = ""
    links: List[Link] = field(default_factory=list)

    @property
    def text(self) -> str:
        """What was found and what to do, as plain text without the link."""
        return " ".join(part for part in (self.summary, self.action) if part)


def _title(gate: str, entry: GateEntry) -> str:
    label = GATE_LABELS.get(gate, gate)
    if entry.status == STATUS_FAILED:
        return f"Could not check {label.lower()}"
    return label if entry.passed else f"{label} gate failed"


def _entry_notes(gate: str, entry: GateEntry) -> List[Note]:
    if entry.passed and not entry.action:
        return []
    if entry.parts:
        return [
            Note(
                id=part.id,
                gate=gate,
                title=part.title,
                blocking=not entry.passed,
                risk=entry.risk,
                summary=part.summary,
                action=part.action,
                links=list(part.links),
            )
            for part in entry.parts
        ]
    return [
        Note(
            id=rules.fingerprint(NOTE_KIND, gate),
            gate=gate,
            title=_title(gate, entry),
            blocking=not entry.passed,
            risk=entry.risk,
            summary=entry.summary,
            action=entry.action,
            links=list(entry.links),
        )
    ]


def gate_notes(results: GateResults) -> List[Note]:
    """The notes for ``results``, in gate order (see the module docstring)."""
    return [note for gate, entry in results.gates.items() for note in _entry_notes(gate, entry)]


def plain_text(note: Note) -> str:
    """A note for SCMs that show plain text: what was found, what to do, and the page's URL."""
    return " ".join([note.text, *(link.url for link in note.links[:1])])


def markdown(note: Note) -> str:
    """A note for SCMs that render markdown: the action is the link when it is in Workbench."""
    if not note.links:
        return note.text
    url = note.links[0].url
    if note.action.rstrip(".").endswith("in Workbench"):
        return f"{note.summary} [{note.action.rstrip('.')}]({url})."
    return f"{note.text} [View in Workbench]({url})"


__all__ = [
    "Note",
    "gate_notes",
    "markdown",
    "plain_text",
]
