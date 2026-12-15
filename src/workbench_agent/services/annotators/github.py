# workbench_agent/services/annotators/github.py

"""
GitHub Actions annotations of gate results.

GitHub turns workflow commands printed to the job log, such as
``::error title=...::message``, into annotations on the run, its commit and the
pull request, with no token, on any workflow trigger. One annotation is printed
per gate note (see ``notes``: one per gate, policy warnings per source), so at
most five: GitHub's limit of 10 errors and 10 warnings per step is never reached.
Each is an ``error`` when it fails the job, else a ``warning``.
Every finding goes into the step summary (``GITHUB_STEP_SUMMARY``) as a table.

In ``detailed`` mode it also writes a SARIF file of every finding with a file,
for ``github/codeql-action/upload-sarif`` to put into code scanning.

Annotation messages are plain text, so they use ``summary`` texts, not
markdown ``message`` ones.
"""

import json
import os
from typing import List, Mapping, Optional

from workbench_agent.services.annotators import sarif
from workbench_agent.services.annotators.base import (
    MODE_DETAILED,
    MODE_SUMMARY,
    AnnotationOutcome,
    Annotator,
)
from workbench_agent.services.annotators.notes import GATE_LABELS, Note, gate_notes, link_lines
from workbench_agent.services.gate_results.model import Finding, GateResults

#: GitHub refuses a step summary over 1 MiB; stay below it.
SUMMARY_MAX_BYTES = 1_000_000


def escape_data(value: str) -> str:
    """GitHub's escaping for a command's message."""
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(value: str) -> str:
    """GitHub's escaping for a command property's value."""
    return escape_data(value).replace(":", "%3A").replace(",", "%2C")


def level(note: Note) -> str:
    """``error`` when the note's findings fail the job, else ``warning``."""
    return "error" if note.blocking else "warning"


def message(note: Note) -> str:
    """A note's annotation text: what was found, then each Workbench page to act on it."""
    return "\n".join([note.summary, *link_lines(note.links)])


def command(note: Note) -> str:
    """The workflow command for one note."""
    title = escape_property(f"FossID: {note.title}")
    return f"::{level(note)} title={title}::{escape_data(message(note))}"


def commands(results: GateResults) -> List[str]:
    """The workflow commands: one per gate note, in gate order."""
    return [command(note) for note in gate_notes(results)]


def _cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _location(finding: Finding) -> str:
    location = finding.location
    if not location:
        return "Whole scan"
    lines = str(location.begin_line)
    if location.end_line and location.end_line != location.begin_line:
        lines += f"–{location.end_line}"
    return f"`{_cell(location.path)}` line {lines}"


def _finding_row(finding: Finding) -> str:
    blocking = "❌ Yes" if finding.blocking else "No"
    link = finding.links[0] if finding.links else None
    workbench = f"[{_cell(link.label or 'Open')}]({link.url})" if link else ""
    return (
        f"| {blocking} | {finding.risk} | **{_cell(finding.title)}**<br>"
        f"{_cell(finding.summary)} | {_location(finding)} | {workbench} |"
    )


def step_summary(results: GateResults) -> str:
    """Markdown for the step summary: the result, each gate, and every finding."""
    scan = results.scan
    scan_label = scan.name or scan.code
    if scan.url:
        scan_label = f"[{scan_label}]({scan.url})"
    result = "✅ Passed" if results.overall_passed else "❌ Failed"
    lines = [
        "## FossID gate results",
        "",
        f"**{result}** · Scan {scan_label}",
        "",
        "| Gate | Result | Found | Fails the job | Workbench |",
        "|---|---|---|---|---|",
    ]
    for gate, entry in results.gates.items():
        if entry.status == "ok":
            outcome = "✅ Passed" if entry.passed else "❌ Failed"
        else:
            outcome = "⚠️ Not read" if entry.status == "failed" else "Not supported"
        enabled = "Yes" if entry.enabled else "No"
        found = _cell(entry.summary) if entry.summary else str(entry.count)
        review = "<br>".join(f"[{_cell(link.label or 'Open')}]({link.url})" for link in entry.links)
        lines.append(
            f"| {GATE_LABELS.get(gate, gate)} | {outcome} | {found} | {enabled} | {review} |"
        )
    findings = results.findings
    lines += ["", f"### Findings ({len(findings)})", ""]
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"
    lines += ["| Fails the job | Risk | Finding | Location | Workbench |", "|---|---|---|---|---|"]
    size = len("\n".join(lines).encode("utf-8"))
    for index, finding in enumerate(findings):
        row = _finding_row(finding)
        size += len(row.encode("utf-8")) + 1
        if size > SUMMARY_MAX_BYTES:
            rest = len(findings) - index
            lines += ["", f"… and {rest} more findings: see the gate results JSON."]
            break
        lines.append(row)
    return "\n".join(lines) + "\n"


class GitHubAnnotator(Annotator):
    """A workflow command per gate, a findings table, and SARIF in ``detailed`` mode."""

    name = "github"
    modes = (MODE_SUMMARY, MODE_DETAILED)
    default_paths = {MODE_DETAILED: "fossid-gate-results.sarif"}

    @classmethod
    def detect(cls, env: Mapping[str, str]) -> bool:
        return env.get("GITHUB_ACTIONS") == "true"

    def write(
        self,
        results: GateResults,
        path: Optional[str],
        env: Mapping[str, str],
        mode: str = MODE_SUMMARY,
    ) -> AnnotationOutcome:
        summary_path = env.get("GITHUB_STEP_SUMMARY") or None
        printed = commands(results)
        for line in printed:
            print(line)
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as handle:
                handle.write(step_summary(results))
        note = ""
        written = summary_path
        if mode == MODE_DETAILED and path:
            if os.path.dirname(path):
                os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(sarif.to_sarif(results), handle, indent=2)
                handle.write("\n")
            written = path
            located = len(sarif.located(results))
            note = f"{located} finding{'' if located == 1 else 's'} with a file in the SARIF"
        return AnnotationOutcome(annotated=len(printed), path=written, note=note)


__all__ = [
    "GitHubAnnotator",
    "command",
    "commands",
    "escape_data",
    "escape_property",
    "level",
    "message",
    "step_summary",
]
