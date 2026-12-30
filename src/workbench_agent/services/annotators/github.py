# workbench_agent/services/annotators/github.py

"""
GitHub Actions annotations of gate results.

GitHub turns workflow commands printed to the job log, such as
``::error title=...::message``, into annotations on the run, its commit and the
pull request, with no token, on any workflow trigger. One annotation is printed
per gate note (see ``notes``: one per gate, policy warnings per source), so at
most five: GitHub's limit of 10 errors and 10 warnings per step is never reached.
Each is an ``error`` when it fails the job, else a ``warning``.
The step summary (``GITHUB_STEP_SUMMARY``) has a table of the gates.

In ``detailed`` mode the step summary also lists the findings, which are what
fails the job, and those with a file are written to a SARIF file for
``github/codeql-action/upload-sarif`` to put into code scanning.

Annotation messages are plain text: the summary, what to do, and the page's URL.
"""

from typing import List, Mapping, Optional

from workbench_agent.services.annotators import sarif
from workbench_agent.services.annotators.base import (
    MODE_DETAILED,
    MODE_SUMMARY,
    AnnotationOutcome,
    Annotator,
)
from workbench_agent.services.annotators.notes import Note, gate_notes, markdown, plain_text
from workbench_agent.services.gate_results.model import (
    GATE_LABELS,
    STATUS_FAILED,
    STATUS_OK,
    Finding,
    GateEntry,
    GateResults,
)
from workbench_agent.services.json_output import write_json

#: GitHub refuses a step summary over 1 MiB; stay below it.
SUMMARY_MAX_BYTES = 1_000_000


def escape_data(value: str) -> str:
    """GitHub's escaping for a command's message."""
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(value: str) -> str:
    """GitHub's escaping for a command property's value."""
    return escape_data(value).replace(":", "%3A").replace(",", "%2C")


def level(note: Note) -> str:
    """``error`` when the note's gate fails the job, else ``warning``."""
    return "error" if note.blocking else "warning"


def command(note: Note) -> str:
    """The workflow command for one note."""
    title = escape_property(f"FossID: {note.title}")
    return f"::{level(note)} title={title}::{escape_data(plain_text(note))}"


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


def _found(entry: GateEntry) -> str:
    """What a gate found, for the gates table; with its CVE counts for vulnerabilities."""
    found = _cell(entry.summary) if entry.summary else str(entry.count)
    if entry.breakdown and entry.suppressed_by_vex is not None:
        found += f"<br>CVEs: {entry.count:,}"
    if entry.suppressed_by_vex:
        found += f"<br>Suppressed by VEX: {entry.suppressed_by_vex:,}"
    if entry.coverage:
        found += f"<br>{entry.coverage}"
    return found


def _finding_row(finding: Finding) -> str:
    return (
        f"| {finding.risk} | **{_cell(finding.title)}**<br>"
        f"{_cell(markdown(finding))} | {_location(finding)} |"
    )


def step_summary(results: GateResults, mode: str = MODE_SUMMARY) -> str:
    """Markdown for the step summary: the result, each gate and, in ``detailed`` mode, findings."""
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
        if not entry.checked:
            outcome = "➖ Not checked"
        elif entry.status == STATUS_OK:
            outcome = "✅ Passed" if entry.passed else "❌ Failed"
        else:
            outcome = "⚠️ Not read" if entry.status == STATUS_FAILED else "Not supported"
        enabled = "Yes" if entry.enabled else "No"
        review = "<br>".join(f"[{_cell(link.label or 'Open')}]({link.url})" for link in entry.links)
        label = GATE_LABELS.get(gate, gate)
        lines.append(f"| {label} | {outcome} | {_found(entry)} | {enabled} | {review} |")
    findings = results.findings
    if mode != MODE_DETAILED or not findings:
        return "\n".join(lines) + "\n"
    lines += ["", f"### What fails the job ({len(findings):,})", ""]
    lines += ["| Risk | Finding | Location |", "|---|---|---|"]
    size = len("\n".join(lines).encode("utf-8"))
    for index, finding in enumerate(findings):
        row = _finding_row(finding)
        size += len(row.encode("utf-8")) + 1
        if size > SUMMARY_MAX_BYTES:
            rest = len(findings) - index
            lines += ["", f"… and {rest:,} more findings: see them in Workbench."]
            break
        lines.append(row)
    return "\n".join(lines) + "\n"


class GitHubAnnotator(Annotator):
    """A workflow command and table row per gate; findings and SARIF in ``detailed`` mode."""

    name = "github"
    modes = (MODE_SUMMARY, MODE_DETAILED)
    default_paths = {MODE_DETAILED: sarif.DEFAULT_PATH}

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
                handle.write(step_summary(results, mode))
        note = ""
        written = summary_path
        withheld = sarif.withheld_note(results) if mode == MODE_DETAILED else ""
        if withheld:
            note = withheld
        elif mode == MODE_DETAILED and path:
            write_json(path, sarif.to_sarif(results))
            written = path
            located = len(sarif.located(results))
            note = f"{located} finding{'' if located == 1 else 's'} with a file in the SARIF"
            note = "; ".join(filter(None, (note, sarif.left_out_note(results))))
        return AnnotationOutcome(annotated=len(printed), path=written, note=note)


__all__ = [
    "GitHubAnnotator",
    "command",
    "commands",
    "escape_data",
    "escape_property",
    "level",
    "step_summary",
]
