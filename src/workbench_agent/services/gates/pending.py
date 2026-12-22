# workbench_agent/services/gates/pending.py

"""
The pending files gate: files with matches nobody has reviewed yet.

``read`` lists them, ``look_up`` finds each file's top KB match and, for a
snippet, the lines it covers, and ``build_findings`` makes one finding per file.
Workbench has no call that returns each file's best match for a whole scan, so
up to ``TOP_MATCH_LIMIT`` files are looked up one by one, in parallel. A failed
lookup leaves that file without a match: it is counted, never raised.
"""

import logging
import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Tuple

from workbench_agent.api.exceptions import ApiError, NetworkError
from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.model import (
    GATE_PENDING,
    KIND_PENDING,
    STATUS_OK,
    Component,
    Finding,
    License,
    Location,
    TopMatch,
)
from workbench_agent.services.gates import snippets
from workbench_agent.services.gates.base import (
    READ_ERRORS,
    GateOptions,
    GateRead,
    GateRun,
    failed_read,
    in_threads,
    row_text,
)
from workbench_agent.services.gates.common import (
    GateSummary,
    component_label,
    file_link,
    message,
    page_links,
    plural,
    review_action,
)
from workbench_agent.services.gates.paths import repository_path

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")

#: Pending files whose top KB match is looked up; the rest are reported without one.
TOP_MATCH_LIMIT = 100


def read(run: GateRun) -> GateRead:
    """The scan's pending files; the gate fails on any with ``--fail-on-pending``."""
    enabled = run.options.fail_on_pending
    try:
        pending = run.client.identification.get_pending_files(run.scan_code)
    except READ_ERRORS as e:
        return failed_read("for pending files", e, enabled)
    paths = sorted(str(p) for p in pending.values() if p)
    return GateRead(
        status=STATUS_OK,
        enabled=enabled,
        passed=not (enabled and pending),
        count=len(pending),
        items=paths,
    )


def look_up(run: GateRun, read: GateRead) -> Optional["TopMatches"]:
    """Each pending file's top match, when pending files fail the job."""
    if read.status != STATUS_OK or read.passed or not read.items:
        return None
    matches = look_up_top_matches(run.client, run.scan_code, read.items, run.source_root)
    if matches.failed:
        print(
            f"⚠️ Warning: KB matches could not be fetched for {matches.failed} pending "
            "file(s); they are reported without a top match."
        )
    return matches


def parse_top_match(match: Dict[str, Any]) -> TopMatch:
    """A ``TopMatch`` from one ``identification.get_matches`` row."""
    return TopMatch(
        component=row_text(match, "artifact"),
        version=row_text(match, "version"),
        author=row_text(match, "author"),
        match_type=row_text(match, "match_type"),
        hits=row_text(match, "hits"),
        matched_file=row_text(match, "file"),
        source_url=row_text(match, "url"),
        file_license=row_text(match, "file_license"),
        file_license_category=row_text(match, "file_license_category").upper(),
        component_license=row_text(match, "artifact_license"),
        component_license_category=row_text(match, "artifact_license_category").upper(),
    )


@dataclass
class MatchLookup:
    """A pending file's top match and, for a snippet, where it lies in the file."""

    top_match: TopMatch
    #: Inclusive line ranges of a partial match, merged and sorted; empty otherwise.
    ranges: List[snippets.LineRange] = field(default_factory=list)
    #: Partial matches only: ``highlighting``, ``matched_lines`` or ``unavailable``.
    line_source: str = ""


@dataclass
class TopMatches:
    """What the lookups of one run returned."""

    #: By Workbench path; files without a match, or whose lookup failed, are left out.
    by_path: Dict[str, MatchLookup] = field(default_factory=dict)
    looked_up: int = 0
    failed: int = 0


def _first_match(results: Any) -> Tuple[str, Optional[Dict[str, Any]]]:
    """The first (best) match row and its id, which is its ``client_result_id``."""
    items = results.items() if isinstance(results, dict) else enumerate(results or [])
    for key, row in items:
        if isinstance(row, dict):
            return str(row.get("id") or key), row
    return "", None


def _snippet_ranges(
    client: "WorkbenchClient",
    scan_code: str,
    path: str,
    match_id: str,
    row: Dict[str, Any],
    source_root: str,
) -> Tuple[List[snippets.LineRange], str]:
    local_path = repository_path(path, source_root)
    ranges = snippets.ranges_from_highlighting(row, source_root, local_path)
    if ranges:
        return ranges, snippets.SOURCE_HIGHLIGHTING
    if match_id:
        try:
            matched = client.identification.get_matched_content(scan_code, path, match_id)
            ranges = snippets.ranges_from_matched_lines(matched)
        except (ApiError, NetworkError) as e:
            logger.debug("Error fetching matched lines for '%s' in '%s': %s", path, scan_code, e)
        if ranges:
            return ranges, snippets.SOURCE_MATCHED_LINES
    return [], snippets.SOURCE_UNAVAILABLE


def look_up_top_matches(
    client: "WorkbenchClient",
    scan_code: str,
    paths: Iterable[str],
    source_root: Optional[str] = None,
) -> TopMatches:
    """
    Each file's best KB match, which Workbench lists first, and for a partial
    match the lines it covers in the file (see ``snippets``).

    Workbench has no call that returns these for a whole scan, so each file is
    looked up on its own, ``LOOKUP_WORKERS`` at a time, for the first
    ``TOP_MATCH_LIMIT`` paths.
    """
    root = source_root or os.getcwd()

    def lookup(path: str) -> Optional[MatchLookup]:
        match_id, row = _first_match(client.identification.get_matches(scan_code, path))
        if row is None:
            return None
        top = parse_top_match(row)
        if top.match_type != "partial":
            return MatchLookup(top)
        ranges, source = _snippet_ranges(client, scan_code, path, match_id, row, root)
        return MatchLookup(top, ranges, source)

    selected = sorted({p for p in paths if p})[:TOP_MATCH_LIMIT]
    matches = TopMatches(looked_up=len(selected))
    if not selected:
        return matches
    for path, found, error in in_threads(lookup, selected):
        if isinstance(error, (ApiError, NetworkError)):
            matches.failed += 1
            logger.debug("Error fetching KB matches for '%s' in '%s': %s", path, scan_code, error)
        elif error is not None:
            raise error
        elif found:
            matches.by_path[path] = found
    return matches


def _license_pairs(match: TopMatch) -> List[Tuple[str, str]]:
    """``(identifier, category)`` of the file's license, then the component's, when known."""
    pairs = [
        (match.file_license, match.file_license_category),
        (match.component_license, match.component_license_category),
    ]
    return [(i, c) for i, c in pairs if i or c]


def _licenses(match: TopMatch) -> List[str]:
    """``IDENTIFIER (CATEGORY)`` for the file's license, then the component's if different."""
    labels: List[str] = []
    for identifier, category in _license_pairs(match):
        if identifier:
            label = f"{identifier} ({category})" if category else identifier
            if label not in labels:
                labels.append(label)
    return labels


def _match_lines(match: TopMatch) -> List[str]:
    summary = component_label(match.component, match.version)
    if match.author:
        summary += f" by {match.author}"
    extra = ", ".join(
        v for v in (match.match_type and f"{match.match_type} match", match.hits) if v
    )
    if extra:
        summary += f" ({extra})"
    lines = [f"**Top match**: {summary}"]
    licenses = _licenses(match)
    if licenses:
        lines.append(f"**License**: {', '.join(licenses)}")
    if match.matched_file:
        lines.append(f"**Matched file**: `{match.matched_file}`")
    if match.source_url:
        lines.append(f"**Source**: {match.source_url}")
    return lines


def _match_license(match: Optional[TopMatch]) -> Optional[License]:
    """The license behind the risk: a copyleft one first, else the file's, then the component's."""
    pairs = _license_pairs(match) if match else []
    if not pairs:
        return None
    copyleft = [p for p in pairs if p[1] in rules.COPYLEFT_CATEGORIES]
    identifier, category = (copyleft or pairs)[0]
    return License(identifier=identifier, category=category)


def _summary(match: Optional[TopMatch], license_: Optional[License]) -> str:
    """``This file matches zlib 1.3, licensed as Zlib.``, with what is known of it."""
    if not match or not match.component:
        return "This file has matches."
    subject = "Part of this file" if match.match_type == "partial" else "This file"
    text = f"{subject} matches {component_label(match.component, match.version)}"
    identifier = license_.identifier if license_ else ""
    if identifier and identifier != "N/A":
        text += f", licensed as {', '.join(p.strip() for p in identifier.split(','))}"
    return text + "."


def _range_label(begin: int, end: int) -> str:
    return f"{begin}" if begin == end else f"{begin}–{end}"


def build_findings(
    read: GateRead,
    details: Optional[TopMatches],
    options: GateOptions,
    workbench_links: Any,
    source_root: Optional[str] = None,
) -> List[Finding]:
    """One finding per pending file, with its best KB match when it was looked up."""
    if not options.fail_on_pending:
        return []
    top_matches = details or TopMatches()
    findings = []
    for workbench_path in sorted({p for p in read.items if p}):
        found = top_matches.by_path.get(workbench_path)
        match = found.top_match if found else None
        links = [link for link in (file_link(workbench_links, workbench_path),) if link]
        path = repository_path(workbench_path, source_root)
        license_ = _match_license(match)
        summary, action = _summary(match, license_), review_action(1)
        location = Location(path=path)
        extra = _match_lines(match) if match else []
        if found and found.ranges:
            begin, end = found.ranges[0]
            location = Location(path=path, begin_line=begin, end_line=end)
            labels = ", ".join(_range_label(b, e) for b, e in found.ranges)
            extra.append(f"**Matched lines**: {labels}")
        about: Dict[str, Any] = {}
        if path != workbench_path:
            about["workbench_path"] = workbench_path
        if match:
            about["top_match"] = match
        if found and found.line_source:
            about["line_source"] = found.line_source
            about["matched_ranges"] = [{"begin_line": b, "end_line": e} for b, e in found.ranges]
        findings.append(
            Finding(
                id=rules.fingerprint(KIND_PENDING, path),
                kind=KIND_PENDING,
                gate=GATE_PENDING,
                rule_id=(
                    "pending-identification/snippet"
                    if match and match.match_type == "partial"
                    else "pending-identification/file"
                ),
                risk=rules.pending_risk(match),
                blocking=True,
                title=f"Matches to review: {path}",
                summary=summary,
                action=action,
                message=message(summary, action, links, extra),
                location=location,
                component=(
                    Component(match.component, match.version) if match and match.component else None
                ),
                license=license_,
                links=links,
                details=about,
            )
        )
    return findings


def summarize(read: GateRead, workbench_links: Any) -> GateSummary:
    """``3 files have matches to review.``, with the scan's pending list."""
    links = page_links(workbench_links, "pending")
    if not read.count:
        return GateSummary(links=links)
    return GateSummary(
        summary=f"{plural(read.count, 'file has', 'files have')} matches to review.",
        action=review_action(read.count),
        risk=rules.pending_risk(None),
        links=links,
    )
