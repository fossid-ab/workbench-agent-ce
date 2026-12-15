# workbench_agent/services/gate_results/lookups.py

"""
Top KB match lookups: the only Workbench calls made for the gate results beyond
the gates' own reads, in ``detailed`` mode only. The handler makes them and
hands the ``TopMatches`` to the builder.

Workbench has no call that returns each pending file's best match for a whole
scan, so up to ``TOP_MATCH_LIMIT`` files are looked up one by one, in parallel.
A failed lookup leaves that file without a match: it is counted, never raised.
"""

import logging
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Tuple

from workbench_agent.api.exceptions import ApiError, NetworkError
from workbench_agent.services.gate_results import snippets
from workbench_agent.services.gate_results.model import TopMatch
from workbench_agent.services.gate_results.paths import repository_path

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")

#: Pending files whose top KB match is looked up; the rest are reported without one.
TOP_MATCH_LIMIT = 100
#: Lookups in flight at once. Below the requests session's pool of 10 per host.
TOP_MATCH_WORKERS = 8


def row_text(row: Dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return str(value).strip()
    return ""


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
    looked up on its own, ``TOP_MATCH_WORKERS`` at a time, for the first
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
    with ThreadPoolExecutor(max_workers=TOP_MATCH_WORKERS) as pool:
        futures = {path: pool.submit(lookup, path) for path in selected}
        for path, future in futures.items():
            try:
                found = future.result()
            except (ApiError, NetworkError) as e:
                matches.failed += 1
                logger.debug("Error fetching KB matches for '%s' in '%s': %s", path, scan_code, e)
                continue
            if found:
                matches.by_path[path] = found
    return matches


__all__ = [
    "TOP_MATCH_LIMIT",
    "MatchLookup",
    "TopMatches",
    "look_up_top_matches",
    "parse_top_match",
    "row_text",
]
