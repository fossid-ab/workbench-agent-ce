# workbench_agent/gitlab/collector.py

"""
Build ``ScanFindings`` from what ``evaluate-gates`` found.

The pending file paths and policy warning total come from the gate results;
the only Workbench calls made here are the optional top-match lookups.
"""

import logging
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any, Dict, Iterable, Optional

from workbench_agent.api.exceptions import ApiError, NetworkError
from workbench_agent.gitlab.model import Link, PendingFile, PolicySummary, ScanFindings, TopMatch

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")

# Workbench calls in flight at once for top-match lookups. Below the requests
# session's pool of 10 connections per host.
TOP_MATCH_WORKERS = 8


def _link(value: Any) -> Optional[Link]:
    if isinstance(value, dict) and value.get("url"):
        return Link(url=value["url"], message=value.get("message") or "")
    return None


def _text(match: Dict[str, Any], key: str) -> str:
    return str(match.get(key) or "").strip()


def _top_match(match: Dict[str, Any]) -> TopMatch:
    return TopMatch(
        component=_text(match, "artifact"),
        version=_text(match, "version"),
        author=_text(match, "author"),
        match_type=_text(match, "match_type"),
        hits=_text(match, "hits"),
        matched_file=_text(match, "file"),
        source_url=_text(match, "url"),
        file_license=_text(match, "file_license"),
        file_license_category=_text(match, "file_license_category").upper(),
        component_license=_text(match, "artifact_license"),
        component_license_category=_text(match, "artifact_license_category").upper(),
    )


def look_up_top_matches(
    client: "WorkbenchClient", scan_code: str, paths: Iterable[str]
) -> Dict[str, TopMatch]:
    """
    Each file's best KB match, which Workbench lists first.

    Workbench has no call that returns these for a whole scan, so each file is
    looked up on its own, ``TOP_MATCH_WORKERS`` at a time. A file whose matches
    cannot be fetched is left out and reported without one.
    """

    def lookup(path: str) -> Optional[Dict[str, Any]]:
        results = client.identification.get_matches(scan_code, path) or {}
        candidates = results.values() if isinstance(results, dict) else results
        return next((m for m in candidates if isinstance(m, dict)), None)

    unique = sorted({p for p in paths if p})
    if not unique:
        return {}
    print(f"\nLooking up the top KB match of {len(unique)} pending file(s)...")
    matches: Dict[str, TopMatch] = {}
    failed = 0
    with ThreadPoolExecutor(max_workers=TOP_MATCH_WORKERS) as pool:
        futures = {path: pool.submit(lookup, path) for path in unique}
        for path, future in futures.items():
            try:
                top = future.result()
            except (ApiError, NetworkError) as e:
                failed += 1
                logger.debug(f"Error fetching KB matches for '{path}' in scan '{scan_code}': {e}")
                continue
            if top:
                matches[path] = _top_match(top)
    if failed:
        print(
            f"⚠️ Warning: KB matches could not be fetched for {failed} pending file(s); "
            "they are reported without a top match."
        )
    return matches


def scan_findings(
    *,
    project: str,
    scan: str,
    pending_paths: Iterable[str],
    policy_warnings: int,
    workbench_links: Any = None,
    top_matches: Optional[Dict[str, TopMatch]] = None,
) -> ScanFindings:
    """
    ``ScanFindings`` for the gates' pending files and policy warning total.

    ``top_matches`` is the result of ``look_up_top_matches``, or ``None`` when
    they were not looked up. ``workbench_links`` is the command's
    ``WorkbenchLinks``; without it nothing is linked.
    """

    def link(name: str) -> Optional[Link]:
        return _link(getattr(workbench_links, name, None)) if workbench_links else None

    file_link = getattr(workbench_links, "file", None) if workbench_links else None
    return ScanFindings(
        project=project,
        scan=scan,
        pending_files=[
            PendingFile(
                path=path,
                link=_link(file_link(path)) if file_link else None,
                top_match=(top_matches or {}).get(path),
            )
            for path in sorted({p for p in pending_paths if p})
        ],
        pending_link=link("pending"),
        policy=PolicySummary(warnings=policy_warnings, link=link("policy")),
        top_matches_looked_up=top_matches is not None,
    )
