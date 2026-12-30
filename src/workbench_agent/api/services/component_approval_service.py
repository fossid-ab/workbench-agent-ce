"""
ComponentApprovalService - project component approvals, scoped to one scan.

Component approval lives at the project level in Workbench: one approval per
(project, component). Workbench 2026.3.0 added
``projects.get_project_components_and_approvals``, which lists every component
across the project's scans with its approval status, including the synthetic
``not_requested`` for components that have no approval request yet.

That list has no scan filter, so a scan's approvals are found by building the
scan's component ids the same way Workbench builds the project list:

- identified components (``scans.get_scan_identified_components``) and
- reportable dependencies (``scans.get_dependency_analysis_results`` rows with
  ``include_in_report`` set),

then keeping the project rows whose ``id`` is one of them.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from packaging import version as packaging_version

from workbench_agent.api.exceptions import ApiError

logger = logging.getLogger("workbench-agent")

#: First Workbench version with ``get_project_components_and_approvals``.
MIN_APPROVALS_VERSION = "2026.3.0"

#: Approval statuses, in display order. ``not_requested`` is not stored by
#: Workbench; it stands for "no approval request exists".
APPROVAL_STATUSES = ("approved", "pending", "rejected", "not_requested")

#: Workbench's page size cap for the components and approvals list.
PAGE_SIZE = 500
#: Passes over the pages when overlapping pages leave rows missing.
FETCH_ATTEMPTS = 3


def approval_status(row: Dict[str, Any]) -> str:
    """A row's approval status, lower-cased; a missing one is ``not_requested``."""
    return str(row.get("approval_status") or "not_requested").strip().lower()


@dataclass
class ScanApprovals:
    """Approval status of the components of one scan."""

    #: Project component rows that belong to the scan.
    components: List[Dict[str, Any]] = field(default_factory=list)
    #: Scan component ids the project list did not return (should be empty).
    missing_ids: Set[int] = field(default_factory=set)
    #: Total components in the project, across all its scans.
    project_total: int = 0

    def counts(self) -> Dict[str, int]:
        """Components per approval status; unknown statuses are kept as they come."""
        counts = {status: 0 for status in APPROVAL_STATUSES}
        for row in self.components:
            status = approval_status(row)
            counts[status] = counts.get(status, 0) + 1
        return counts


class ComponentApprovalService:
    """Request and read project component approvals for a scan."""

    def __init__(
        self,
        scans_client,
        projects_client,
        component_approval_client,
        workbench_version: str = "",
    ) -> None:
        self._scans = scans_client
        self._projects = projects_client
        self._component_approval = component_approval_client
        self._workbench_version = workbench_version
        logger.debug("ComponentApprovalService initialized")

    def is_supported(self) -> bool:
        """True when the server has the 2026.3.0 components and approvals API."""
        try:
            return packaging_version.parse(self._workbench_version) >= packaging_version.parse(
                MIN_APPROVALS_VERSION
            )
        except packaging_version.InvalidVersion:
            return False

    def request_approvals(self, scan_code: str) -> List[int]:
        """Request approval for the scan's components that have no request yet."""
        return self._component_approval.approval_request_generation(scan_code)

    def get_scan_component_ids(self, scan_code: str) -> Set[int]:
        """Ids of the scan's identified components and reportable dependencies."""
        ids: Set[int] = set()
        for component in self._scans.get_scan_identified_components(scan_code):
            component_id = _as_int(component.get("id"))
            if component_id is not None:
                ids.add(component_id)
        for dependency in self._scans.get_dependency_analysis_results(scan_code):
            if str(dependency.get("include_in_report")) not in ("1", "True", "true"):
                continue
            component_id = _as_int(dependency.get("component_id"))
            if component_id is not None:
                ids.add(component_id)
        return ids

    def list_project_components(self, project_code: str) -> List[Dict[str, Any]]:
        """Every component of the project with its approval status, all pages."""
        return self._read_project_components(project_code)[0]

    def _read_project_components(self, project_code: str) -> Tuple[List[Dict[str, Any]], int]:
        """
        The project's components, and how many Workbench counts.

        Pages until ``count_results`` distinct rows are read or a page comes back
        empty, so a server that caps the page size below ``PAGE_SIZE`` is still
        read in full. Workbench does not keep row order stable between page
        requests, so rows are de-duplicated by ``id`` and, when some are still
        missing, the pages are read again (up to ``FETCH_ATTEMPTS`` passes).
        """
        merged: Dict[Any, Dict[str, Any]] = {}
        unkeyed: List[Dict[str, Any]] = []
        expected = 0
        for attempt in range(1, FETCH_ATTEMPTS + 1):
            page = 1
            seen_this_pass = 0
            while True:
                result = self._projects.get_components_and_approvals(
                    project_code, page=page, records_per_page=PAGE_SIZE
                )
                batch = result["list"]
                expected = max(expected, result["count_results"])
                for row in batch:
                    key = row.get("id")
                    if key is None:
                        if attempt == 1:
                            unkeyed.append(row)
                    else:
                        merged.setdefault(key, row)
                seen_this_pass += len(batch)
                found = len(merged) + len(unkeyed)
                if not batch or (expected and found >= expected):
                    break
                if not expected and len(batch) < PAGE_SIZE:
                    # No total to go by: a short page is the last one.
                    break
                page += 1
            if not expected or len(merged) + len(unkeyed) >= expected or seen_this_pass == 0:
                break
        rows = list(merged.values()) + unkeyed
        if len(rows) < expected:
            logger.warning(
                "Read %d of %d components of project '%s'.", len(rows), expected, project_code
            )
        return rows, expected

    def get_scan_approvals(self, project_code: str, scan_code: str) -> ScanApprovals:
        """
        Approval status of every component of the scan. Raises ``ApiError`` when
        one is missing from a project list that Workbench did not return in full.
        """
        scan_ids = self.get_scan_component_ids(scan_code)
        project_rows, expected = self._read_project_components(project_code)
        components = [row for row in project_rows if _as_int(row.get("id")) in scan_ids]
        found = {_as_int(row.get("id")) for row in components}
        missing = {component_id for component_id in scan_ids if component_id not in found}
        if missing and len(project_rows) < expected:
            raise ApiError(
                f"Workbench returned {len(project_rows)} of {expected} components of project "
                f"'{project_code}'"
            )
        if missing:
            logger.debug(
                "%d scan component(s) are not in the project list: %s",
                len(missing),
                sorted(missing),
            )
        return ScanApprovals(
            components=components, missing_ids=missing, project_total=len(project_rows)
        )


def _as_int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
