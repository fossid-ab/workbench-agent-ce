"""
LinksService - Create links to the Workbench UI.
"""

from __future__ import annotations

import base64
import logging
from typing import Dict, Optional
from urllib.parse import quote

from packaging import version as packaging_version

from workbench_agent.api.exceptions import ApiError

logger = logging.getLogger("workbench-agent")

NUI_MIN_VERSION = "2026.1.0"


class WorkbenchLinks:
    """
    Generate links to various parts of the Workbench UI.

    Version-aware; supports both legacy and NUI formats.

    """

    def __init__(
        self,
        api_url: str,
        scan_id: int,
        workbench_version: str = "",
        project_id: Optional[int] = None,
    ):
        self._api_url = api_url
        self._scan_id = scan_id
        self._project_id = project_id
        self._base_url = api_url.replace("/api.php", "").rstrip("/")
        self._nui = self._should_use_nui(workbench_version)

    @staticmethod
    def _should_use_nui(version_string: str) -> bool:
        """Return True when *version_string* indicates >= 2026.1.0."""
        if not version_string:
            return False
        try:
            return packaging_version.parse(version_string) >= packaging_version.parse(
                NUI_MIN_VERSION
            )
        except packaging_version.InvalidVersion:
            return False

    def _build_link(self, view_param: Optional[str] = None, message: str = "") -> Dict[str, str]:
        url = (
            f"{self._base_url}/index.html?"
            f"form=main_interface&action=scanview&sid={self._scan_id}"
        )
        if view_param:
            url += f"&current_view={view_param}"
        return {"url": url, "message": message}

    def _build_nui_link(self, path: str, message: str = "") -> Dict[str, str]:
        url = f"{self._base_url}/nui/scans/{self._scan_id}/{path}"
        return {"url": url, "message": message}

    def _build_nui_project_link(self, path: str, message: str) -> Optional[Dict[str, str]]:
        """Project page link; None without a project id or before the new UI."""
        if not self._nui or not self._project_id:
            return None
        url = f"{self._base_url}/nui/project/{self._project_id}/{path}"
        return {"url": url, "message": message}

    @property
    def project_scans(self) -> Optional[Dict[str, str]]:
        """The project's scan list, where each scan's menu has Request approvals."""
        return self._build_nui_project_link(
            "scans/active",
            message="Request approvals for this scan in Workbench (scan menu > Request approvals)",
        )

    @property
    def project_components(self) -> Optional[Dict[str, str]]:
        """The project's Components tab, where approvers review components."""
        return self._build_nui_project_link(
            "components",
            message="Review component approvals in Workbench",
        )

    @property
    def scan(self) -> Dict[str, str]:
        if self._nui:
            return self._build_nui_link("audit/all", message="View this Scan in Workbench")
        return self._build_link(view_param="all_items", message="View this Scan in Workbench")

    @property
    def pending(self) -> Dict[str, str]:
        if self._nui:
            return self._build_nui_link(
                "audit/pending",
                message="Review Pending IDs in Workbench",
            )
        return self._build_link(
            view_param="pending_items",
            message="Review Pending IDs in Workbench",
        )

    def file(self, path: str) -> Dict[str, str]:
        """
        Open one file of the scan in the audit view. The NUI takes the path
        base64-encoded; the legacy UI has no per-file link, so it gets the
        pending list instead.
        """
        if self._nui:
            encoded = quote(base64.b64encode(path.encode("utf-8")).decode("ascii"), safe="")
            return self._build_nui_link(
                f"audit/all?path={encoded}",
                message="Identify this file in Workbench",
            )
        return self.pending

    @property
    def identified(self) -> Dict[str, str]:
        if self._nui:
            return self._build_nui_link(
                "audit/identified",
                message="View Identified Components in Workbench",
            )
        return self._build_link(
            view_param="mark_as_identified",
            message="View Identified Components in Workbench",
        )

    @property
    def dependencies(self) -> Dict[str, str]:
        if self._nui:
            return self._build_nui_link(
                "audit/dependencies",
                message="View Dependencies in Workbench",
            )
        return self._build_link(
            view_param="dependency_analysis",
            message="View Dependencies in Workbench",
        )

    @property
    def policy(self) -> Dict[str, str]:
        if self._nui:
            return self._build_nui_link(
                "risk-review/license-review",
                message="Review policy warnings in Workbench",
            )
        return self._build_link(
            view_param="mark_as_identified",
            message="Review policy warnings in Workbench",
        )

    @property
    def vulnerabilities(self) -> Dict[str, str]:
        if self._nui:
            return self._build_nui_link(
                "risk-review/security-review",
                message="Review Vulnerable Components in Workbench",
            )
        return self._build_link(
            view_param="mark_as_identified",
            message="Review Vulnerable Components in Workbench",
        )


class LinksService:
    """
    Build links to the Workbench UI.

    Link creation is not backed by a Workbench API group.
    Scan Code is resolved to an ID via ScansClient.
    """

    def __init__(
        self,
        scans_client,
        api_url: str,
        workbench_version: str = "",
    ) -> None:
        self._scans = scans_client
        self._api_url = api_url
        self._workbench_version = workbench_version
        logger.debug("LinksService initialized")

    def workbench_links(self, scan_id: int, project_id: Optional[int] = None) -> WorkbenchLinks:
        """Return link properties for a numeric scan id (and its project, if known)."""
        return WorkbenchLinks(
            self._api_url,
            scan_id,
            workbench_version=self._workbench_version,
            project_id=project_id,
        )

    def get_workbench_links(self, scan_code: str) -> WorkbenchLinks:
        """Resolve ``scan_code`` to id and return ``WorkbenchLinks``."""
        scan_info = self._scans.get_information(scan_code)
        scan_id = scan_info.get("id")
        if not scan_id:
            raise ApiError(f"Scan '{scan_code}' has no ID")
        return self.workbench_links(int(scan_id))
