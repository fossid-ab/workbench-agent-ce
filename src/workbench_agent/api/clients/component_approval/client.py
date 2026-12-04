"""ComponentApprovalClient - component approval workflows (group: component_approval).

A lighter clone of ``workbench_sdk.clients.component_approval`` from
workbench-python-sdk: only the actions WB-Agent-CE uses.
"""

import logging
from typing import Any, Dict, List

from workbench_agent.api.exceptions import ApiError

logger = logging.getLogger("workbench-agent")


class ComponentApprovalClient:
    """
    Component approval API client (``group: component_approval``).

    Server quirks: ``clients/component_approval/quirks.md``.
    """

    def __init__(self, base_api):
        self._api = base_api
        logger.debug("ComponentApprovalClient initialized")

    def _send(self, action: str, data: Dict[str, Any]) -> Dict[str, Any]:
        return self._api._send_request(
            {"group": "component_approval", "action": action, "data": data}
        )

    def approval_request_generation(self, scan_code: str) -> List[int]:
        """
        Request project approval for the scan's components that have none yet.

        Covers identified components on files marked identified and
        dependencies included in reports. License policy can set a new request
        straight to approved or rejected; otherwise it is pending. Workbench
        notifies project approvers about new requests. Calling it again
        creates nothing new.

        Returns:
            The component ids of the requests just created; empty when every
            component already had one.

        Raises:
            ApiError: On API failure, e.g. the scan has no project.
            NetworkError: If there are network issues.
        """
        # base_api raises ApiError on status "0" for this group.
        response = self._send("approval_request_generation", {"scan_code": scan_code})
        if response.get("status") != "1":
            raise ApiError(
                f"Failed to generate approval requests for scan '{scan_code}'",
                details=response,
            )
        data = response.get("data")
        if not isinstance(data, list):
            return []
        return [int(component_id) for component_id in data if str(component_id).isdigit()]
