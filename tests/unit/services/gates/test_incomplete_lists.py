"""A gate never passes on a list that Workbench did not return in full."""

from unittest.mock import MagicMock

import pytest

from workbench_agent.api.services.component_approval_service import ComponentApprovalService
from workbench_agent.api.services.vulnerability_service import VulnerabilityService
from workbench_agent.services.gate_results.model import STATUS_FAILED, STATUS_OK
from workbench_agent.services.gates import approvals, vulnerabilities
from workbench_agent.services.gates.base import GateOptions, GateRun


def _vulnerabilities(counted):
    """One low CVE, of as many as Workbench counts."""
    row = {"cve": "CVE-1", "component_id": 1, "severity": "LOW"}

    def answer(**kwargs):
        if kwargs.get("count_results"):
            return {"count_results": counted}
        return {"list": [row] if kwargs.get("page", 1) == 1 else []}

    api = MagicMock()
    api.list_vulnerabilities.side_effect = answer
    return MagicMock(vulnerability=VulnerabilityService(api))


def _approvals(scan_ids, counted):
    """The project list has component 1, approved, of as many as Workbench counts."""
    scans, projects = MagicMock(), MagicMock()
    scans.get_scan_identified_components.return_value = [{"id": i} for i in scan_ids]
    scans.get_dependency_analysis_results.return_value = []
    projects.get_components_and_approvals.side_effect = lambda code, page=1, **_: {
        "list": [{"id": 1, "approval_status": "approved"}] if page == 1 else [],
        "count_results": counted,
    }
    service = ComponentApprovalService(scans, projects, MagicMock(), "2026.3.0")
    return MagicMock(approvals=service)


@pytest.mark.parametrize("threshold, passed", [("high", False), (None, True)])
def test_missing_vulnerabilities_are_not_taken_for_none(threshold, passed, capsys):
    run = GateRun(_vulnerabilities(3), "P", "S", GateOptions(vuln_threshold=threshold))
    read = vulnerabilities.read(run)
    assert (read.status, read.passed) == (STATUS_FAILED, passed)
    assert "1 of 3 vulnerabilities" in capsys.readouterr().out


def test_complete_vulnerabilities_pass():
    run = GateRun(_vulnerabilities(1), "P", "S", GateOptions(vuln_threshold="high"))
    read = vulnerabilities.read(run)
    assert (read.status, read.passed, read.count) == (STATUS_OK, True, 1)


@pytest.mark.parametrize("fail_on, passed", [(["rejected"], False), ([], True)])
def test_missing_components_are_not_taken_for_approved(fail_on, passed, capsys):
    run = GateRun(_approvals([1, 2], 2), "P", "S", GateOptions(approval_fail_on=fail_on))
    read = approvals.read(run)
    assert (read.status, read.passed) == (STATUS_FAILED, passed)
    assert "1 of 2 components" in capsys.readouterr().out


@pytest.mark.parametrize("scan_ids, counted", [([1], 2), ([1, 2], 1)])
def test_approvals_need_only_the_components_of_the_scan(scan_ids, counted):
    """Short of another scan's component, or a full list without one of this scan's."""
    run = GateRun(
        _approvals(scan_ids, counted), "P", "S", GateOptions(approval_fail_on=["rejected"])
    )
    read = approvals.read(run)
    assert (read.status, read.passed, read.count) == (STATUS_OK, True, 1)
