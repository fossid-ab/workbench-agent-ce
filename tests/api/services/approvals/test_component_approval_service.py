"""Unit tests for ComponentApprovalService and the approval client methods."""

from unittest.mock import MagicMock

import pytest

from workbench_agent.api.clients.component_approval import ComponentApprovalClient
from workbench_agent.api.clients.projects import ProjectsClient
from workbench_agent.api.exceptions import ApiError
from workbench_agent.api.services.component_approval_service import (
    FETCH_ATTEMPTS,
    PAGE_SIZE,
    ComponentApprovalService,
    ScanApprovals,
    approval_status,
)


def _api(*responses):
    api = MagicMock()
    api._send_request.side_effect = list(responses)
    return api


@pytest.mark.unit
class TestClients:
    def test_request_approvals_returns_created_ids(self):
        api = _api({"status": "1", "data": [12, "34"]})
        assert ComponentApprovalClient(api).approval_request_generation("S") == [12, 34]
        payload = api._send_request.call_args.args[0]
        assert payload["group"] == "component_approval"
        assert payload["action"] == "approval_request_generation"
        assert payload["data"] == {"scan_code": "S"}

    def test_request_approvals_nothing_new(self):
        api = _api({"status": "1", "data": []})
        assert ComponentApprovalClient(api).approval_request_generation("S") == []

    def test_request_approvals_failure_raises(self):
        api = _api({"status": "0", "error": "nope"})
        with pytest.raises(ApiError):
            ComponentApprovalClient(api).approval_request_generation("S")

    def test_components_and_approvals_payload_and_shape(self):
        api = _api(
            {
                "status": "1",
                "data": {"list": [{"id": 1}], "count_results": "1", "orphaned_approvals_count": 2},
            }
        )
        result = ProjectsClient(api).get_components_and_approvals(
            "P", page=2, approval_statuses=["pending"]
        )
        assert result == {"list": [{"id": 1}], "count_results": 1, "orphaned_approvals_count": 2}
        payload = api._send_request.call_args.args[0]
        assert payload["action"] == "get_project_components_and_approvals"
        assert payload["data"] == {
            "project_code": "P",
            "page": 2,
            "records_per_page": 500,
            "approval_statuses": ["pending"],
        }

    def test_components_and_approvals_unexpected_data_raises(self):
        api = _api({"status": "1", "data": False})
        with pytest.raises(ApiError):
            ProjectsClient(api).get_components_and_approvals("P")


def _service(identified=(), dependencies=(), pages=(), version="2026.3.0"):
    scans = MagicMock()
    scans.get_scan_identified_components.return_value = list(identified)
    scans.get_dependency_analysis_results.return_value = list(dependencies)
    projects = MagicMock()
    projects.get_components_and_approvals.side_effect = list(pages)
    approval = MagicMock()
    approval.approval_request_generation.return_value = [7]
    return ComponentApprovalService(scans, projects, approval, version), projects


@pytest.mark.unit
def test_request_approvals_uses_component_approval_client():
    service, _ = _service()
    assert service.request_approvals("S") == [7]
    service._component_approval.approval_request_generation.assert_called_once_with("S")


def _page(rows, total):
    return {"list": rows, "count_results": total, "orphaned_approvals_count": 0}


@pytest.mark.unit
class TestService:
    @pytest.mark.parametrize(
        "version,supported",
        [
            ("2026.3.0", True),
            ("2026.3.1", True),
            ("2027.1.0", True),
            ("2026.2.9", False),
            ("", False),
        ],
    )
    def test_is_supported(self, version, supported):
        assert _service(version=version)[0].is_supported() is supported

    def test_scan_ids_use_identified_and_reportable_dependencies(self):
        service, _ = _service(
            identified=[{"id": "1"}, {"id": 2}],
            dependencies=[
                {"component_id": "3", "include_in_report": "1"},
                {"component_id": 4, "include_in_report": "0"},
                {"component_id": None, "include_in_report": "1"},
            ],
        )
        assert service.get_scan_component_ids("S") == {1, 2, 3}

    def test_lists_all_pages(self):
        first = [{"id": i} for i in range(PAGE_SIZE)]
        service, projects = _service(
            pages=[_page(first, PAGE_SIZE + 1), _page([{"id": -1}], PAGE_SIZE + 1)]
        )
        assert len(service.list_project_components("P")) == PAGE_SIZE + 1
        assert [c.kwargs["page"] for c in projects.get_components_and_approvals.call_args_list] == [
            1,
            2,
        ]

    def test_scan_approvals_keep_only_scan_components(self):
        service, _ = _service(
            identified=[{"id": 1}, {"id": 9}],
            dependencies=[{"component_id": 2, "include_in_report": 1}],
            pages=[
                _page(
                    [
                        {"id": 1, "approval_status": "approved"},
                        {"id": 2, "approval_status": "rejected"},
                        {"id": 3, "approval_status": "pending"},
                    ],
                    3,
                )
            ],
        )
        result = service.get_scan_approvals("P", "S")
        assert [row["id"] for row in result.components] == [1, 2]
        assert result.missing_ids == {9}
        assert result.project_total == 3
        assert result.counts() == {"approved": 1, "pending": 0, "rejected": 1, "not_requested": 0}

    def test_counts_treat_missing_status_as_not_requested(self):
        approvals = ScanApprovals(components=[{"id": 1, "approval_status": None}])
        assert approvals.counts()["not_requested"] == 1


@pytest.mark.unit
class TestPaging:
    def test_short_pages_keep_going_until_count(self):
        """A server capping pages below PAGE_SIZE is still read in full."""
        pages = [
            _page([{"id": 1}, {"id": 2}], 5),
            _page([{"id": 3}, {"id": 4}], 5),
            _page([{"id": 5}], 5),
        ]
        service, projects = _service(pages=pages)
        assert [r["id"] for r in service.list_project_components("P")] == [1, 2, 3, 4, 5]
        assert projects.get_components_and_approvals.call_count == 3

    def test_empty_page_stops_and_warns_after_every_pass(self, caplog):
        passes = [_page([{"id": 1}], 3), _page([], 3)] * FETCH_ATTEMPTS
        service, projects = _service(pages=passes)
        with caplog.at_level("WARNING", logger="workbench-agent"):
            assert len(service.list_project_components("P")) == 1
        assert "Read 1 of 3 components" in caplog.text
        assert projects.get_components_and_approvals.call_count == 2 * FETCH_ATTEMPTS

    def test_overlapping_pages_are_deduplicated_and_reread(self):
        """Workbench's page order is unstable: a pass can repeat one row and miss another."""
        passes = [
            _page([{"id": 1}, {"id": 2}], 4),
            _page([{"id": 2}, {"id": 3}], 4),  # repeats 2, misses 4
            _page([], 4),
            _page([{"id": 4}, {"id": 1}], 4),  # second pass finds 4
        ]
        service, projects = _service(pages=passes)
        assert sorted(r["id"] for r in service.list_project_components("P")) == [1, 2, 3, 4]
        assert projects.get_components_and_approvals.call_count == 4

    def test_missing_count_stops_on_short_page(self):
        service, projects = _service(pages=[_page([{"id": 1}], 0)])
        assert len(service.list_project_components("P")) == 1
        assert projects.get_components_and_approvals.call_count == 1


@pytest.mark.unit
@pytest.mark.parametrize(
    "row,expected",
    [
        ({"approval_status": " Rejected "}, "rejected"),
        ({"approval_status": None}, "not_requested"),
        ({}, "not_requested"),
    ],
)
def test_approval_status_normalizes(row, expected):
    assert approval_status(row) == expected
