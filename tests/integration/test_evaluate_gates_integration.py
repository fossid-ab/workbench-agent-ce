# tests/integration/test_evaluate_gates_integration.py

import sys
from unittest.mock import patch

from workbench_agent.api.services.component_approval_service import ScanApprovals
from workbench_agent.main import main


class TestEvaluateGatesIntegration:
    """Integration tests for the evaluate-gates command"""

    def test_evaluate_gates_pass_no_issues(self, mock_workbench_api, capsys):
        """
        Test evaluate-gates command when no issues are found (should pass).
        """
        args = [
            "workbench-agent",
            "evaluate-gates",
            "--api-url",
            "http://dummy.com",
            "--api-user",
            "test",
            "--api-token",
            "token",
            "--project-name",
            "TestProj",
            "--scan-name",
            "TestScan",
        ]

        with patch.object(sys, "argv", args):
            return_code = main()

        assert return_code == 0, "evaluate-gates should pass when no issues found"

        captured = capsys.readouterr()
        combined_output = captured.out + captured.err
        assert "EVALUATE-GATES" in combined_output

    def test_evaluate_gates_fail_on_pending(self, mock_workbench_api, capsys):
        """
        Test evaluate-gates command when pending files are found and --fail-on-pending is set.
        """
        mock_workbench_api.identification.get_pending_files.return_value = {
            "file1.cpp": {"status": "pending"},
            "file2.h": {"status": "pending"},
        }

        args = [
            "workbench-agent",
            "evaluate-gates",
            "--api-url",
            "http://dummy.com",
            "--api-user",
            "test",
            "--api-token",
            "token",
            "--project-name",
            "TestProj",
            "--scan-name",
            "TestScan",
            "--fail-on-pending",
        ]

        with patch.object(sys, "argv", args):
            return_code = main()

        assert (
            return_code != 0
        ), "evaluate-gates should fail when pending files found and --fail-on-pending is set"
        captured = capsys.readouterr()
        combined_output = captured.out + captured.err
        assert "FAILED" in combined_output

    def test_evaluate_gates_fail_on_policy_warnings(self, mock_workbench_api, capsys):
        """
        Test evaluate-gates command when policy warnings are found and --fail-on-policy is set.
        """
        mock_workbench_api.policy.get_policy_warnings.return_value = {"policy_warnings_total": 2}

        args = [
            "workbench-agent",
            "evaluate-gates",
            "--api-url",
            "http://dummy.com",
            "--api-user",
            "test",
            "--api-token",
            "token",
            "--project-name",
            "TestProj",
            "--scan-name",
            "TestScan",
            "--fail-on-policy",
        ]

        with patch.object(sys, "argv", args):
            return_code = main()

        assert (
            return_code != 0
        ), "evaluate-gates should fail when policy warnings found and --fail-on-policy is set"
        captured = capsys.readouterr()
        combined_output = captured.out + captured.err
        assert "FAILED" in combined_output

    def test_evaluate_gates_fail_on_vulnerabilities(self, mock_workbench_api, capsys):
        """
        Test evaluate-gates command when vulnerabilities are found and --fail-on-vuln-severity is set.
        """
        mock_workbench_api.vulnerability.list_scan_vulnerabilities.return_value = [
            {
                "id": "CVE-2021-1234",
                "severity": "critical",
                "description": "Critical vulnerability",
            },
            {
                "id": "CVE-2021-5678",
                "severity": "high",
                "description": "High severity vulnerability",
            },
        ]

        args = [
            "workbench-agent",
            "evaluate-gates",
            "--api-url",
            "http://dummy.com",
            "--api-user",
            "test",
            "--api-token",
            "token",
            "--project-name",
            "TestProj",
            "--scan-name",
            "TestScan",
            "--fail-on-vuln-severity",
            "high",
        ]

        with patch.object(sys, "argv", args):
            return_code = main()

        assert (
            return_code != 0
        ), "evaluate-gates should fail when vulnerabilities found and --fail-on-vuln-severity is set"
        captured = capsys.readouterr()
        combined_output = captured.out + captured.err
        assert "FAILED" in combined_output

    def test_evaluate_gates_with_pending_files(self, mock_workbench_api, capsys):
        """
        Test evaluate-gates command when pending files exist but --fail-on-pending is not set.
        """
        mock_workbench_api.identification.get_pending_files.return_value = {
            "file1.cpp": {"status": "pending", "path": "/src/file1.cpp"}
        }

        args = [
            "workbench-agent",
            "evaluate-gates",
            "--api-url",
            "http://dummy.com",
            "--api-user",
            "test",
            "--api-token",
            "token",
            "--project-name",
            "TestProj",
            "--scan-name",
            "TestScan",
        ]

        with patch.object(sys, "argv", args):
            return_code = main()

        assert (
            return_code == 0
        ), "evaluate-gates should pass when --fail-on-pending is not set, even with pending files"
        captured = capsys.readouterr()
        combined_output = captured.out + captured.err
        assert "EVALUATE-GATES" in combined_output

    def test_evaluate_gates_project_not_found(self, mock_workbench_api, capsys):
        """
        Test evaluate-gates command when project is not found (should fail).
        """
        mock_workbench_api.projects.list_projects.return_value = []

        args = [
            "workbench-agent",
            "evaluate-gates",
            "--api-url",
            "http://dummy.com",
            "--api-user",
            "test",
            "--api-token",
            "token",
            "--project-name",
            "NonExistentProj",
            "--scan-name",
            "TestScan",
        ]

        with patch.object(sys, "argv", args):
            return_code = main()

        assert return_code != 0, "evaluate-gates should fail when project is not found"
        captured = capsys.readouterr()
        combined_output = captured.out + captured.err
        assert any(term in combined_output.lower() for term in ["not found", "error", "project"])


def _gates_args(*extra):
    return [
        "workbench-agent",
        "evaluate-gates",
        "--api-url",
        "http://dummy.com",
        "--api-user",
        "test",
        "--api-token",
        "token",
        "--project-name",
        "TestProj",
        "--scan-name",
        "TestScan",
        *extra,
    ]


def _approval_rows():
    return [
        {"id": 1, "name": "liba", "version": "1.0", "approval_status": "approved"},
        {"id": 2, "name": "libb", "version": "2.0", "approval_status": "rejected"},
        {"id": 3, "name": "libc", "version": "3.0", "approval_status": "not_requested"},
    ]


class TestEvaluateGatesApprovalsIntegration:
    def _run(self, mock_workbench_api, *extra):
        mock_workbench_api.approvals.get_scan_approvals.return_value = ScanApprovals(
            components=_approval_rows()
        )
        with patch.object(sys, "argv", _gates_args(*extra)):
            return main()

    def test_informational_by_default_and_read_only(self, mock_workbench_api, capsys):
        assert self._run(mock_workbench_api) == 0
        mock_workbench_api.approvals.request_approvals.assert_not_called()
        project_code, scan_code = mock_workbench_api.approvals.get_scan_approvals.call_args.args
        assert project_code and scan_code and project_code != scan_code
        out = capsys.readouterr().out
        assert "Component approvals: ⚠️ found, not set to fail the job" in out
        assert "3 components: 1 rejected, 1 without an approval request, 1 approved." in out

    def test_fails_on_listed_status(self, mock_workbench_api, capsys):
        assert self._run(mock_workbench_api, "--fail-on-approval-status", "rejected") != 0
        out = capsys.readouterr().out
        assert "Component approvals: ❌ fails the job" in out
        assert " - libb 2.0 is rejected for use in this project." in out
        assert "Overall Gate Status: ❌ FAILED" in out

    def test_passes_when_status_absent(self, mock_workbench_api):
        assert self._run(mock_workbench_api, "--fail-on-approval-status", "pending") == 0

    def test_request_approvals_runs_before_read(self, mock_workbench_api):
        self._run(mock_workbench_api, "--request-approvals")
        names = [c[0] for c in mock_workbench_api.approvals.method_calls]
        assert names.index("request_approvals") < names.index("get_scan_approvals")
