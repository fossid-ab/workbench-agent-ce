# tests/integration/test_download_reports_integration.py

import sys
from unittest.mock import mock_open, patch

import pytest

from workbench_agent.main import main


class TestDownloadReportsIntegration:
    """Integration tests for the download-reports command"""

    def test_download_reports_success_spdx(self, mock_workbench_api, tmp_path, capsys):
        """
        Test download-reports command for SPDX report generation.
        """
        # Create a temporary directory for report downloads
        report_dir = tmp_path / "reports"
        report_dir.mkdir()

        # Mock report service methods
        mock_workbench_api.reports.generate_scan_report.return_value = 12345
        mock_workbench_api.reports.download_scan_report.return_value = b"Mock SPDX report content"
        mock_workbench_api.reports.save_report.return_value = str(report_dir / "report.rdf")

        # Mock file operations
        with (
            patch("os.makedirs", return_value=None),
            patch("builtins.open", new_callable=mock_open),
        ):

            args = [
                "workbench-agent",
                "download-reports",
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
                "--report-scope",
                "scan",
                "--report-type",
                "spdx",
                "--report-save-path",
                str(report_dir),
            ]

            with patch.object(sys, "argv", args):
                return_code = main()

            assert return_code == 0, "download-reports should succeed"

            captured = capsys.readouterr()
            combined_output = captured.out + captured.err
            assert "DOWNLOAD-REPORTS" in combined_output

    def test_download_reports_success_multiple_types(self, mock_workbench_api, tmp_path, capsys):
        """
        Test download-reports command for multiple report types.
        """
        # Create a temporary directory for report downloads
        report_dir = tmp_path / "reports"
        report_dir.mkdir()

        # Mock report service methods
        mock_workbench_api.reports.resolve_report_types.return_value = {
            "spdx",
            "cyclone_dx",
            "xlsx",
        }
        mock_workbench_api.reports.generate_scan_report.side_effect = [
            12345,
            12346,
            12347,
        ]
        mock_workbench_api.reports.download_scan_report.side_effect = [
            b"Mock SPDX report content",
            b"Mock CycloneDX report content",
            b"Mock XLSX report content",
        ]
        mock_workbench_api.reports.save_report.return_value = str(report_dir / "report.rdf")

        # Mock file operations
        with (
            patch("os.makedirs", return_value=None),
            patch("builtins.open", new_callable=mock_open),
        ):

            args = [
                "workbench-agent",
                "download-reports",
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
                "--report-scope",
                "scan",
                "--report-type",
                "spdx,cyclone_dx,xlsx",
                "--report-save-path",
                str(report_dir),
            ]

            with patch.object(sys, "argv", args):
                return_code = main()

            assert return_code == 0, "download-reports with multiple types should succeed"

            captured = capsys.readouterr()
            combined_output = captured.out + captured.err
            assert "DOWNLOAD-REPORTS" in combined_output

    def test_download_reports_project_scope(self, mock_workbench_api, tmp_path, capsys):
        """
        Test download-reports command with project scope.
        """
        # Create a temporary directory for report downloads
        report_dir = tmp_path / "reports"
        report_dir.mkdir()

        # Mock report service methods
        mock_workbench_api.reports.generate_project_report.return_value = 12345
        mock_workbench_api.reports.download_project_report.return_value = (
            b"Mock project SPDX report content"
        )
        mock_workbench_api.reports.save_report.return_value = str(report_dir / "report.rdf")

        # Mock file operations
        with (
            patch("os.makedirs", return_value=None),
            patch("builtins.open", new_callable=mock_open),
        ):

            args = [
                "workbench-agent",
                "download-reports",
                "--api-url",
                "http://dummy.com",
                "--api-user",
                "test",
                "--api-token",
                "token",
                "--project-name",
                "TestProj",
                "--report-scope",
                "project",
                "--report-type",
                "spdx",
                "--report-save-path",
                str(report_dir),
            ]

            with patch.object(sys, "argv", args):
                return_code = main()

            assert return_code == 0, "download-reports with project scope should succeed"

            captured = capsys.readouterr()
            combined_output = captured.out + captured.err
            assert "DOWNLOAD-REPORTS" in combined_output

    def test_download_reports_project_not_found(self, mock_workbench_api, tmp_path, capsys):
        """
        Test download-reports command when project is not found (should fail).
        """
        report_dir = tmp_path / "reports"
        report_dir.mkdir()

        mock_workbench_api.projects.list_projects.return_value = []

        args = [
            "workbench-agent",
            "download-reports",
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
            "--report-scope",
            "scan",
            "--report-type",
            "spdx",
            "--report-save-path",
            str(report_dir),
        ]

        with patch.object(sys, "argv", args):
            return_code = main()

        # Should fail due to project not found
        assert return_code != 0, "download-reports should fail when project is not found"
        captured = capsys.readouterr()
        combined_output = captured.out + captured.err
        assert any(term in combined_output.lower() for term in ["not found", "error", "project"])

    def test_download_reports_scan_not_found(self, mock_workbench_api, tmp_path, capsys):
        """
        Test download-reports command when scan is not found (should fail).
        """
        report_dir = tmp_path / "reports"
        report_dir.mkdir()

        # Mock scan lookup to return no rows for this project
        mock_workbench_api.projects.get_all_scans.return_value = []

        args = [
            "workbench-agent",
            "download-reports",
            "--api-url",
            "http://dummy.com",
            "--api-user",
            "test",
            "--api-token",
            "token",
            "--project-name",
            "TestProj",
            "--scan-name",
            "NonExistentScan",
            "--report-scope",
            "scan",
            "--report-type",
            "spdx",
            "--report-save-path",
            str(report_dir),
        ]

        with patch.object(sys, "argv", args):
            return_code = main()

        # Should fail due to scan not found
        assert return_code != 0, "download-reports should fail when scan is not found"
        captured = capsys.readouterr()
        combined_output = captured.out + captured.err
        assert any(term in combined_output.lower() for term in ["not found", "error", "scan"])

    def test_download_reports_invalid_directory(self, mock_workbench_api, tmp_path, capsys):
        """
        Test download-reports command with invalid save directory.
        """
        # Use a path that doesn't exist and can't be created
        invalid_path = "/root/nonexistent/path"

        # Mock os.makedirs to raise a PermissionError
        with patch("os.makedirs", side_effect=PermissionError("Permission denied")):
            args = [
                "workbench-agent",
                "download-reports",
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
                "--report-scope",
                "scan",
                "--report-type",
                "spdx",
                "--report-save-path",
                invalid_path,
            ]

            with patch.object(sys, "argv", args):
                return_code = main()

            # Should fail due to directory creation error
            assert return_code != 0, "download-reports should fail when directory cannot be created"
            captured = capsys.readouterr()
            combined_output = captured.out + captured.err
            assert any(
                term in combined_output.lower()
                for term in ["permission", "error", "directory", "path"]
            )


def _download_reports_argv(report_dir, *extra):
    return [
        "workbench-agent",
        "download-reports",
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
        "--report-scope",
        "scan",
        "--report-save-path",
        str(report_dir),
        *extra,
    ]


class TestDownloadReports263Options:
    """Workbench 2026.3.0 report options reach the report service."""

    def test_options_sent_only_with_their_report_type(self, mock_workbench_api, tmp_path):
        mock_workbench_api.reports.resolve_report_types.return_value = {
            "spdx",
            "cyclone_dx",
            "xlsx",
            "html",
        }
        argv = _download_reports_argv(
            tmp_path,
            "--report-type",
            "spdx,cyclone_dx,xlsx,html",
            "--spdx-omit-file-info",
            "--cyclonedx-version",
            "1.6",
            "--xlsx-include-dependency-details",
            "--xlsx-abbreviated",
            "--html-abbreviated",
        )
        with patch.object(sys, "argv", argv):
            assert main() == 0

        calls = mock_workbench_api.reports.run_and_download_report.call_args_list
        by_type = {call.args[1]: call.kwargs for call in calls}
        new_keys = {
            "include_file_info",
            "cdx_spec_version",
            "content_type",
            "based_on",
            "include_dep_det_info",
            "report_content_type",
        }

        def new_opts(kwargs):
            return {k: v for k, v in kwargs.items() if k in new_keys}

        assert new_opts(by_type["spdx"]) == {"include_file_info": False}
        assert new_opts(by_type["cyclone_dx"]) == {
            "cdx_spec_version": "1.6",
        }
        assert new_opts(by_type["xlsx"]) == {
            "include_dep_det_info": True,
            "report_content_type": "abbreviated",
        }
        assert new_opts(by_type["html"]) == {"report_content_type": "abbreviated"}

    def test_options_not_sent_by_default(self, mock_workbench_api, tmp_path):
        argv = _download_reports_argv(tmp_path, "--report-type", "spdx")
        with patch.object(sys, "argv", argv):
            assert main() == 0

        kwargs = mock_workbench_api.reports.run_and_download_report.call_args.kwargs
        for key in (
            "include_file_info",
            "cdx_spec_version",
            "content_type",
            "based_on",
            "include_dep_det_info",
            "report_content_type",
        ):
            assert key not in kwargs

    @pytest.mark.parametrize("flags,expected", [([], True), (["--omit-vex"], False)])
    def test_omit_vex(self, mock_workbench_api, tmp_path, flags, expected):
        argv = _download_reports_argv(tmp_path, "--report-type", "cyclone_dx", *flags)
        with patch.object(sys, "argv", argv):
            assert main() == 0
        kwargs = mock_workbench_api.reports.run_and_download_report.call_args.kwargs
        assert kwargs["include_vex"] is expected

    def test_nothing_left_to_download_succeeds(self, mock_workbench_api, tmp_path, capsys):
        """Only file-notices requested on 2026.3.0+: resolved set is empty."""
        mock_workbench_api.reports.resolve_report_types.return_value = set()
        argv = _download_reports_argv(tmp_path, "--report-type", "file-notices")
        with patch.object(sys, "argv", argv):
            assert main() == 0

        mock_workbench_api.reports.run_and_download_report.assert_not_called()
        assert "nothing to download" in capsys.readouterr().out
