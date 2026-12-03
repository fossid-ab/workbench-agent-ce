# tests/unit/api/services/test_report_service.py

from unittest.mock import MagicMock, mock_open, patch

import pytest
import requests

from workbench_agent.api.services.report_service import ReportService
from workbench_agent.api.utils.process_waiter import StatusResult
from workbench_agent.exceptions import FileSystemError, ValidationError


# --- Fixtures ---
@pytest.fixture
def mock_projects_client(mocker):
    """Create a mock ProjectsClient."""
    client = mocker.MagicMock()
    return client


@pytest.fixture
def mock_scans_client(mocker):
    """Create a mock ScansClient."""
    client = mocker.MagicMock()
    return client


@pytest.fixture
def mock_downloads_client(mocker):
    """Create a mock DownloadClient."""
    client = mocker.MagicMock()
    return client


@pytest.fixture
def mock_status_check(mocker):
    """Create a mock StatusCheckService."""
    return mocker.MagicMock()


@pytest.fixture
def report_service(
    mock_projects_client,
    mock_scans_client,
    mock_downloads_client,
    mock_status_check,
):
    """Create a ReportService instance for testing."""
    return ReportService(
        mock_projects_client,
        mock_scans_client,
        mock_downloads_client,
        status_check_service=mock_status_check,
        workbench_version="2025.1.0",
    )


# --- Tests for save_report (migrated from _save_report_content) ---
class TestSaveReport:
    """Test cases for the save_report method."""

    def test_save_text_response_success(self, report_service):
        """Test saving a text response successfully."""
        response = MagicMock(spec=requests.Response)
        response.content = b"Test content"
        response.headers = {"content-type": "text/plain"}
        response.encoding = "utf-8"

        with patch("builtins.open", mock_open()) as mock_file:
            with patch("os.makedirs"):
                result = report_service.save_report(
                    response, "output_dir", "test_scan", "file-notices", "scan"
                )
                mock_file.assert_called_once_with(
                    "output_dir/scan-test_scan-file-notices.txt",
                    "w",
                    encoding="utf-8",
                )
                mock_file().write.assert_called_once_with("Test content")
                assert result == "output_dir/scan-test_scan-file-notices.txt"

    def test_save_binary_response_success(self, report_service):
        """Test saving a binary response successfully."""
        response = MagicMock(spec=requests.Response)
        response.content = b"\x00\x01\x02\x03"
        response.headers = {"content-type": "application/octet-stream"}

        with patch("builtins.open", mock_open()) as mock_file:
            with patch("os.makedirs"):
                result = report_service.save_report(
                    response, "output_dir", "test_scan", "xlsx", "scan"
                )
                mock_file.assert_called_once_with("output_dir/scan-test_scan-xlsx.xlsx", "wb")
                mock_file().write.assert_called_once_with(b"\x00\x01\x02\x03")
                assert result == "output_dir/scan-test_scan-xlsx.xlsx"

    def test_save_dict_success(self, report_service):
        """Test saving a dictionary as JSON successfully."""
        content = {"key": "value", "number": 42}

        with patch("builtins.open", mock_open()) as mock_file:
            with patch("os.makedirs"):
                result = report_service.save_report(
                    content, "output_dir", "test_scan", "json", "scan"
                )
                mock_file.assert_called_once_with(
                    "output_dir/scan-test_scan-json.json",
                    "w",
                    encoding="utf-8",
                )
                assert result == "output_dir/scan-test_scan-json.json"

    def test_makedirs_error(self, report_service):
        """Test handling of directory creation errors."""
        response = MagicMock(spec=requests.Response)
        response.content = b"Test content"
        response.headers = {"content-type": "text/plain"}
        response.encoding = "utf-8"

        with patch("os.makedirs", side_effect=OSError("Cannot create directory")):
            with pytest.raises(FileSystemError, match="Could not create output directory"):
                report_service.save_report(
                    response, "output_dir", "test_scan", "file-notices", "scan"
                )

    def test_file_write_error(self, report_service):
        """Test handling of file write errors."""
        response = MagicMock(spec=requests.Response)
        response.content = b"Test content"
        response.headers = {"content-type": "text/plain"}
        response.encoding = "utf-8"

        with patch("builtins.open", mock_open()) as mock_file:
            with patch("os.makedirs"):
                mock_file().write.side_effect = IOError("File write error")
                with pytest.raises(FileSystemError, match="Failed to write report to"):
                    report_service.save_report(
                        response,
                        "output_dir",
                        "test_scan",
                        "file-notices",
                        "scan",
                    )

    def test_save_json_response_success(self, report_service):
        """Test saving a JSON response successfully."""
        response = MagicMock(spec=requests.Response)
        response.content = b'{"key": "value"}'
        response.headers = {"content-type": "application/json"}
        response.encoding = "utf-8"

        with patch("builtins.open", mock_open()) as mock_file:
            with patch("os.makedirs"):
                result = report_service.save_report(
                    response,
                    "output_dir",
                    "test_project",
                    "cyclone_dx",
                    "project",
                )
                mock_file.assert_called_once_with(
                    "output_dir/project-test_project-cyclone_dx.json",
                    "w",
                    encoding="utf-8",
                )
                mock_file().write.assert_called_once_with('{"key": "value"}')
                assert result == "output_dir/project-test_project-cyclone_dx.json"

    def test_save_list_success(self, report_service):
        """Test saving a list as JSON successfully."""
        content = ["item1", "item2", {"nested": "object"}]

        with patch("builtins.open", mock_open()) as mock_file:
            with patch("os.makedirs"):
                result = report_service.save_report(
                    content,
                    "output_dir",
                    "test_project",
                    "results",
                    "project",
                )
                mock_file.assert_called_once_with(
                    "output_dir/project-test_project-results.json",
                    "w",
                    encoding="utf-8",
                )
                assert result == "output_dir/project-test_project-results.json"

    def test_save_string_success(self, report_service):
        """Test saving a string successfully."""
        content = "This is a test string content"

        with patch("builtins.open", mock_open()) as mock_file:
            with patch("os.makedirs"):
                result = report_service.save_report(
                    content, "output_dir", "test_scan", "file-notices", "scan"
                )
                mock_file.assert_called_once_with(
                    "output_dir/scan-test_scan-file-notices.txt",
                    "w",
                    encoding="utf-8",
                )
                mock_file().write.assert_called_once_with(content)
                assert result == "output_dir/scan-test_scan-file-notices.txt"

    def test_save_bytes_success(self, report_service):
        """Test saving bytes successfully."""
        content = b"Binary data content"

        with patch("builtins.open", mock_open()) as mock_file:
            with patch("os.makedirs"):
                result = report_service.save_report(
                    content,
                    "output_dir",
                    "test_project",
                    "binary",
                    "project",
                )
                mock_file.assert_called_once_with(
                    "output_dir/project-test_project-binary.bin", "wb"
                )
                mock_file().write.assert_called_once_with(content)
                assert result == "output_dir/project-test_project-binary.bin"

    def test_response_content_read_error(self, report_service):
        """Test handling of response content read errors."""
        response = MagicMock(spec=requests.Response)
        response.headers = {"content-type": "text/plain"}
        response.encoding = "utf-8"

        # Use property descriptor to make content property raise exception
        def _content_prop():
            raise Exception("Content read error")

        type(response).content = property(lambda self: _content_prop())

        with pytest.raises(
            FileSystemError,
            match="Failed to read content from response object",
        ):
            report_service.save_report(response, "output_dir", "test_scan", "file-notices", "scan")

    def test_json_serialization_error(self, report_service):
        """Test handling of JSON serialization errors."""
        # Create a dict with non-serializable content
        content = {"function": lambda x: x}  # Functions are not JSON serializable

        with pytest.raises(
            ValidationError,
            match="Failed to serialize provided dictionary/list to JSON",
        ):
            report_service.save_report(content, "output_dir", "test_scan", "json", "scan")

    def test_filename_sanitization(self, report_service):
        """Test filename sanitization with special characters."""
        response = MagicMock(spec=requests.Response)
        response.content = b"Test content"
        response.headers = {"content-type": "text/plain"}
        response.encoding = "utf-8"

        with patch("builtins.open", mock_open()) as mock_file:
            with patch("os.makedirs"):
                result = report_service.save_report(
                    response,
                    "output_dir",
                    "test/scan:name*",
                    "file-notices",
                    "scan",
                )
                # Check that filename was sanitized
                mock_file.assert_called_once_with(
                    "output_dir/scan-test_scan_name_-file-notices.txt",
                    "w",
                    encoding="utf-8",
                )
                assert result == "output_dir/scan-test_scan_name_-file-notices.txt"

    @pytest.mark.parametrize(
        "report_type,expected_ext",
        [
            ("xlsx", "xlsx"),
            ("spdx", "rdf"),
            ("spdx_lite", "xlsx"),
            ("cyclone_dx", "json"),
            ("html", "html"),
            ("dynamic_top_matched_components", "html"),
            ("string_match", "xlsx"),
            ("file-notices", "txt"),
            ("aggregated-notices", "xlsx"),
            ("unknown_type", "txt"),  # Default case
        ],
    )
    def test_various_report_types(self, report_service, report_type, expected_ext):
        """Test filename extensions for various report types."""
        response = MagicMock(spec=requests.Response)
        response.content = b"Test content"
        response.headers = {"content-type": "application/octet-stream"}

        with patch("builtins.open", mock_open()) as mock_file:
            with patch("os.makedirs"):
                result = report_service.save_report(
                    response,
                    "output_dir",
                    "test_scan",
                    report_type,
                    "scan",
                )
                expected_filename = f"output_dir/scan-test_scan-{report_type}.{expected_ext}"
                mock_file.assert_called_once_with(expected_filename, "wb")
                assert result == expected_filename

    def test_validation_error_no_output_dir(self, report_service):
        """Test validation error when output directory is not specified."""
        response = MagicMock(spec=requests.Response)

        with pytest.raises(ValidationError, match="Output directory is not specified"):
            report_service.save_report(response, "", "test_scan", "file-notices", "scan")

    def test_validation_error_no_name_component(self, report_service):
        """Test validation error when name component is not specified."""
        response = MagicMock(spec=requests.Response)

        with pytest.raises(ValidationError, match="Name component.*is not specified"):
            report_service.save_report(response, "output_dir", "", "file-notices", "scan")

    def test_validation_error_no_report_type(self, report_service):
        """Test validation error when report type is not specified."""
        response = MagicMock(spec=requests.Response)

        with pytest.raises(ValidationError, match="Report type is not specified"):
            report_service.save_report(response, "output_dir", "test_scan", "", "scan")

    def test_unsupported_content_type(self, report_service):
        """Test validation error for unsupported content types."""
        unsupported_content = 12345  # Integer is not supported

        with pytest.raises(ValidationError, match="Unsupported content type for saving"):
            report_service.save_report(
                unsupported_content,
                "output_dir",
                "test_scan",
                "file-notices",
                "scan",
            )

    def test_response_decode_fallback(self, report_service):
        """Test handling of response decode errors with fallback to binary."""
        response = MagicMock(spec=requests.Response)
        response.content = b"Test content with \xff invalid utf-8"
        response.headers = {"content-type": "text/plain"}
        response.encoding = "utf-8"

        # The actual implementation uses errors='replace' which doesn't raise an exception
        # But we can test with invalid binary that would trigger the fallback warning
        with patch("builtins.open", mock_open()) as mock_file:
            with patch("os.makedirs"):
                result = report_service.save_report(
                    response, "output_dir", "test_scan", "file-notices", "scan"
                )
                # Due to errors='replace', it should still be text mode
                mock_file.assert_called_once_with(
                    "output_dir/scan-test_scan-file-notices.txt",
                    "w",
                    encoding="utf-8",
                )
                assert result == "output_dir/scan-test_scan-file-notices.txt"


# --- Tests for build_project_report_payload ---
class TestBuildProjectReportPayload:
    """Test cases for build_project_report_payload method."""

    def test_build_project_report_payload_success(self, report_service):
        """Test building project report payload successfully."""
        result = report_service.build_project_report_payload(
            project_code="TEST_PROJECT",
            report_type="xlsx",
            selection_type="all",
            include_vex=False,
        )

        expected = {
            "project_code": "TEST_PROJECT",
            "report_type": "xlsx",
            "async": "1",
            "include_vex": False,
            "selection_type": "all",
        }
        assert result == expected

    def test_build_project_report_payload_invalid_type(self, report_service):
        """Test validation error for invalid project report type."""
        with pytest.raises(
            ValidationError,
            match="Report type 'html' is not supported for project reports",
        ):
            report_service.build_project_report_payload(
                project_code="TEST_PROJECT", report_type="html"
            )

    def test_build_project_report_payload_with_all_options(self, report_service):
        """Test building project report payload with all optional parameters."""
        # Use xlsx which supports all parameters
        result = report_service.build_project_report_payload(
            project_code="TEST_PROJECT",
            report_type="xlsx",
            selection_type="custom",
            selection_view="licenses",
            include_vex=True,
            include_dep_det_info=True,
            report_content_type="abbreviated",
        )

        expected = {
            "project_code": "TEST_PROJECT",
            "report_type": "xlsx",
            "async": "1",
            "selection_type": "custom",
            "selection_view": "licenses",
            "include_vex": True,
            "include_dep_det_info": True,
            "report_content_type": "abbreviated",
        }
        assert result == expected

    def test_build_project_report_payload_minimal(self, report_service):
        """Test building project report payload with minimal parameters."""
        result = report_service.build_project_report_payload(
            project_code="TEST_PROJECT", report_type="spdx"
        )

        expected = {
            "project_code": "TEST_PROJECT",
            "report_type": "spdx",
            "async": "1",
        }
        assert result == expected


# --- Tests for build_scan_report_payload ---
class TestBuildScanReportPayload:
    """Test cases for build_scan_report_payload method."""

    def test_build_scan_report_payload_with_all_options(self, report_service):
        """Test building scan report payload with all optional parameters."""
        # Use xlsx which supports most parameters
        result = report_service.build_scan_report_payload(
            scan_code="TEST_SCAN",
            report_type="xlsx",
            selection_type="vulnerabilities",
            selection_view="detailed",
            include_vex=False,
            include_dep_det_info=True,
            report_content_type="abbreviated",
        )

        expected = {
            "scan_code": "TEST_SCAN",
            "report_type": "xlsx",
            "async": "1",
            "selection_type": "vulnerabilities",
            "selection_view": "detailed",
            "include_vex": False,
            "include_dep_det_info": True,
            # Scan reports read the content type from ``type``.
            "type": "abbreviated",
        }
        assert result == expected

    @pytest.mark.parametrize(
        "report_type,expected_async",
        [
            ("xlsx", "1"),
            ("spdx", "1"),
            ("spdx_lite", "1"),
            ("cyclone_dx", "1"),
            ("html", "0"),
            ("dynamic_top_matched_components", "0"),
            ("string_match", "0"),
        ],
    )
    def test_scan_report_async_types(self, report_service, report_type, expected_async):
        """Test async/sync behavior for different scan report types."""
        result = report_service.build_scan_report_payload(
            scan_code="TEST_SCAN", report_type=report_type
        )

        assert result["async"] == expected_async
        assert result["scan_code"] == "TEST_SCAN"
        assert result["report_type"] == report_type

    def test_build_scan_report_payload_async(self, report_service):
        """Test building scan report payload for async report types."""
        # Use html which supports disclaimer
        result = report_service.build_scan_report_payload(
            scan_code="TEST_SCAN",
            report_type="html",
            selection_type="all",
            disclaimer="Test disclaimer",
        )

        expected = {
            "scan_code": "TEST_SCAN",
            "report_type": "html",
            "async": "0",  # html is sync by default
            "include_vex": True,  # html supports vex
            "selection_type": "all",
            "disclaimer": "Test disclaimer",
        }
        assert result == expected

    def test_build_scan_report_payload_sync(self, report_service):
        """Test building scan report payload for sync report types."""
        result = report_service.build_scan_report_payload(
            scan_code="TEST_SCAN", report_type="html"  # HTML is sync
        )

        expected = {
            "scan_code": "TEST_SCAN",
            "report_type": "html",
            "async": "0",  # html is sync
            "include_vex": True,  # html supports vex
        }
        assert result == expected


# --- Tests for download_project_report and download_scan_report ---
class TestDownloadReports:
    """Test cases for download_project_report and download_scan_report methods."""

    def test_download_project_report_success(self, report_service, mock_downloads_client):
        """Test successful project report download."""
        mock_response = MagicMock(spec=requests.Response)
        mock_response.status_code = 200
        mock_response.headers = {
            "content-type": "application/pdf",
            "content-disposition": "attachment; filename=report.pdf",
        }
        mock_downloads_client.download_report.return_value = {"_raw_response": mock_response}

        result = report_service.download_project_report(12345)

        # Verify download_report was called with correct entity
        mock_downloads_client.download_report.assert_called_once_with("projects", 12345)

        # The method returns the result from downloads client
        assert result == {"_raw_response": mock_response}

    def test_download_scan_report_success(self, report_service, mock_downloads_client):
        """Test successful scan report download."""
        mock_response = MagicMock(spec=requests.Response)
        mock_response.status_code = 200
        mock_response.headers = {
            "content-type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "content-disposition": 'attachment; filename="scan_report.xlsx"',
        }
        mock_downloads_client.download_report.return_value = {"_raw_response": mock_response}

        result = report_service.download_scan_report(54321)

        # Verify download_report was called with correct entity
        mock_downloads_client.download_report.assert_called_once_with("scans", 54321)

        # The method returns the result from downloads client
        assert result == {"_raw_response": mock_response}

    def test_download_project_report_api_error(self, report_service, mock_downloads_client):
        """Test download when API returns error."""
        from workbench_agent.api.exceptions import ApiError

        mock_downloads_client.download_report.side_effect = ApiError("Report not found")

        with pytest.raises(ApiError, match="Report not found"):
            report_service.download_project_report(12345)

    def test_download_scan_report_api_error(self, report_service, mock_downloads_client):
        """Test download when API returns error."""
        from workbench_agent.api.exceptions import ApiError

        mock_downloads_client.download_report.side_effect = ApiError("Report not found")

        with pytest.raises(ApiError, match="Report not found"):
            report_service.download_scan_report(54321)

    def test_download_project_report_network_error(self, report_service, mock_downloads_client):
        """Test download when network request fails."""
        from workbench_agent.api.exceptions import NetworkError

        mock_downloads_client.download_report.side_effect = NetworkError("Connection failed")

        with pytest.raises(NetworkError, match="Connection failed"):
            report_service.download_project_report(12345)

    def test_download_scan_report_network_error(self, report_service, mock_downloads_client):
        """Test download when network request fails."""
        from workbench_agent.api.exceptions import NetworkError

        mock_downloads_client.download_report.side_effect = NetworkError("Connection failed")

        with pytest.raises(NetworkError, match="Connection failed"):
            report_service.download_scan_report(54321)

    def test_download_project_report_with_content_disposition(
        self, report_service, mock_downloads_client
    ):
        """Test download with proper content-disposition header."""
        mock_response = MagicMock(spec=requests.Response)
        mock_response.status_code = 200
        mock_response.headers = {
            "content-type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "content-disposition": 'attachment; filename="project_report.xlsx"',
        }
        mock_downloads_client.download_report.return_value = {"_raw_response": mock_response}

        result = report_service.download_project_report(54321)

        assert result == {"_raw_response": mock_response}
        mock_downloads_client.download_report.assert_called_once_with("projects", 54321)

    def test_download_scan_report_without_content_disposition_but_binary_type(
        self, report_service, mock_downloads_client
    ):
        """Test download with binary content type but no content-disposition."""
        mock_response = MagicMock(spec=requests.Response)
        mock_response.status_code = 200
        mock_response.headers = {"content-type": "application/octet-stream"}
        mock_downloads_client.download_report.return_value = {"_raw_response": mock_response}

        result = report_service.download_scan_report(12345)

        assert result == {"_raw_response": mock_response}
        mock_downloads_client.download_report.assert_called_once_with("scans", 12345)


# --- Tests for check_project_report_status ---
class TestCheckProjectReportStatus:
    """Test cases for check_project_report_status method."""

    def test_check_project_report_status_success(self, report_service, mock_status_check):
        """Test successful project report status check."""
        mock_raw = {"progress_state": "FINISHED", "progress": 100}
        mock_status_check.check_project_report_status.return_value = StatusResult(
            status="FINISHED", raw_data=mock_raw
        )

        result = report_service.check_project_report_status(12345, "MyProject")

        mock_status_check.check_project_report_status.assert_called_once_with(
            12345,
            "MyProject",
            wait=False,
            wait_retry_count=360,
            wait_retry_interval=10,
        )

        assert result.status == "FINISHED"
        assert result.raw_data == mock_raw

    def test_check_project_report_status_in_progress(self, report_service, mock_status_check):
        """Test checking status when report generation is in progress."""
        mock_raw = {"progress_state": "IN_PROGRESS", "progress": 50}
        mock_status_check.check_project_report_status.return_value = StatusResult(
            status="RUNNING", raw_data=mock_raw
        )

        result = report_service.check_project_report_status(12345, "MyProject")

        assert result.raw_data["progress_state"] == "IN_PROGRESS"
        assert result.raw_data["progress"] == 50

    def test_check_project_report_status_api_error(self, report_service, mock_status_check):
        """Test status check when API returns error."""
        from workbench_agent.api.exceptions import ApiError

        mock_status_check.check_project_report_status.side_effect = ApiError("Process not found")

        with pytest.raises(ApiError, match="Process not found"):
            report_service.check_project_report_status(12345, "MyProject")


# --- Tests for parameter validation ---
class TestReportParameterValidation:
    """Test cases for report parameter validation based on capabilities."""

    def test_xlsx_supports_all_parameters(self, report_service):
        """Test that Excel reports support all parameters."""
        # Should not raise warnings
        payload = report_service.build_scan_report_payload(
            scan_code="scan123",
            report_type="xlsx",
            selection_type="include_foss",
            selection_view="all",
            include_vex=True,
            include_dep_det_info=True,
        )

        # Verify all parameters are included
        assert payload["selection_type"] == "include_foss"
        assert payload["selection_view"] == "all"
        assert payload["include_vex"] is True
        assert payload["include_dep_det_info"] is True

    def test_cyclonedx_only_supports_vex(self, report_service):
        """Test that CycloneDX only supports VEX parameter."""
        payload = report_service.build_scan_report_payload(
            scan_code="scan123",
            report_type="cyclone_dx",
            selection_type="include_foss",  # Should be ignored
            selection_view="all",  # Should be ignored
            include_vex=True,
            include_dep_det_info=True,  # Should be ignored
        )

        # Only include_vex should be in payload
        assert "selection_type" not in payload
        assert "selection_view" not in payload
        assert payload["include_vex"] is True
        assert "include_dep_det_info" not in payload

    def test_spdx_supports_selection_only(self, report_service):
        """Test that SPDX supports only selection parameters."""
        payload = report_service.build_scan_report_payload(
            scan_code="scan123",
            report_type="spdx",
            selection_type="include_foss",
            selection_view="all",
            include_vex=True,  # Should be ignored
            include_dep_det_info=True,  # Should be ignored
        )

        assert payload["selection_type"] == "include_foss"
        assert payload["selection_view"] == "all"
        assert "include_vex" not in payload
        assert "include_dep_det_info" not in payload

    def test_html_supports_disclaimer(self, report_service):
        """Test that HTML reports support disclaimer."""
        payload = report_service.build_scan_report_payload(
            scan_code="scan123",
            report_type="html",
            disclaimer="Custom disclaimer text",
            selection_type="include_foss",
            selection_view="all",
        )

        assert payload["disclaimer"] == "Custom disclaimer text"
        assert payload["selection_type"] == "include_foss"
        assert payload["selection_view"] == "all"

    def test_dynamic_top_matched_components_no_options(self, report_service):
        """Test that dynamic_top_matched_components has no optional parameters."""
        payload = report_service.build_scan_report_payload(
            scan_code="scan123",
            report_type="dynamic_top_matched_components",
            selection_type="include_foss",  # Should be ignored
            selection_view="all",  # Should be ignored
            include_vex=True,  # Should be ignored
        )

        # No optional parameters should be in payload
        assert "selection_type" not in payload
        assert "selection_view" not in payload
        assert "include_vex" not in payload

    def test_string_match_only_supports_selection_view(self, report_service):
        """Test that string_match only supports selection_view."""
        payload = report_service.build_scan_report_payload(
            scan_code="scan123",
            report_type="string_match",
            selection_type="include_foss",  # Should be ignored
            selection_view="all",
        )

        assert "selection_type" not in payload
        assert payload["selection_view"] == "all"

    def test_project_excel_report_content_type(self, report_service):
        """Test that project Excel reports support report_content_type."""
        payload = report_service.build_project_report_payload(
            project_code="proj123",
            report_type="xlsx",
            report_content_type="abbreviated",
        )

        assert payload["report_content_type"] == "abbreviated"

    def test_scan_excel_report_content_type(self, report_service):
        """Scan Excel reports send the content type as ``type``."""
        payload = report_service.build_scan_report_payload(
            scan_code="scan123",
            report_type="xlsx",
            report_content_type="abbreviated",
        )

        assert payload["type"] == "abbreviated"
        assert "report_content_type" not in payload

    def test_scan_html_report_content_type(self, report_service):
        """Scan HTML reports send the content type as ``type``."""
        payload = report_service.build_scan_report_payload(
            scan_code="scan123",
            report_type="html",
            report_content_type="abbreviated",
        )

        assert payload["type"] == "abbreviated"
        assert "report_content_type" not in payload


class TestReportVersionGating:
    """Version-aware report types and payload fields."""

    def test_aggregated_notices_requires_newer_workbench(self):
        """Explicit aggregated-notices on older server raises."""
        from unittest.mock import MagicMock

        svc = ReportService(
            MagicMock(),
            MagicMock(),
            MagicMock(),
            status_check_service=MagicMock(),
            workbench_version="2024.3.2",
        )
        with pytest.raises(ValidationError, match="aggregated-notices"):
            svc.validate_report_type("aggregated-notices", "scan")

    def test_include_dep_det_info_omitted_below_25_1(self):
        """include_dep_det_info stripped from payload when server < 25.1."""
        from unittest.mock import MagicMock

        svc = ReportService(
            MagicMock(),
            MagicMock(),
            MagicMock(),
            status_check_service=MagicMock(),
            workbench_version="2024.3.2",
        )
        payload = svc.build_scan_report_payload(
            scan_code="s1",
            report_type="xlsx",
            include_dep_det_info=True,
        )
        assert "include_dep_det_info" not in payload

    def test_notice_generate_rejects_generate_scan_report(self, report_service):
        """Notice report types must not use generate_scan_report."""
        with pytest.raises(ValidationError, match="notice extract"):
            report_service.generate_scan_report("s1", "file-notices")

    def test_check_notice_extract_dispatches(self, report_service, mock_status_check):
        """check_notice_extract_status routes to the correct status method."""
        mock_status_check.check_notice_extract_file_status.return_value = StatusResult(
            status="FINISHED", raw_data={}
        )
        report_service.check_notice_extract_status("s1", "NOTICE_EXTRACT_FILE", wait=False)
        mock_status_check.check_notice_extract_file_status.assert_called_once()


class TestResolveReportTypes:
    """Tests for resolve_report_types (ALL vs explicit)."""

    def test_all_excludes_types_below_min_version(self):
        """ALL drops report types not supported by connected version."""
        from unittest.mock import MagicMock

        svc = ReportService(
            MagicMock(),
            MagicMock(),
            MagicMock(),
            status_check_service=MagicMock(),
            workbench_version="2024.1.0",
        )
        result = svc.resolve_report_types("scan", "ALL", server_version="2024.1.0")
        assert "aggregated-notices" not in result
        assert "html" in result

    def test_explicit_comma_separated(self, report_service):
        result = report_service.resolve_report_types("scan", " html , xlsx ")
        assert result == {"html", "xlsx"}

    def test_invalid_scope_raises(self, report_service):
        with pytest.raises(ValidationError, match="Invalid report scope"):
            report_service.resolve_report_types("invalid", "ALL")


class TestRunAndDownloadReport:
    """SDK convenience: generate, wait when needed, download, save."""

    def test_sync_scan_skips_status_poll(
        self, report_service, mock_scans_client, mock_status_check
    ):
        mock_resp = MagicMock(spec=requests.Response)
        mock_scans_client.generate_report.return_value = mock_resp
        with patch.object(report_service, "save_report", return_value="/out/p") as save:
            path = report_service.run_and_download_report(
                "scan",
                "html",
                "/out",
                "MyScan",
                scan_code="s1",
                wait_retry_count=1,
                wait_retry_interval=1,
            )
        assert path == "/out/p"
        save.assert_called_once()
        mock_scans_client.generate_report.assert_called_once()
        mock_status_check.check_scan_report_status.assert_not_called()

    def test_async_scan_polls_and_downloads(
        self,
        report_service,
        mock_scans_client,
        mock_downloads_client,
        mock_status_check,
    ):
        mock_scans_client.generate_report.return_value = 99
        dl = MagicMock(spec=requests.Response)
        mock_downloads_client.download_report.return_value = dl
        with patch.object(report_service, "save_report", return_value="/saved/here"):
            path = report_service.run_and_download_report(
                "scan",
                "xlsx",
                "/out",
                "S",
                scan_code="sc",
            )
        assert path == "/saved/here"
        mock_status_check.check_scan_report_status.assert_called_once()
        mock_downloads_client.download_report.assert_called_once_with("scans", 99)

    def test_notice_extract_requires_status_check(self):
        from unittest.mock import MagicMock

        svc = ReportService(
            MagicMock(),
            MagicMock(),
            MagicMock(),
            status_check_service=None,
            workbench_version="2025.1.0",
        )
        with pytest.raises(RuntimeError, match="status_check_service"):
            svc.run_and_download_report(
                "scan",
                "file-notices",
                "/o",
                "n",
                scan_code="s",
            )

    def test_notice_extract_happy_path(self, report_service, mock_scans_client, mock_status_check):
        mock_scans_client.notice_extract_run.return_value = True
        mock_status_check.check_notice_extract_file_status.return_value = StatusResult(
            status="FINISHED", raw_data={}
        )
        resp = MagicMock(spec=requests.Response)
        mock_scans_client.notice_extract_download.return_value = resp
        with patch.object(report_service, "save_report", return_value="/o/f.txt"):
            path = report_service.run_and_download_report(
                "scan",
                "file-notices",
                "/o",
                "scanA",
                scan_code="s1",
            )
        assert path == "/o/f.txt"
        mock_scans_client.notice_extract_run.assert_called_once()
        mock_scans_client.notice_extract_download.assert_called_once()


# --- Workbench 2026.3.0 report changes ---
def _svc(version: str) -> ReportService:
    return ReportService(
        MagicMock(),
        MagicMock(),
        MagicMock(),
        status_check_service=MagicMock(),
        workbench_version=version,
    )


class TestFileNoticesRemovedIn263:
    """file-notices is not available from Workbench 2026.3.0."""

    @pytest.mark.parametrize("version", ["2026.3.0", "2026.3.1", "2027.1.0"])
    def test_all_skips_file_notices(self, version):
        result = _svc(version).resolve_report_types("scan", "ALL")
        assert "file-notices" not in result
        assert {"component-notices", "aggregated-notices", "html"} <= result

    def test_all_keeps_file_notices_before_263(self):
        result = _svc("2026.2.1").resolve_report_types("scan", "ALL")
        assert "file-notices" in result

    def test_all_keeps_file_notices_when_version_unknown(self):
        result = _svc("").resolve_report_types("scan", "ALL")
        assert "file-notices" in result

    def test_explicit_file_notices_is_dropped_not_raised(self, caplog):
        with caplog.at_level("WARNING"):
            result = _svc("2026.3.0").resolve_report_types("scan", "file-notices,html")
        assert result == {"html"}
        assert "file-notices" in caplog.text

    def test_explicit_only_file_notices_returns_empty(self):
        assert _svc("2026.3.0").resolve_report_types("scan", "file-notices") == set()

    def test_explicit_file_notices_before_263(self):
        result = _svc("2026.2.1").resolve_report_types("scan", "file-notices")
        assert result == {"file-notices"}

    def test_validate_raises_on_263(self):
        with pytest.raises(ValidationError, match="file-notices"):
            _svc("2026.3.0").validate_report_type("file-notices", "scan")

    def test_run_and_download_raises_without_calling_api(self):
        svc = _svc("2026.3.0")
        with pytest.raises(ValidationError, match="file-notices"):
            svc.run_and_download_report("scan", "file-notices", "/o", "n", scan_code="s")
        svc._scans.notice_extract_run.assert_not_called()


class TestSpdxIncludeFileInfo:
    """include_file_info (SPDX only, Workbench 2026.3.0+)."""

    @pytest.mark.parametrize("scope", ["scan", "project"])
    def test_opt_out_sent_on_263(self, scope):
        svc = _svc("2026.3.0")
        build = (
            svc.build_scan_report_payload if scope == "scan" else svc.build_project_report_payload
        )
        payload = build("c1", "spdx", include_file_info=False)
        assert payload["include_file_info"] is False

    def test_default_not_sent(self):
        payload = _svc("2026.3.0").build_scan_report_payload("s1", "spdx")
        assert "include_file_info" not in payload

    def test_opt_out_refused_before_263(self):
        """2026.2 ignores the field and would still write file-level data."""
        with pytest.raises(ValidationError, match="2026.3.0"):
            _svc("2026.2.1").build_scan_report_payload("s1", "spdx", include_file_info=False)

    def test_default_allowed_before_263(self):
        payload = _svc("2026.2.1").build_scan_report_payload("s1", "spdx")
        assert "include_file_info" not in payload

    @pytest.mark.parametrize("report_type", ["spdx_lite", "xlsx", "cyclone_dx"])
    def test_ignored_for_other_types(self, report_type):
        payload = _svc("2026.3.0").build_scan_report_payload(
            "s1", report_type, include_file_info=False
        )
        assert "include_file_info" not in payload

    def test_passed_through_run_and_download(self):
        svc = _svc("2026.3.0")
        svc._scans.generate_report.return_value = 7
        with (
            patch.object(svc, "check_scan_report_status"),
            patch.object(svc, "download_scan_report"),
            patch.object(svc, "save_report", return_value="/o/f"),
        ):
            svc.run_and_download_report(
                "scan", "spdx", "/o", "n", scan_code="s", include_file_info=False
            )
        payload = svc._scans.generate_report.call_args[0][0]
        assert payload["include_file_info"] is False


class TestCycloneDxSpecVersion:
    """cdx_spec_version (CycloneDX only, Workbench 2026.3.0+)."""

    @pytest.mark.parametrize("scope", ["scan", "project"])
    @pytest.mark.parametrize("cdx", ["1.5", "1.6", "1.7"])
    def test_sent_on_263(self, scope, cdx):
        svc = _svc("2026.3.0")
        build = (
            svc.build_scan_report_payload if scope == "scan" else svc.build_project_report_payload
        )
        payload = build("c1", "cyclone_dx", cdx_spec_version=cdx)
        assert payload["cdx_spec_version"] == cdx

    def test_default_not_sent(self):
        payload = _svc("2026.3.0").build_scan_report_payload("s1", "cyclone_dx")
        assert "cdx_spec_version" not in payload

    @pytest.mark.parametrize("cdx", ["1.6", "1.7"])
    def test_newer_version_refused_before_263(self, cdx):
        with pytest.raises(ValidationError, match="2026.3.0"):
            _svc("2026.2.1").build_scan_report_payload("s1", "cyclone_dx", cdx_spec_version=cdx)

    def test_1_5_allowed_before_263_without_sending(self):
        """Older servers always produce 1.5, so asking for it is fine."""
        payload = _svc("2026.2.1").build_scan_report_payload(
            "s1", "cyclone_dx", cdx_spec_version="1.5"
        )
        assert "cdx_spec_version" not in payload

    def test_ignored_for_other_types(self):
        payload = _svc("2026.3.0").build_scan_report_payload("s1", "spdx", cdx_spec_version="1.7")
        assert "cdx_spec_version" not in payload

    def test_invalid_version_raises(self):
        with pytest.raises(ValidationError, match="CycloneDX version"):
            _svc("2026.3.0").build_scan_report_payload("s1", "cyclone_dx", cdx_spec_version="1.4")


class TestReportContentType:
    """report_content_type: ``type`` for scan, ``report_content_type`` for project."""

    @pytest.mark.parametrize("report_type", ["xlsx", "html"])
    def test_scan_sends_type(self, report_type):
        payload = _svc("2026.3.0").build_scan_report_payload(
            "s1", report_type, report_content_type="abbreviated"
        )
        assert payload["type"] == "abbreviated"
        assert "report_content_type" not in payload

    def test_project_sends_report_content_type(self):
        payload = _svc("2026.3.0").build_project_report_payload(
            "p1", "xlsx", report_content_type="abbreviated"
        )
        assert payload["report_content_type"] == "abbreviated"
        assert "type" not in payload

    def test_not_sent_by_default(self):
        payload = _svc("2026.3.0").build_scan_report_payload("s1", "xlsx")
        assert "type" not in payload
        assert "report_content_type" not in payload

    def test_ignored_for_unsupported_type(self):
        payload = _svc("2026.3.0").build_scan_report_payload(
            "s1", "spdx", report_content_type="abbreviated"
        )
        assert "type" not in payload
        assert "report_content_type" not in payload

    def test_invalid_value_raises(self):
        with pytest.raises(ValidationError, match="content type"):
            _svc("2026.3.0").build_scan_report_payload("s1", "xlsx", report_content_type="short")


class TestCycloneDxContentOptions:
    """CycloneDX content_type (JSON/XML)."""

    @pytest.mark.parametrize("scope", ["scan", "project"])
    def test_sent_when_set(self, scope):
        svc = _svc("2026.2.1")
        build = (
            svc.build_scan_report_payload if scope == "scan" else svc.build_project_report_payload
        )
        payload = build("c1", "cyclone_dx", content_type="xml")
        assert payload["content_type"] == "XML"
        assert "based_on" not in payload

    def test_not_sent_by_default(self):
        payload = _svc("2026.3.0").build_scan_report_payload("s1", "cyclone_dx")
        assert "content_type" not in payload
        assert "based_on" not in payload

    def test_ignored_for_other_types(self):
        payload = _svc("2026.3.0").build_scan_report_payload("s1", "xlsx", content_type="XML")
        assert "content_type" not in payload

    def test_invalid_format_raises(self):
        with pytest.raises(ValidationError, match="format"):
            _svc("2026.3.0").build_scan_report_payload("s1", "cyclone_dx", content_type="yaml")

    def test_based_on_not_accepted(self):
        """CycloneDX reports are components-only; based_on is not exposed."""
        with pytest.raises(TypeError):
            _svc("2026.3.0").build_scan_report_payload(
                "s1", "cyclone_dx", based_on="based_on_files"
            )

    @pytest.mark.parametrize("content_type,ext", [("XML", "xml"), ("JSON", None), (None, None)])
    def test_xml_saved_with_xml_extension(self, content_type, ext):
        svc = _svc("2026.3.0")
        svc._scans.generate_report.return_value = 7
        opts = {"content_type": content_type} if content_type else {}
        with (
            patch.object(svc, "check_scan_report_status"),
            patch.object(svc, "download_scan_report"),
            patch.object(svc, "save_report", return_value="/o/f") as save,
        ):
            svc.run_and_download_report("scan", "cyclone_dx", "/o", "n", scan_code="s", **opts)
        assert save.call_args.kwargs["extension"] == ext

    def test_save_report_uses_extension(self, tmp_path):
        response = MagicMock(spec=requests.Response)
        response.content = b"<bom/>"
        response.headers = {"content-type": "application/xml"}
        path = _svc("2026.3.0").save_report(
            response, str(tmp_path), "scan1", "cyclone_dx", extension="xml"
        )
        assert path.endswith("scan-scan1-cyclone_dx.xml")
