import pytest
"""Test basic argument parsing functionality."""

import os
import sys
from unittest.mock import patch

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))


class TestBasicCommandParsing:
    """Test basic command parsing without validation logic."""

    def test_parse_scan_command(self, args, arg_parser, mock_path_exists):
        """Test basic scan command parsing."""
        cmd_args = args().scan(project="MyProject", scan="MyScan", path=".").build()
        parsed = arg_parser(cmd_args)

        assert parsed.command == "scan"
        assert parsed.project_name == "MyProject"
        assert parsed.scan_name == "MyScan"
        assert parsed.path == "."
        assert parsed.api_url == "https://test.com/api.php"  # Check URL fix
        assert parsed.limit == 10  # Check default
        assert parsed.log == "WARNING"  # Check default

    def test_project_and_scan_aliases(self, args, arg_parser, mock_path_exists):
        """--project and --scan are aliases for --project-name and --scan-name."""
        builder = args()
        builder.args.extend(["scan"])
        builder.args.extend(builder.global_args)
        builder.args.extend(
            [
                "--project",
                "AliasProject",
                "--scan",
                "AliasScan",
                "--path",
                ".",
            ]
        )
        parsed = arg_parser(builder.build())

        assert parsed.project_name == "AliasProject"
        assert parsed.scan_name == "AliasScan"

    def test_parse_scan_git_with_branch(self, args, arg_parser):
        """Test scan-git command with branch."""
        cmd_args = (
            args()
            .scan_git(
                project="GitProject",
                scan="GitScan",
                git_url="https://github.com/owner/repo.git",
            )
            .git_branch("develop")
            .build()
        )
        parsed = arg_parser(cmd_args)

        assert parsed.command == "scan-git"
        assert parsed.project_name == "GitProject"
        assert parsed.scan_name == "GitScan"
        assert parsed.git_url == "https://github.com/owner/repo.git"
        assert parsed.git_branch == "develop"
        assert parsed.git_tag is None
        assert parsed.git_commit is None

    def test_parse_scan_git_with_tag(self, args, arg_parser):
        """Test scan-git command with tag."""
        cmd_args = args().scan_git().git_tag("v2.0").build()
        parsed = arg_parser(cmd_args)

        assert parsed.command == "scan-git"
        assert parsed.git_tag == "v2.0"
        assert parsed.git_branch is None
        assert parsed.git_commit is None

    def test_parse_scan_git_with_commit(self, args, arg_parser):
        """Test scan-git command with commit."""
        cmd_args = args().scan_git().git_commit("abc123def").build()
        parsed = arg_parser(cmd_args)

        assert parsed.command == "scan-git"
        assert parsed.git_commit == "abc123def"
        assert parsed.git_branch is None
        assert parsed.git_tag is None

    def test_parse_import_da_command(self, args, arg_parser, mock_path_exists):
        """Test import-da command parsing."""
        with patch("os.path.isfile", return_value=True):
            cmd_args = (
                args()
                .import_da(
                    project="DAProject",
                    scan="DAScan",
                    path="analyzer-result.json",
                )
                .build()
            )
            parsed = arg_parser(cmd_args)

            assert parsed.command == "import-da"
            assert parsed.project_name == "DAProject"
            assert parsed.scan_name == "DAScan"
            assert parsed.path == "analyzer-result.json"

    def test_parse_import_sbom_command(self, args, arg_parser, mock_path_exists):
        """Test import-sbom command parsing."""
        cmd_args = (
            args().import_sbom(project="SBOMProject", scan="SBOMScan", path="bom.json").build()
        )
        parsed = arg_parser(cmd_args)

        assert parsed.command == "import-sbom"
        assert parsed.project_name == "SBOMProject"
        assert parsed.scan_name == "SBOMScan"
        assert parsed.path == "bom.json"

    def test_parse_download_reports_scan_scope(self, args, arg_parser):
        """Test download-reports with scan scope."""
        cmd_args = (
            args()
            .download_reports(scope="scan")
            .project_name("TestProject")
            .scan_name("TestScan")
            .build()
        )
        parsed = arg_parser(cmd_args)

        assert parsed.command == "download-reports"
        assert parsed.report_scope == "scan"
        assert parsed.project_name == "TestProject"
        assert parsed.scan_name == "TestScan"
        assert parsed.report_type == "ALL"  # Default
        assert parsed.report_save_path == "."  # Default

    def test_parse_download_reports_26_3_options_default(self, args, arg_parser):
        """SPDX file info and CycloneDX version default to server behaviour."""
        cmd_args = (
            args()
            .download_reports(scope="scan")
            .project_name("TestProject")
            .scan_name("TestScan")
            .build()
        )
        parsed = arg_parser(cmd_args)

        assert parsed.spdx_omit_file_info is False
        assert parsed.cyclonedx_version is None

    def test_parse_download_reports_26_3_options(self, args, arg_parser):
        """--spdx-omit-file-info and --cyclonedx-version are parsed."""
        cmd_args = (
            args()
            .download_reports(scope="project")
            .project_name("TestProject")
            .build()
        ) + ["--spdx-omit-file-info", "--cyclonedx-version", "1.7"]
        parsed = arg_parser(cmd_args)

        assert parsed.spdx_omit_file_info is True
        assert parsed.cyclonedx_version == "1.7"

    def test_parse_download_reports_report_type_options(self, args, arg_parser):
        """Report-type-specific flags default off and parse when given."""
        base = args().download_reports(scope="scan").project_name("P").scan_name("S").build()
        parsed = arg_parser(base)
        assert parsed.xlsx_include_dependency_details is False
        assert parsed.xlsx_abbreviated is False
        assert parsed.html_abbreviated is False

        parsed = arg_parser(
            base
            + [
                "--xlsx-include-dependency-details",
                "--xlsx-abbreviated",
                "--html-abbreviated",
            ]
        )
        assert parsed.xlsx_include_dependency_details is True
        assert parsed.xlsx_abbreviated is True
        assert parsed.html_abbreviated is True

    @pytest.mark.parametrize(
        "flags,expected",
        [
            ([], True),
            (["--omit-vex"], False),
            (["--no-include-vex"], False),
            (["--include-vex"], True),
        ],
    )
    def test_parse_download_reports_vex(self, args, arg_parser, flags, expected):
        """VEX is included by default; --omit-vex (alias --no-include-vex) leaves it out."""
        base = args().download_reports(scope="scan").project_name("P").scan_name("S").build()
        assert arg_parser(base + flags).include_vex is expected

    def test_include_vex_hidden_from_help(self, args, arg_parser, capsys):
        base = args().download_reports(scope="scan").project_name("P").scan_name("S").build()
        with pytest.raises(SystemExit):
            arg_parser(base + ["--help"])
        help_text = capsys.readouterr().out
        assert "--omit-vex, --no-include-vex" in help_text
        assert "--include-vex" not in help_text.replace("--no-include-vex", "")

    @pytest.mark.parametrize(
        "flag",
        [["--cyclonedx-add-file-info"], ["--cyclonedx-format", "xml"]],
    )
    def test_cyclonedx_options_not_offered(self, args, arg_parser, flag):
        """CycloneDX reports are JSON and components-only: no format or file-info flags."""
        base = args().download_reports(scope="scan").project_name("P").scan_name("S").build()
        with pytest.raises(SystemExit):
            arg_parser(base + flag)

    def test_parse_download_reports_rejects_unknown_cyclonedx_version(self, args, arg_parser):
        cmd_args = (
            args().download_reports(scope="project").project_name("TestProject").build()
        ) + ["--cyclonedx-version", "1.4"]
        with pytest.raises(SystemExit):
            arg_parser(cmd_args)

    def test_parse_download_reports_project_scope(self, args, arg_parser):
        """Test download-reports with project scope."""
        cmd_args = args().download_reports(scope="project").project_name("TestProject").build()
        parsed = arg_parser(cmd_args)

        assert parsed.command == "download-reports"
        assert parsed.report_scope == "project"
        assert parsed.project_name == "TestProject"
        assert parsed.scan_name is None

    def test_parse_show_results_command(self, args, arg_parser):
        """Test show-results command parsing."""
        cmd_args = (
            args().show_results(project="ShowProject", scan="ShowScan").show_licenses().build()
        )
        parsed = arg_parser(cmd_args)

        assert parsed.command == "show-results"
        assert parsed.project_name == "ShowProject"
        assert parsed.scan_name == "ShowScan"
        assert parsed.show_licenses is True
        assert parsed.show_components is False  # Default

    def test_parse_show_matches_flag(self, args, arg_parser, mock_path_exists):
        cmd_args = (
            args()
            .show_results(project="ShowProject", scan="ShowScan")
            .show_matches()
            .build()
        )
        parsed = arg_parser(cmd_args)

        assert parsed.command == "show-results"
        assert parsed.show_matches is True
        assert parsed.show_licenses is False

    def test_parse_show_project_policy_warnings_flag(self, args, arg_parser, mock_path_exists):
        cmd_args = (
            args()
            .show_results(project="ShowProject", scan="ShowScan")
            .show_project_policy_warnings()
            .build()
        )
        parsed = arg_parser(cmd_args)

        assert parsed.command == "show-results"
        assert parsed.show_project_policy_warnings is True
        assert parsed.show_policy_warnings is False


class TestFlagsAndDefaults:
    """Test flag parsing and default values."""

    def test_parse_flags_and_log_level(self, args, arg_parser, mock_path_exists):
        """Test various flags and log level."""
        cmd_args = args().log_level("DEBUG").scan().build()
        # Add flags manually for this test
        cmd_args.extend(["--delta-scan", "--autoid-pending-ids"])

        parsed = arg_parser(cmd_args)

        assert parsed.log == "DEBUG"
        assert parsed.delta_scan is True
        assert parsed.autoid_pending_ids is True
        assert parsed.autoid_file_licenses is False  # Default
        assert parsed.run_dependency_analysis is False  # Default
        assert parsed.use_projectscan is False  # Default

    def test_analyze_defaults_use_projectscan(self, args, arg_parser, mock_path_exists):
        """analyze enables projectscan by default."""
        with patch("os.path.isdir", return_value=True):
            cmd_args = args().analyze(bazel_target="//:t").build()
            parsed = arg_parser(cmd_args)
        assert parsed.use_projectscan is True

    def test_use_projectscan_flag(self, args, arg_parser, mock_path_exists):
        """Test --use-projectscan flag parsing on scan command."""
        cmd_args = args().scan().build()
        cmd_args.append("--use-projectscan")

        parsed = arg_parser(cmd_args)

        assert parsed.use_projectscan is True

    def test_id_reuse_parameters(self, args, arg_parser, mock_path_exists):
        """Test new mutually exclusive ID reuse parameter parsing."""
        # Test project reuse type
        cmd_args = args().scan().id_reuse(reuse_type="project", source="ReusePrj").build()
        parsed = arg_parser(cmd_args)

        # Check that new arguments are parsed correctly
        assert parsed.reuse_project_ids == "ReusePrj"
        assert parsed.reuse_any_identification is False
        assert parsed.reuse_my_identifications is False
        assert parsed.reuse_scan_ids is None

        # Test scan reuse type
        cmd_args = args().scan().id_reuse(reuse_type="scan", source="ReuseScan").build()
        parsed = arg_parser(cmd_args)

        # Check that new arguments are parsed correctly
        assert parsed.reuse_scan_ids == "ReuseScan"
        assert parsed.reuse_any_identification is False
        assert parsed.reuse_my_identifications is False
        assert parsed.reuse_project_ids is None

        # Test any reuse type
        cmd_args = args().scan().id_reuse(reuse_type="any").build()
        parsed = arg_parser(cmd_args)

        assert parsed.reuse_any_identification is True
        assert parsed.reuse_my_identifications is False
        assert parsed.reuse_scan_ids is None
        assert parsed.reuse_project_ids is None

        # Test only_me reuse type
        cmd_args = args().scan().id_reuse(reuse_type="only_me").build()
        parsed = arg_parser(cmd_args)

        assert parsed.reuse_my_identifications is True
        assert parsed.reuse_any_identification is False
        assert parsed.reuse_scan_ids is None
        assert parsed.reuse_project_ids is None


class TestEnvironmentVariables:
    """Test environment variable handling."""

    def test_credentials_from_env_vars(self, arg_parser, mock_path_exists):
        """Test parsing credentials from environment variables."""
        env_vars = {
            "WORKBENCH_URL": "http://env.com",
            "WORKBENCH_USER": "env_user",
            "WORKBENCH_TOKEN": "env_token",
        }

        with patch.dict(os.environ, env_vars, clear=True):
            # No credential args in command line
            cmd_args = [
                "workbench-agent",
                "scan",
                "--project-name",
                "P",
                "--scan-name",
                "S",
                "--path",
                ".",
            ]
            parsed = arg_parser(cmd_args)

            assert parsed.api_url == "http://env.com/api.php"  # Check URL fix
            assert parsed.api_user == "env_user"
            assert parsed.api_token == "env_token"


class TestUrlHandling:
    """Test API URL handling and normalization."""

    def test_api_url_normalization(self, args, arg_parser, mock_path_exists):
        """Test that API URLs are properly normalized."""
        # Test URL without /api.php
        scan_cmd = [
            "workbench-agent",
            "scan",
            "--api-url",
            "https://example.com",
            "--api-user",
            "user",
            "--api-token",
            "token",
            "--project-name",
            "P",
            "--scan-name",
            "S",
            "--path",
            ".",
        ]

        parsed = arg_parser(scan_cmd)
        assert parsed.api_url == "https://example.com/api.php"

        # Test URL with trailing slash
        scan_cmd = [
            "workbench-agent",
            "scan",
            "--api-url",
            "https://example.com/",
            "--api-user",
            "user",
            "--api-token",
            "token",
            "--project-name",
            "P",
            "--scan-name",
            "S",
            "--path",
            ".",
        ]

        parsed = arg_parser(scan_cmd)
        assert parsed.api_url == "https://example.com/api.php"

        # Test URL already with /api.php
        scan_cmd = [
            "workbench-agent",
            "scan",
            "--api-url",
            "https://example.com/api.php",
            "--api-user",
            "user",
            "--api-token",
            "token",
            "--project-name",
            "P",
            "--scan-name",
            "S",
            "--path",
            ".",
        ]

        parsed = arg_parser(scan_cmd)
        assert parsed.api_url == "https://example.com/api.php"


class TestIncrementalUploadFlag:
    """Test --incremental-upload flag on the scan subcommand."""

    def test_incremental_upload_defaults_to_false(self, args, arg_parser, mock_path_exists):
        """--incremental-upload should default to False when not provided."""
        cmd_args = args().scan().build()
        parsed = arg_parser(cmd_args)

        assert parsed.incremental_upload is False

    def test_incremental_upload_set_to_true(self, args, arg_parser, mock_path_exists):
        """--incremental-upload sets incremental_upload=True."""
        builder = args().scan()
        builder.args.append("--incremental-upload")
        parsed = arg_parser(builder.build())

        assert parsed.incremental_upload is True
