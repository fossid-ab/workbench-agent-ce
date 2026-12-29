"""CLI parsing and validation tests for the analyze command."""

import os
import re
import sys
from unittest.mock import patch

import pytest

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))

from workbench_agent.exceptions import ValidationError


class TestAnalyzeParsing:
    def test_parse_bazel_analyze(self, args, arg_parser, mock_path_exists):
        with patch("os.path.isdir", return_value=True):
            cmd_args = (
                args()
                .analyze(
                    project="BazelProj",
                    scan="target@1",
                    path="/ws",
                    ecosystem="bazel",
                    bazel_target="//app:bin",
                )
                .build()
            )
            parsed = arg_parser(cmd_args)

        assert parsed.command == "analyze"
        assert parsed.project_name == "BazelProj"
        assert parsed.scan_name == "target@1"
        assert parsed.path == "/ws"
        assert parsed.ecosystem == "bazel"
        assert parsed.bazel_target == "//app:bin"
        assert parsed.blind_scan is False
        assert parsed.run_dependency_analysis is False
        assert parsed.recursively_extract_archives is True
        assert parsed.da_timeout == 3600
        assert parsed.use_projectscan is False

    def test_parse_blind_scan(self, args, arg_parser, mock_path_exists):
        with patch("os.path.isdir", return_value=True):
            cmd_args = (
                args()
                .analyze(bazel_target="//:t")
                .flag("--blind-scan")
                .flag("--bazel-mode", "bzlmod")
                .build()
            )
            parsed = arg_parser(cmd_args)

        assert parsed.blind_scan is True
        assert parsed.bazel_mode == "BZLMOD"
        assert parsed.use_projectscan is False

    @pytest.mark.parametrize(
        "flags, use_projectscan",
        [
            ([], False),
            (["--signature-scan-type", "project"], True),
            (["--use-projectscan"], True),
            (["--signature-scan-type", "file"], False),
        ],
    )
    @pytest.mark.parametrize("extra", [[], ["--blind-scan"]])
    def test_signature_scan_type(
        self, args, arg_parser, mock_path_exists, flags, use_projectscan, extra
    ):
        with patch("os.path.isdir", return_value=True):
            cmd_args = args().analyze(bazel_target="//:t").build() + flags + extra
            parsed = arg_parser(cmd_args)

        assert parsed.use_projectscan is use_projectscan

    @pytest.mark.parametrize(
        "flags, expected",
        [
            ([], True),
            (["--disable-recursive-extraction"], False),
            (["--no-recursively-extract-archives"], False),
            (["--recursively-extract-archives"], True),
        ],
    )
    def test_recursive_extraction(self, args, arg_parser, mock_path_exists, flags, expected):
        with patch("os.path.isdir", return_value=True):
            parsed = arg_parser(args().analyze(bazel_target="//:t").build() + flags)
        assert parsed.recursively_extract_archives is expected

    def test_file_scan_type_rejects_use_projectscan(self, args, arg_parser, mock_path_exists):
        with patch("os.path.isdir", return_value=True):
            cmd_args = args().analyze(bazel_target="//:t").build()
            cmd_args += ["--signature-scan-type", "file", "--use-projectscan"]
            with pytest.raises(ValidationError) as error:
                arg_parser(cmd_args)

        assert "--use-projectscan" in str(error.value)
        assert "--signature-scan-type file" in str(error.value)

    def test_parse_dependency_analysis_only(self, args, arg_parser, mock_path_exists):
        with patch("os.path.isdir", return_value=True):
            cmd_args = (
                args().analyze(bazel_target="//:t").flag("--dependency-analysis-only").build()
            )
            parsed = arg_parser(cmd_args)

        assert parsed.dependency_analysis_only is True
        assert parsed.blind_scan is False

    def test_parse_run_dependency_analysis_is_accepted(self, args, arg_parser, mock_path_exists):
        with patch("os.path.isdir", return_value=True):
            cmd_args = args().analyze(bazel_target="//:t").flag("--run-dependency-analysis").build()
            parsed = arg_parser(cmd_args)

        assert parsed.run_dependency_analysis is True

    def test_path_defaults_to_cwd(self, args, arg_parser, mock_path_exists):
        with patch("os.path.isdir", return_value=True):
            cmd_args = args().analyze(bazel_target="//:t").build()
            parsed = arg_parser(cmd_args)

        assert parsed.path == "."

    def test_parse_maven_analyze(self, args, arg_parser, mock_path_exists):
        with patch("os.path.isdir", return_value=True):
            cmd_args = (
                args()
                .analyze(
                    project="MavenProj",
                    scan="mod@1",
                    path="/ws",
                    ecosystem="maven",
                    bazel_target=None,
                    maven_path="./mvnw",
                )
                .flag("--force-pipeline-build")
                .flag("--exclude", "node_modules,dist")
                .build()
            )
            parsed = arg_parser(cmd_args)

        assert parsed.command == "analyze"
        assert parsed.ecosystem == "maven"
        assert parsed.maven_path == "./mvnw"
        assert parsed.force_pipeline_build is True
        assert parsed.exclude == "node_modules,dist"
        assert getattr(parsed, "bazel_target", None) in (None, "")


class TestAnalyzeValidation:
    def test_requires_input_directory(self, args, arg_parser):
        with patch("os.path.exists", return_value=True), patch("os.path.isdir", return_value=False):
            cmd_args = args().analyze(bazel_target="//:t", path="/file").build()
            with pytest.raises(ValidationError, match="project directory"):
                arg_parser(cmd_args)

    def test_requires_bazel_target(self, args, arg_parser, mock_path_exists):
        with patch("os.path.isdir", return_value=True):
            # Build without --bazel-target
            builder = args()
            builder.args.extend(["analyze"])
            builder.args.extend(builder.global_args)
            builder.args.extend(
                [
                    "--project-name",
                    "P",
                    "--scan-name",
                    "S",
                    "--path",
                    "/ws",
                    "-e",
                    "bazel",
                ]
            )
            with pytest.raises(ValidationError, match="--bazel-target"):
                arg_parser(builder.build())

    def test_missing_path(self, args, arg_parser):
        with patch("os.path.exists", return_value=False):
            cmd_args = args().analyze(bazel_target="//:t", path="/missing").build()
            with pytest.raises(
                ValidationError,
                match=re.escape("Path does not exist: /missing"),
            ):
                arg_parser(cmd_args)

    def test_rejects_da_only_with_blind_scan(self, args, arg_parser, mock_path_exists):
        with patch("os.path.isdir", return_value=True):
            cmd_args = (
                args()
                .analyze(bazel_target="//:t")
                .flag("--dependency-analysis-only")
                .flag("--blind-scan")
                .build()
            )
            with pytest.raises(
                ValidationError,
                match="cannot be combined with --blind-scan",
            ):
                arg_parser(cmd_args)

    def test_maven_does_not_require_bazel_target(self, args, arg_parser, mock_path_exists):
        with patch("os.path.isdir", return_value=True):
            cmd_args = args().analyze(ecosystem="maven", path="/ws", bazel_target=None).build()
            parsed = arg_parser(cmd_args)
        assert parsed.ecosystem == "maven"

    def test_omitting_ecosystem_detects_maven(self, args, arg_parser, tmp_path):
        (tmp_path / "pom.xml").write_text("<project/>")
        builder = args()
        builder.args.extend(["analyze"])
        builder.args.extend(builder.global_args)
        builder.args.extend(
            [
                "--project-name",
                "P",
                "--scan-name",
                "S",
                "--path",
                str(tmp_path),
            ]
        )
        parsed = arg_parser(builder.build())
        assert parsed.ecosystem == "maven"

    def test_buildless_allows_any_ecosystem(self, args, arg_parser, tmp_path):
        cmd_args = (
            args()
            .analyze(path=str(tmp_path), bazel_target=None, ecosystem="npm")
            .flag("--buildless")
            .build()
        )
        parsed = arg_parser(cmd_args)
        assert parsed.buildless is True
        assert parsed.ecosystem == "npm"

    def test_buildless_fallback_can_be_turned_off(self, args, arg_parser, tmp_path):
        def parse(*flags):
            builder = args().analyze(path=str(tmp_path), bazel_target=None, ecosystem="maven")
            for flag in flags:
                builder = builder.flag(flag)
            return arg_parser(builder.build())

        assert parse().buildless_fallback is True
        assert parse("--no-buildless-fallback").buildless_fallback is False
        with pytest.raises(ValidationError, match="--no-buildless-fallback cannot be used"):
            parse("--no-buildless-fallback", "--buildless")

    def test_buildless_rejects_pipeline_flags(self, args, arg_parser, tmp_path):
        cmd_args = (
            args()
            .analyze(path=str(tmp_path), bazel_target=None, ecosystem="maven")
            .flag("--buildless")
            .flag("--force-pipeline-build")
            .build()
        )
        with pytest.raises(ValidationError, match="--install"):
            arg_parser(cmd_args)
