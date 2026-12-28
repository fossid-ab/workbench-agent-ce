"""Tests for the projectscan parent parser."""

import pytest

from workbench_agent.cli.parent_parsers import (
    create_projectscan_parser,
    create_signature_scan_type_parser,
)


class TestProjectscanParser:
    def test_create_projectscan_parser(self):
        parser = create_projectscan_parser()
        assert parser is not None
        assert parser.add_help is False

    def test_use_projectscan_default_false(self):
        args = create_projectscan_parser().parse_args([])
        assert args.use_projectscan is False

    def test_use_projectscan_flag(self):
        args = create_projectscan_parser().parse_args(["--use-projectscan"])
        assert args.use_projectscan is True

    def test_argument_group_name(self):
        help_text = create_projectscan_parser().format_help()
        assert "Projectscan" in help_text
        assert "--use-projectscan" in help_text


class TestSignatureScanTypeParser:
    def test_default_is_left_to_the_validator(self):
        assert create_signature_scan_type_parser().parse_args([]).signature_scan_type is None

    def test_unknown_type_is_rejected(self):
        with pytest.raises(SystemExit):
            create_signature_scan_type_parser().parse_args(["--signature-scan-type", "snippet"])
