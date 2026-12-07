"""evaluate-gates takes at most one GitLab Code Quality report."""

from unittest.mock import patch

import pytest

from workbench_agent.cli.parser import parse_cmdline_args
from workbench_agent.exceptions import ValidationError

BASE = [
    "evaluate-gates",
    "--api-url",
    "http://wb/api.php",
    "--api-user",
    "u",
    "--api-token",
    "t",
    "--project-name",
    "P",
    "--scan-name",
    "S",
]


def test_no_report_by_default():
    args = parse_cmdline_args(BASE)
    assert args.gitlab_code_quality is None
    assert args.gitlab_code_quality_fast is None


def test_gitlab_code_quality():
    args = parse_cmdline_args(BASE + ["--gitlab-code-quality", "r.json"])
    assert args.gitlab_code_quality == "r.json"
    assert args.gitlab_code_quality_fast is None


def test_gitlab_code_quality_fast():
    args = parse_cmdline_args(BASE + ["--gitlab-code-quality-fast", "r.json"])
    assert args.gitlab_code_quality is None
    assert args.gitlab_code_quality_fast == "r.json"


@pytest.mark.parametrize(
    "extra",
    [
        ["--gitlab-code-quality", "a.json", "--gitlab-code-quality-fast", "b.json"],
        ["--gitlab-code-quality"],
    ],
)
def test_at_most_one_report_with_a_path(extra):
    with pytest.raises(SystemExit) as exc:
        parse_cmdline_args(BASE + extra)
    assert exc.value.code == 2


@pytest.mark.parametrize("flag", ["--gitlab-code-quality", "--gitlab-code-quality-fast"])
def test_a_build_without_the_gitlab_component_says_so(flag):
    with patch("importlib.util.find_spec", return_value=None):
        with pytest.raises(ValidationError, match=f"{flag} needs the GitLab component"):
            parse_cmdline_args(BASE + [flag, "r.json"])


def test_gates_without_a_report_do_not_need_the_component():
    with patch("importlib.util.find_spec", return_value=None):
        assert parse_cmdline_args(BASE).command == "evaluate-gates"
