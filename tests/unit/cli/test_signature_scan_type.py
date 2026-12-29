"""``--signature-scan-type`` on every command that runs a signature scan."""

import pytest

from workbench_agent.cli.parser import parse_cmdline_args
from workbench_agent.exceptions import ValidationError

CONNECTION = ["--api-url", "https://wb.example/api.php", "--api-user", "u", "--api-token", "t"]
TARGET = ["--project-name", "P", "--scan-name", "S"]


@pytest.fixture(params=["scan", "blind-scan", "scan-git", "analyze"])
def parse(request, tmp_path):
    source = ["--path", str(tmp_path)]
    if request.param == "scan-git":
        source = ["--git-url", "https://git.example/r.git", "--git-branch", "main"]
    return lambda *options: parse_cmdline_args(
        [request.param, *CONNECTION, *TARGET, *source, *options]
    )


@pytest.mark.parametrize(
    "options, scan_type",
    [
        ([], "file"),
        (["--signature-scan-type", "file"], "file"),
        (["--signature-scan-type", "project"], "project"),
        (["--use-projectscan"], "project"),
        (["--signature-scan-type", "project", "--use-projectscan"], "project"),
    ],
)
def test_scan_type(parse, options, scan_type):
    params = parse(*options)
    assert params.signature_scan_type == scan_type
    # What the scan workflow reads.
    assert params.use_projectscan is (scan_type == "project")


def test_contradicting_options(parse):
    with pytest.raises(ValidationError, match="--use-projectscan.*--signature-scan-type file"):
        parse("--signature-scan-type", "file", "--use-projectscan")


def test_unknown_type(parse):
    with pytest.raises(SystemExit):
        parse("--signature-scan-type", "snippet")


def test_quick_scan_has_no_scan_type(tmp_path):
    source = tmp_path / "a.c"
    source.write_text("x")
    with pytest.raises(SystemExit):
        parse_cmdline_args(
            ["quick-scan", *CONNECTION, str(source), "--signature-scan-type", "project"]
        )
