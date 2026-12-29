"""Runs a command with its real options. Only Workbench and Toolbox are mocked."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from workbench_agent.api.utils.process_waiter import StatusResult
from workbench_agent.cli.parser import parse_cmdline_args
from workbench_agent.main import _resolve_handler
from workbench_agent.services.types import ResolvedTargets
from workbench_agent.utilities.toolbox_wrapper import ToolboxWrapper

CONNECTION = ["--api-url", "https://wb.example/api.php", "--api-user", "u", "--api-token", "t"]
TARGET = ["--project-name", "P", "--scan-name", "S"]
CHECKS = (
    "check_extract_archives_status",
    "check_git_clone_status",
    "check_scan_status",
    "check_dependency_analysis_status",
    "check_report_import_status",
)


def status(name="FINISHED", reason=None, duration=1.0):
    return StatusResult(status=name, raw_data={}, error_message=reason, duration=duration)


@pytest.fixture
def workbench(tmp_path, monkeypatch):
    """``workbench.run(command, *options)`` and what the command did in Workbench.

    ``calls`` holds the changes to the scan in order, ``uploads`` the name and content
    of every uploaded file, and ``waits`` the operations that were waited for.
    """
    (tmp_path / "temp").mkdir()
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path / "temp"))
    source = tmp_path / "app"
    source.mkdir()
    (source / "main.c").write_text("int main(void) { return 0; }")

    client = MagicMock()
    client.get_workbench_version.return_value = "2026.3.0"
    client.scan_content.download_git_and_wait.return_value = status()
    #: Operation -> its results, one per check. The last one stays.
    results = {}
    state = SimpleNamespace(
        client=client,
        status=status,
        source=source,
        temp=tmp_path / "temp",
        results=results,
        uploads=[],
        waits=[],
    )

    def make_check(name):
        def check(_scan_code, wait=False, **options):
            if wait:
                state.waits.append((name, options["wait_retry_interval"]))
            queue = results.get(name, [status()])
            result = queue.pop(0) if len(queue) > 1 else queue[0]
            if isinstance(result, Exception):
                raise result
            return result

        return check

    for name in CHECKS:
        getattr(client.status_check, name).side_effect = make_check(name)

    def upload(scan_code, path):
        state.uploads.append((Path(path).name, Path(path).read_bytes()))

    for name in ("upload_scan_target", "upload_da_results", "upload_sbom_file"):
        getattr(client.scan_content, name).side_effect = upload

    def generate_hashes(_self, path, **options):
        state.hash_options = options
        hashes = tmp_path / "temp" / "generated.fossid"
        entry = {"path": f"{path}/main.c", "size": 1, "hashes_ffm": []}
        hashes.write_text(json.dumps(entry) + "\n")
        return str(hashes)

    def run(command, *options, new_scan=True):
        params = parse_cmdline_args([command, *CONNECTION, *TARGET, *options])
        target = ResolvedTargets("P1", "S1", project_created=False, scan_is_new=new_scan)
        with (
            patch(
                "workbench_agent.utilities.resolve_project_scan.resolve_project_and_scan",
                return_value=target,
            ),
            patch.object(ToolboxWrapper, "get_version", return_value="FossID Toolbox 1.8.17"),
            patch.object(ToolboxWrapper, "generate_hashes", generate_hashes),
        ):
            return _resolve_handler(command)(client, params)

    def calls():
        names = [call[0] for call in client.mock_calls]
        return [
            name.split(".")[1]
            for name in names
            if name.startswith(("scan_content.", "scan_operations.")) and "__" not in name
        ]

    state.run = run
    state.calls = calls
    return state
