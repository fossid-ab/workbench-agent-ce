"""``analyze`` from the Toolbox report to the import. Only Toolbox and Workbench are mocked."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from workbench_agent.api.exceptions import ProcessError, ProcessTimeoutError
from workbench_agent.api.utils.process_waiter import StatusResult
from workbench_agent.cli.parser import parse_cmdline_args
from workbench_agent.exceptions import WorkbenchAgentError
from workbench_agent.handlers.analyze import handle_analyze
from workbench_agent.utilities.toolbox_wrapper import DaPipelineResult

HANDLER = "workbench_agent.handlers.analyze"
STEPS = "workbench_agent.utilities.analyze"

GRADLE_REPORT = {
    "analyzer": {
        "result": {
            "packages": [
                {"package": {"id": "Maven:junit:junit:4", "purl": "pkg:maven/junit/junit@4"}}
            ],
            "dependency_graphs": {
                "Gradle": {
                    "packages": ["Maven:junit:junit:4"],
                    "scopes": {"::build.gradle:N/A:testRuntimeClasspath": [{"root": 0}]},
                    "nodes": [{}],
                }
            },
            "issues": [],
        }
    }
}


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    project = tmp_path / "project"
    project.mkdir()
    (project / "build.gradle").write_text("")
    (project / "App.java").write_text("class App {}")
    output = tmp_path / "output"
    output.mkdir()
    report = output / "analyzer-result.json"
    report.write_text(json.dumps(GRADLE_REPORT))
    hashes = tmp_path / "hashes.fossid"

    client = MagicMock()
    client.scan_content.extract_archives.return_value = False
    client.status_check.check_dependency_analysis_status.return_value = StatusResult(
        status="FINISHED", raw_data={}
    )
    state = SimpleNamespace(client=client, output=output, hashes=hashes, imported=None, hashed=None)

    def upload_da_results(scan_code, path):
        with open(path, encoding="utf-8") as stream:
            state.imported = stream.read()

    def generate_hashes(path, **_options):
        state.hashed = path
        row = {"path": f"{path}/App.java", "size": 1, "hashes_ffm": [], "md5": "x"}
        hashes.write_text(json.dumps(row) + "\n")
        return str(hashes)

    client.scan_content.upload_da_results.side_effect = upload_da_results

    def _run(*options, scan_is_new=True, kb_ok=True):
        connection = [
            "--api-url",
            "https://wb.example/api.php",
            "--api-user",
            "u",
            "--api-token",
            "t",
        ]
        names = ["--project-name", "P", "--scan-name", "S", "--path", str(project)]
        params = parse_cmdline_args(["analyze", *connection, *names, *options])
        with (
            patch(f"{HANDLER}.resolve_fossid_toolbox_path", return_value="/toolbox"),
            patch(f"{HANDLER}.ToolboxWrapper") as wrapper_cls,
            patch(f"{STEPS}.dependencies.prepare_project_da_settings", return_value=None),
            patch(
                "workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan",
                return_value=("PROJ", "SCAN", scan_is_new),
            ),
            patch("workbench_agent.utilities.prepare_scan.wait_until_idle"),
            patch(f"{STEPS}.source_scan.execute_scan_workflow", return_value=kb_ok) as workflow,
            patch(f"{HANDLER}.print_analysis_summary") as state.summary,
        ):
            state.workflow = workflow
            wrapper = wrapper_cls.return_value
            wrapper.get_version.return_value = "FossID Toolbox version 1.8.17"
            wrapper.generate_hashes.side_effect = generate_hashes
            wrapper.run_da_resolver.return_value = DaPipelineResult(
                report_path=str(report), output_dir=str(output), sources_path=None
            )
            return handle_analyze(client, params)

    state.run = _run
    return state


def _calls(client):
    names = [call[0] for call in client.mock_calls]
    return [name for name in names if name.startswith(("scan_content.", "scan_operations."))]


def test_upload_then_import(run):
    assert run.run() is True
    assert _calls(run.client) == [
        "scan_content.upload_scan_target",
        "scan_content.extract_archives",
        "scan_content.upload_da_results",
        "scan_operations.start_da_import",
    ]
    wait = run.client.status_check.check_dependency_analysis_status
    assert wait.call_args.kwargs["wait_retry_count"] == 960
    assert wait.call_args.kwargs["wait_retry_interval"] == 3
    assert run.summary.call_args.kwargs == {"kb_performed": True, "da_imported": True}
    assert not run.output.exists()


def test_the_report_is_imported_as_toolbox_wrote_it(run):
    """Which dependency scopes are reported is up to FDA, also for tests in Gradle."""
    run.run()
    assert json.loads(run.imported) == GRADLE_REPORT


def test_the_workbench_dependency_analysis_does_not_run(run):
    run.run("--run-dependency-analysis")
    assert run.workflow.call_args.args[1].run_dependency_analysis is False


def test_import_without_waiting(run):
    assert run.run("--no-wait") is True
    run.client.scan_operations.start_da_import.assert_called_once_with(scan_code="SCAN")
    run.client.status_check.check_dependency_analysis_status.assert_not_called()
    assert run.summary.call_args.kwargs["da_imported"] is False


@pytest.mark.parametrize(
    "failing, message",
    [
        ("scan_content.upload_da_results", "Failed to upload dependency analysis file: boom"),
        ("scan_operations.start_da_import", "Failed to start dependency analysis import: boom"),
        (
            "status_check.check_dependency_analysis_status",
            "Error during dependency analysis import: boom",
        ),
    ],
)
def test_a_failed_import(run, failing, message):
    run.client.configure_mock(**{f"{failing}.side_effect": RuntimeError("boom")})
    with pytest.raises(WorkbenchAgentError, match=message):
        run.run()
    run.summary.assert_not_called()
    assert not run.output.exists()


@pytest.mark.parametrize("error", [ProcessTimeoutError("too slow"), ProcessError("failed")])
def test_an_import_that_does_not_finish(run, error):
    run.client.status_check.check_dependency_analysis_status.side_effect = error
    with pytest.raises(type(error), match=str(error)):
        run.run()


def test_an_import_that_fails_in_workbench(run):
    run.client.status_check.check_dependency_analysis_status.return_value = StatusResult(
        status="FAILED", raw_data={}, error_message="unknown format"
    )
    with pytest.raises(ProcessError, match="import failed in Workbench: unknown format"):
        run.run()
    run.summary.assert_not_called()


def test_a_failed_scan_stops_before_the_import(run):
    assert run.run(kb_ok=False) is False
    run.client.scan_content.upload_da_results.assert_not_called()


@pytest.mark.parametrize("status", ["FAILED", "CANCELLED"])
def test_a_failed_extraction_stops_before_the_import(run, status):
    run.client.scan_content.extract_archives.return_value = True
    run.client.status_check.check_extract_archives_status.return_value = SimpleNamespace(
        status=status, duration=1.0, error_message="bad zip"
    )
    with pytest.raises(ProcessError, match="'SCAN': bad zip.*--exclude"):
        run.run()
    run.workflow.assert_not_called()
    run.client.scan_content.upload_da_results.assert_not_called()


def test_extraction_time_is_in_the_summary(run):
    run.client.scan_content.extract_archives.return_value = True
    run.client.status_check.check_extract_archives_status.return_value = SimpleNamespace(
        status="FINISHED", duration=7.0, error_message=None
    )
    run.run()
    assert run.summary.call_args.args[3]["extraction_duration"] == 7.0


@pytest.mark.parametrize("options", [["--blind-scan"], []])
def test_an_existing_scan_is_cleared_first(run, options, caplog):
    run.client.scan_content.remove_uploaded_content.side_effect = RuntimeError("busy")
    # A scan that cannot be cleared is uploaded to anyway.
    assert run.run(*options, scan_is_new=False) is True
    assert _calls(run.client)[:2] == [
        "scan_content.remove_uploaded_content",
        "scan_content.upload_scan_target",
    ]
    assert "busy" in caplog.text


def test_blind_scan_uploads_hashes_only(run):
    uploaded = []
    run.client.scan_content.upload_scan_target.side_effect = lambda _scan, path: uploaded.append(
        (path, Path(path).read_text(encoding="utf-8"))
    )
    assert run.run("--blind-scan") is True
    ((path, content),) = uploaded
    assert path == str(run.hashes)
    # The staging folder has another name on every run, so it must not be in the paths.
    assert json.loads(content)["path"] == "App.java"
    run.client.scan_content.extract_archives.assert_not_called()
    run.client.scan_operations.start_da_import.assert_called_once()
    assert not run.hashes.exists()
