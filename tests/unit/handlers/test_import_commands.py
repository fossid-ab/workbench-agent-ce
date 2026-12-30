"""What ``import-da`` and ``import-sbom`` do in Workbench, step by step."""

from pathlib import Path

import pytest

from workbench_agent.api.exceptions import ProcessError, ProcessTimeoutError
from workbench_agent.exceptions import WorkbenchAgentError

FIXTURES = Path(__file__).parents[2] / "fixtures"
#: Command -> its file, upload call, start call, status check and name in messages.
IMPORTS = {
    "import-da": (
        "analyzer-result.json",
        "upload_da_results",
        "start_da_import",
        "check_dependency_analysis_status",
        "dependency analysis",
    ),
    "import-sbom": (
        "cyclonedx-bom.json",
        "upload_sbom_file",
        "start_sbom_import",
        "check_report_import_status",
        "SBOM",
    ),
}


@pytest.fixture(params=IMPORTS)
def importing(request, workbench):
    file, workbench.upload, workbench.start, workbench.check, workbench.label = IMPORTS[
        request.param
    ]
    path = FIXTURES / file
    workbench.go = lambda **state: workbench.run(request.param, "--path", str(path), **state)
    workbench.path = path
    return workbench


def test_import(importing, capsys):
    assert importing.go() is True
    assert importing.calls() == [importing.upload, importing.start]
    assert importing.uploads == [(importing.path.name, importing.path.read_bytes())]
    assert importing.waits == [(importing.check, 3)]
    assert "import completed successfully" in capsys.readouterr().out


@pytest.mark.parametrize("name, outcome", [("FAILED", "failed"), ("CANCELLED", "was cancelled")])
def test_import_that_fails_in_workbench(importing, name, outcome, capsys):
    importing.results[importing.check] = [importing.status(name, "unknown format")]
    message = f"(?i){importing.label} import {outcome} in Workbench: unknown format"
    with pytest.raises(ProcessError, match=message):
        importing.go()
    assert "completed successfully" not in capsys.readouterr().out


@pytest.mark.parametrize("step", ["upload", "start"])
def test_step_that_raises(importing, step):
    name = getattr(importing, step)
    service = (
        importing.client.scan_content if step == "upload" else importing.client.scan_operations
    )
    getattr(service, name).side_effect = RuntimeError("boom")
    with pytest.raises(WorkbenchAgentError, match=f"Failed to {step} .*: boom"):
        importing.go()


@pytest.mark.parametrize(
    "error, expected",
    [
        (ProcessTimeoutError("too slow"), ProcessTimeoutError),
        (ProcessError("lost"), ProcessError),
        (RuntimeError("boom"), WorkbenchAgentError),
    ],
)
def test_wait_that_raises(importing, error, expected):
    importing.results[importing.check] = [error]
    with pytest.raises(expected, match=str(error)):
        importing.go()


def test_waits_for_an_import_that_is_running(importing):
    importing.results[importing.check] = [importing.status("RUNNING"), importing.status()]
    assert importing.go(new_scan=False) is True
    assert importing.waits == [(importing.check, 30), (importing.check, 3)]


def test_stops_when_an_import_does_not_end(importing):
    importing.results[importing.check] = [
        importing.status("RUNNING"),
        ProcessTimeoutError("still running"),
    ]
    with pytest.raises(ProcessTimeoutError, match="still running"):
        importing.go(new_scan=False)
    assert importing.calls() == []


def test_converted_sbom_is_deleted(workbench):
    workbench.client.get_workbench_version.return_value = "2024.1.0"
    path = FIXTURES / "spdx-document.rdf"
    workbench.client.scan_operations.start_sbom_import.side_effect = RuntimeError("boom")
    with pytest.raises(WorkbenchAgentError):
        workbench.run("import-sbom", "--path", str(path))
    assert path.exists()
    assert not list(workbench.temp.iterdir())
