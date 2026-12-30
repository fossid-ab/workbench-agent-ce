"""What ``scan``, ``blind-scan`` and ``scan-git`` do in Workbench, step by step."""

import io
import sys
import zipfile
from unittest.mock import patch

import pytest

from workbench_agent.api.exceptions import ProcessError, ProcessTimeoutError
from workbench_agent.exceptions import ValidationError, WorkbenchAgentError

TOOLBOX = ("--fossid-toolbox-path", sys.executable)
GIT = ("--git-url", "https://git.example/r.git", "--git-branch", "main")


def _run(workbench, command, *options, **state):
    source = GIT if command == "scan-git" else ("--path", str(workbench.source))
    toolbox = TOOLBOX if command == "blind-scan" else ()
    return workbench.run(command, *source, *toolbox, *options, **state)


STEPS = {
    "scan": ["upload_scan_target", "extract_archives", "start_scan"],
    "blind-scan": ["upload_scan_target", "start_scan"],
    "scan-git": ["download_git_and_wait", "remove_uploaded_content", "start_scan"],
}


@pytest.mark.parametrize("command", STEPS)
def test_new_scan(workbench, command):
    assert _run(workbench, command) is True
    assert workbench.calls() == STEPS[command]
    assert not list(workbench.temp.iterdir())


@pytest.mark.parametrize("command", ["scan", "blind-scan"])
def test_existing_content_is_removed(workbench, command):
    assert _run(workbench, command, new_scan=False) is True
    assert workbench.calls() == ["remove_uploaded_content", *STEPS[command]]
    workbench.client.scan_content.remove_uploaded_content.assert_called_once_with("S1", "")


@pytest.mark.parametrize("command", ["scan", "blind-scan"])
def test_content_that_cannot_be_removed(workbench, command, capsys):
    workbench.client.scan_content.remove_uploaded_content.side_effect = RuntimeError("busy")
    assert _run(workbench, command, new_scan=False) is True
    assert "start_scan" in workbench.calls()
    assert "Could not clear existing scan content: busy" in capsys.readouterr().out


def test_incremental_upload_keeps_the_content(workbench, capsys):
    assert _run(workbench, "scan", "--incremental-upload", new_scan=False) is True
    assert workbench.calls() == STEPS["scan"]
    assert "existing content will be kept" in capsys.readouterr().out


def test_a_new_scan_has_no_content_to_remove(workbench, capsys):
    assert _run(workbench, "scan", "--incremental-upload") is True
    assert workbench.calls() == STEPS["scan"]
    assert "will be kept" not in capsys.readouterr().out


def test_content_is_kept_when_the_archive_cannot_be_created(workbench):
    create = "workbench_agent.utilities.upload_data_prep.UploadArchivePrep.create_zip_archive"
    with patch(create, side_effect=OSError("disk full")):
        with pytest.raises(WorkbenchAgentError, match="disk full"):
            _run(workbench, "scan", new_scan=False)
    assert workbench.calls() == []


@pytest.mark.parametrize("options", [(), ("--incremental-upload",)])
@pytest.mark.parametrize("left_out", ["nothing there", "ignored", "installed packages"])
def test_no_files_to_scan(workbench, left_out, options):
    source = workbench.source
    (source / "main.c").unlink()
    if left_out == "ignored":
        (source / ".gitignore").write_text("*.c\n.gitignore\n")
        (source / "a.c").write_text("int a;")
    elif left_out == "installed packages":
        (source / "node_modules").mkdir()
        (source / "node_modules" / "i.js").write_text("x")
    with pytest.raises(ValidationError, match="No source files were left to scan") as error:
        _run(workbench, "scan", *options, new_scan=False)
    assert workbench.calls() == []
    assert "--exclude" not in str(error.value)
    assert ("node_modules" in str(error.value)) == (left_out == "installed packages")
    assert not list(workbench.temp.iterdir())


def test_git_metadata_is_removed(workbench):
    _run(workbench, "scan-git", new_scan=False)
    workbench.client.scan_content.remove_uploaded_content.assert_called_once_with("S1", ".git/")


def test_git_metadata_that_cannot_be_removed(workbench):
    workbench.client.scan_content.remove_uploaded_content.side_effect = RuntimeError("busy")
    assert _run(workbench, "scan-git") is True


def test_uploads(workbench):
    _run(workbench, "scan")
    ((_, archive),) = workbench.uploads
    assert zipfile.ZipFile(io.BytesIO(archive)).namelist() == ["main.c"]


@pytest.mark.parametrize(
    "options, manifests, licenses",
    [
        ([], False, True),
        (["--run-dependency-analysis"], True, True),
        (["--skip-lac-extraction"], False, False),
    ],
)
def test_hash_options(workbench, options, manifests, licenses):
    _run(workbench, "blind-scan", *options)
    assert workbench.hash_options == {
        "run_dependency_analysis": manifests,
        "enable_lac_extraction": licenses,
    }


def test_invalid_hashes_change_nothing_in_workbench(workbench):
    broken = workbench.source / "own.fossid"
    broken.write_text("not json\n")
    with pytest.raises(Exception, match="own.fossid|JSON|json"):
        workbench.run("blind-scan", "--path", str(broken), new_scan=False)
    assert workbench.calls() == []


@pytest.mark.parametrize("name", ["FAILED", "CANCELLED"])
def test_failed_extraction(workbench, name):
    workbench.results["check_extract_archives_status"] = [workbench.status(name, "bad zip")]
    with pytest.raises(ProcessError, match="'S1': bad zip"):
        _run(workbench, "scan")
    assert "start_scan" not in workbench.calls()


def test_nothing_to_extract(workbench, capsys):
    workbench.client.scan_content.extract_archives.return_value = False
    assert _run(workbench, "scan") is True
    assert "No archives to extract" in capsys.readouterr().out
    assert "check_extract_archives_status" not in dict(workbench.waits)


@pytest.mark.parametrize("name", ["FAILED", "CANCELLED"])
def test_failed_clone(workbench, name):
    workbench.client.scan_content.download_git_and_wait.return_value = workbench.status(
        name, "no access"
    )
    with pytest.raises(WorkbenchAgentError, match="Failed to clone Git repository: no access"):
        _run(workbench, "scan-git")
    assert workbench.calls() == ["download_git_and_wait"]


def test_clone_that_raises(workbench):
    workbench.client.scan_content.download_git_and_wait.side_effect = RuntimeError("no route")
    with pytest.raises(WorkbenchAgentError, match="Failed to clone Git repository: no route"):
        _run(workbench, "scan-git")


BUSY = {
    "scan": "check_extract_archives_status",
    "blind-scan": "check_scan_status",
    "scan-git": "check_git_clone_status",
}


@pytest.mark.parametrize("command, check", BUSY.items())
def test_waits_for_an_operation_that_is_running(workbench, command, check):
    workbench.results[check] = [workbench.status("RUNNING"), workbench.status()]
    assert _run(workbench, command, new_scan=False) is True
    assert workbench.waits[0] == (check, 30)


@pytest.mark.parametrize("command, check", BUSY.items())
def test_stops_when_an_operation_does_not_end(workbench, command, check):
    workbench.results[check] = [workbench.status("RUNNING"), ProcessTimeoutError("still running")]
    with pytest.raises(ProcessTimeoutError, match="still running"):
        _run(workbench, command, new_scan=False)
    assert workbench.calls() == []


@pytest.mark.parametrize("command, check", BUSY.items())
def test_a_status_that_cannot_be_read_is_skipped(workbench, command, check):
    workbench.results[check] = [RuntimeError("not supported"), workbench.status()]
    assert _run(workbench, command, new_scan=False) is True


@pytest.mark.parametrize("command", STEPS)
def test_without_waiting(workbench, command):
    assert _run(workbench, command, "--no-wait", "--run-dependency-analysis") is True
    assert workbench.calls() == STEPS[command]
    assert "check_scan_status" not in dict(workbench.waits)


def test_the_retry_uses_the_options_of_the_scan(workbench):
    workbench.results["check_scan_status"] = [
        workbench.status("FAILED", "lost"),
        workbench.status(),
    ]
    options = ["--signature-scan-type", "project", "--limit", "7", "--reuse-my-identifications"]
    assert _run(workbench, "scan", *options) is True
    operations = workbench.client.scan_operations
    first = dict(operations.start_scan.call_args.kwargs)
    assert first.pop("scan_failed_only") is False
    assert (first["use_projectscan"], first["limit"]) == (True, 7)
    assert first["id_reuse_type"] == "only_me"
    assert operations.scan_failed_files.call_args.kwargs == first


@pytest.mark.parametrize(
    "options, kb, da, expected",
    [
        ([], "FAILED", "FINISHED", False),
        ([], "CANCELLED", "FINISHED", False),
        (["--run-dependency-analysis"], "FINISHED", "FAILED", True),
        (["--dependency-analysis-only"], "FAILED", "FAILED", False),
        (["--dependency-analysis-only"], "FAILED", "FINISHED", True),
    ],
)
def test_result_of_the_command(workbench, options, kb, da, expected):
    workbench.results["check_scan_status"] = [workbench.status(kb)]
    workbench.results["check_dependency_analysis_status"] = [workbench.status(da)]
    assert _run(workbench, "scan", *options) is expected
