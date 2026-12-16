"""Signals stop the agent cleanly: exit code, message, no temp files left."""

import argparse
import os
import queue
import signal
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import MagicMock, patch

import pytest

from workbench_agent.api.clients.scans.client import ScansClient
from workbench_agent.api.exceptions import NetworkError
from workbench_agent.handlers.import_da import handle_import_da
from workbench_agent.handlers.import_sbom import handle_import_sbom
from workbench_agent.main import _report_interrupt
from workbench_agent.services.gate_results import look_up_top_matches
from workbench_agent.services.gate_results.lookups import TOP_MATCH_WORKERS
from workbench_agent.utilities.analyze.first_party import stage_filtered_tree
from workbench_agent.utilities.analyze.first_party_sources import stage_sources
from workbench_agent.utilities.interrupts import (
    CANCEL_TIMEOUT_SEC,
    Interrupted,
    cancel_on_interrupt,
    interrupt_on_signals,
)
from workbench_agent.utilities.scan_workflows import execute_scan_workflow
from workbench_agent.utilities.toolbox_wrapper import ToolboxWrapper
from workbench_agent.utilities.upload_data_prep import UploadArchivePrep

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX signals")

# The real main() and argument parser, with a handler that archives a directory
# and then waits, as scan does.
AGENT = """
import sys, time
from unittest.mock import patch
from workbench_agent import main as m
from workbench_agent.utilities.error_handling import handler_error_wrapper
from workbench_agent.utilities.upload_data_prep import prepare_scan_target

@handler_error_wrapper
def wait(client, params):
    with prepare_scan_target(SOURCE):
        try:
            print("READY", flush=True)
            time.sleep(30)
        except Exception:
            print("SWALLOWED", flush=True)
        finally:
            if SLOW_CLEANUP:
                print("CLEANING", flush=True)
                time.sleep(30)

m.COMMAND_HANDLERS[sys.argv[1]] = wait
with patch.object(m, "_create_workbench_client"):
    sys.exit(m.main())
"""


def _start(tmp_path, command="scan", slow_cleanup=False, **popen):
    source, temp = tmp_path / "src", tmp_path / "tmp"
    source.mkdir()
    temp.mkdir()
    (source / "a.c").write_text("int a;")
    argv = [command, "--api-url", "https://x.example/api.php", "--api-user", "u"]
    argv += ["--api-token", "t", "--project-name", "P", "--scan-name", "S"]
    if command == "scan":
        argv += ["--path", str(source)]
    script = AGENT.replace("SLOW_CLEANUP", str(slow_cleanup)).replace("SOURCE", repr(str(source)))
    process = subprocess.Popen(
        [sys.executable, "-c", script, *argv],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        cwd=tmp_path,
        env={**os.environ, "TMPDIR": str(temp)},
        **popen,
    )
    _read_until(process, "READY")
    return process, temp


def _read_until(process, marker):
    for line in process.stdout:
        if marker in line:
            return
    pytest.fail(f"{marker} never printed; exit code {process.wait()}")


@posix_only
@pytest.mark.parametrize("signum, code", [(signal.SIGINT, 130), (signal.SIGTERM, 143)])
def test_signal_stops_the_agent_cleanly(tmp_path, signum, code):
    process, temp = _start(tmp_path)
    assert list(temp.iterdir())

    process.send_signal(signum)
    out, _ = process.communicate(timeout=10)

    assert process.returncode == code
    assert f"Workbench Agent stopped: {signal.Signals(signum).name} received." in out
    assert "keeps running there" in out
    assert "Traceback" not in out and "SWALLOWED" not in out
    assert list(temp.iterdir()) == []


@posix_only
def test_read_only_command_does_not_mention_running_work(tmp_path):
    process, _ = _start(tmp_path, command="evaluate-gates")
    process.send_signal(signal.SIGTERM)
    out, _ = process.communicate(timeout=10)
    assert process.returncode == 143
    assert "keeps running there" not in out


@posix_only
def test_second_signal_exits_at_once(tmp_path):
    process, _ = _start(tmp_path, slow_cleanup=True)
    process.send_signal(signal.SIGINT)
    _read_until(process, "CLEANING")
    process.send_signal(signal.SIGTERM)
    process.communicate(timeout=10)
    assert process.returncode == 143


@posix_only
def test_signal_ignored_by_the_parent_stays_ignored(tmp_path):
    process, _ = _start(tmp_path, preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN))
    process.send_signal(signal.SIGINT)
    time.sleep(0.5)
    assert process.poll() is None
    process.send_signal(signal.SIGTERM)
    process.communicate(timeout=10)
    assert process.returncode == 143


def test_previous_handlers_come_back():
    before = [signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)]
    with interrupt_on_signals():
        assert signal.getsignal(signal.SIGTERM) is not before[1]
    with pytest.raises(ValueError):
        with interrupt_on_signals():
            raise ValueError
    assert [signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)] == before


def test_outside_the_main_thread_nothing_is_installed():
    ran = []

    def work():
        with interrupt_on_signals():
            ran.append(True)

    thread = threading.Thread(target=work)
    thread.start()
    thread.join()
    assert ran == [True]


# ------------------------------------- interrupted while creating a temp file


@pytest.fixture
def temp_dir(tmp_path, monkeypatch):
    temp = tmp_path / "tmp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    return temp


@pytest.fixture
def source(tmp_path):
    path = tmp_path / "src"
    path.mkdir()
    (path / "a.c").write_text("int a;")
    return str(path)


STAGE = "workbench_agent.utilities.analyze.first_party"


@pytest.mark.parametrize(
    "target, create",
    [
        ("zipfile.ZipFile.write", lambda s: UploadArchivePrep.create_zip_archive(s)),
        ("subprocess.run", lambda s: ToolboxWrapper("toolbox").generate_hashes(s)),
        ("subprocess.run", lambda s: ToolboxWrapper("toolbox").run_da_pipeline(input_path=s)),
        (f"{STAGE}_sources.os.link", lambda s: stage_sources(s, ["a.c"])),
        (f"{STAGE}.os.link", lambda s: stage_filtered_tree(s, [])),
    ],
    ids=["archive", "hashes", "dependency-analysis", "source-list", "source-tree"],
)
def test_interrupt_while_creating_leaves_nothing(temp_dir, source, target, create):
    with patch(target, side_effect=Interrupted(signal.SIGTERM)) as interrupted:
        with pytest.raises(Interrupted):
            create(source)
    interrupted.assert_called()
    assert list(temp_dir.iterdir()) == []


class _InterruptedQueue(queue.Queue):
    """A signal arrives while the main thread waits for a result."""

    def get(self, block=True, timeout=None):
        if block:
            raise Interrupted(signal.SIGINT)
        return super().get(block, timeout)


def test_interrupt_does_not_wait_for_running_lookups():
    client = MagicMock()
    calls = []
    release = threading.Event()

    def get_matches(scan_code, path):
        calls.append(path)
        release.wait(10)
        return {}

    client.identification.get_matches.side_effect = get_matches
    started = time.monotonic()
    with patch("workbench_agent.services.gate_results.lookups.SimpleQueue", _InterruptedQueue):
        with pytest.raises(Interrupted):
            look_up_top_matches(client, "S", [f"{i}.c" for i in range(100)])
    assert time.monotonic() - started < 5
    release.set()
    time.sleep(0.2)
    assert len(calls) <= TOP_MATCH_WORKERS


# ------------------------------------------- cancelling the Workbench operation


def _scan_params(**overrides):
    values = dict(
        command="scan",
        limit=10,
        sensitivity=10,
        autoid_file_licenses=False,
        autoid_file_copyrights=False,
        autoid_pending_ids=False,
        delta_scan=False,
        scan_number_of_tries=1,
        scan_wait_time=1,
        no_wait=False,
    )
    return argparse.Namespace(**{**values, **overrides})


def _run_scan(client, **overrides):
    with patch(
        "workbench_agent.utilities.scan_workflows.resolve_id_reuse", return_value=(None, None)
    ):
        execute_scan_workflow(client, _scan_params(**overrides), "S1", {}, emit_summary=False)


@pytest.mark.parametrize(
    "waiting_for, overrides, process_type",
    [
        ("check_scan_status", {}, "SCAN"),
        ("check_dependency_analysis_status", {"run_dependency_analysis": True}, "SCAN"),
        (
            "check_dependency_analysis_status",
            {"dependency_analysis_only": True},
            "DEPENDENCY_ANALYSIS",
        ),
    ],
    ids=["scan", "its-dependency-analysis", "dependency-analysis-only"],
)
def test_interrupted_wait_cancels_the_scan(waiting_for, overrides, process_type):
    client = MagicMock()
    client.status_check.check_scan_status.return_value.is_failed = False
    client.status_check.check_scan_status.return_value.duration = 1.0
    getattr(client.status_check, waiting_for).side_effect = Interrupted(signal.SIGTERM)

    with pytest.raises(Interrupted) as interrupted:
        _run_scan(client, **overrides)

    client.scan_operations.cancel.assert_called_once_with(
        "S1", process_type, timeout=CANCEL_TIMEOUT_SEC
    )
    assert "asked to cancel" in interrupted.value.outcome


@pytest.mark.parametrize(
    "handler, module, waiting_for, process_type",
    [
        (handle_import_da, "import_da", "check_dependency_analysis_status", "DEPENDENCY_ANALYSIS"),
        (handle_import_sbom, "import_sbom", "check_report_import_status", "REPORT_IMPORT"),
    ],
    ids=["import-da", "import-sbom"],
)
def test_interrupted_import_is_cancelled(handler, module, waiting_for, process_type):
    client = MagicMock()
    getattr(client.status_check, waiting_for).side_effect = Interrupted(signal.SIGINT)
    path = f"workbench_agent.handlers.{module}"
    params = argparse.Namespace(command=module, path="x.json", scan_number_of_tries=1)
    with patch(f"{path}.find_or_create_project_and_scan", return_value=("P1", "S1", True)):
        with patch("workbench_agent.handlers.import_sbom.SBOMValidator") as validator:
            validator.validate_sbom_file.return_value = ("cyclonedx", "1.6", {}, None)
            validator.prepare_sbom_for_upload.return_value = "x.json"
            with pytest.raises(Interrupted):
                handler(client, params)
    client.scan_operations.cancel.assert_called_once_with(
        "S1", process_type, timeout=CANCEL_TIMEOUT_SEC
    )


def test_no_wait_leaves_the_scan_running():
    client = MagicMock()
    client.scan_operations.start_scan.side_effect = Interrupted(signal.SIGTERM)
    with pytest.raises(Interrupted) as interrupted:
        _run_scan(client, no_wait=True)
    client.scan_operations.cancel.assert_not_called()
    assert interrupted.value.outcome is None


def test_finished_or_failed_scan_is_not_cancelled():
    client = MagicMock()
    with cancel_on_interrupt(client, "S1"):
        pass
    with pytest.raises(ValueError):
        with cancel_on_interrupt(client, "S1"):
            raise ValueError
    client.scan_operations.cancel.assert_not_called()


def test_failed_cancel_is_reported_and_still_stops(capsys):
    client = MagicMock()
    client.scan_operations.cancel.side_effect = NetworkError("timed out")
    with pytest.raises(Interrupted) as interrupted:
        with cancel_on_interrupt(client, "S1"):
            raise Interrupted(signal.SIGTERM)
    _report_interrupt(interrupted.value, argparse.Namespace(command="scan"))
    out = capsys.readouterr().out
    assert "may still be running in Workbench: timed out" in out
    assert "keeps running there" not in out
    assert interrupted.value.exit_code == 143


def test_cancel_run_request():
    api = MagicMock()
    ScansClient(api).cancel_run("S1", "REPORT_IMPORT", timeout=5)
    api._send_request.assert_called_once_with(
        {
            "group": "scans",
            "action": "cancel_run",
            "data": {"scan_code": "S1", "type": "REPORT_IMPORT"},
        },
        timeout=5,
    )
