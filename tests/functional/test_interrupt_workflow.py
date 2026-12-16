"""
Functional test for interruption: SIGTERM stops the agent and cancels its scan.
"""

import os
import re
import signal
import subprocess
import time

import pytest

from tests.functional.cli_helpers import assert_delete_scan_succeeded, run_delete_scan_workbench
from workbench_agent.api import WorkbenchClient


@pytest.mark.functional
@pytest.mark.requires_workbench
@pytest.mark.skipif(os.name == "nt", reason="POSIX signals")
def test_sigterm_cancels_the_running_scan(workbench_config, project_name, unique_scan_name):
    command = ["workbench-agent", "scan-git", "--project-name", project_name]
    command += ["--scan-name", unique_scan_name, "--git-branch", "main", "--git-depth", "1"]
    command += ["--git-url", "https://github.com/fossid-ab/workbench-agent"]
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env={**os.environ, "PYTHONUNBUFFERED": "1"},
    )
    out = ""
    try:
        for line in process.stdout:
            out += line
            if "Waiting for SCAN" in line:
                break
        process.send_signal(signal.SIGTERM)
        out += process.communicate(timeout=60)[0]

        assert process.returncode == 143, out
        assert "Workbench was asked to cancel the scan." in out

        scan_code = re.search(r"Scan '([^']+)' status:", out)
        if scan_code:  # Printed on the first status check, which the signal may beat.
            client = WorkbenchClient(
                os.environ["WORKBENCH_URL"],
                os.environ["WORKBENCH_USER"],
                os.environ["WORKBENCH_TOKEN"],
            )
            for _ in range(30):
                status = client.status_check.check_scan_status(scan_code.group(1))
                if not status.is_active:
                    break
                time.sleep(2)
            assert not status.is_active, f"Scan still {status.status} a minute after the cancel"
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        deleted = run_delete_scan_workbench(project_name, unique_scan_name)
        assert_delete_scan_succeeded(deleted, project_name, unique_scan_name)
