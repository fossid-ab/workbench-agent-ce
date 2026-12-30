"""
Pre-flight check utilities for ensuring scans are idle before operations.

These functions help handlers avoid impacting running operations.
"""

import argparse
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Dict, List, Sequence

from workbench_agent.api.exceptions import ProcessError, ProcessTimeoutError
from workbench_agent.api.utils.process_waiter import StatusResult
from workbench_agent.services.gate_results.model import SOURCE_DEPENDENCIES, SOURCE_FILES

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient
    from workbench_agent.api.services.status_check_service import StatusCheckService

logger = logging.getLogger("workbench-agent")


@dataclass(frozen=True)
class Operation:
    """Something that Workbench can be doing with a scan."""

    name: str
    check: Callable[["StatusCheckService"], Callable[..., StatusResult]]


EXTRACTION = Operation("Archive Extraction", lambda s: s.check_extract_archives_status)
GIT_CLONE = Operation("Git Clone", lambda s: s.check_git_clone_status)
KB_SCAN = Operation("Scan", lambda s: s.check_scan_status)
DEPENDENCY_ANALYSIS = Operation("Dependency Analysis", lambda s: s.check_dependency_analysis_status)
REPORT_IMPORT = Operation("Report Import", lambda s: s.check_report_import_status)

# What a command can disturb, by how it changes the content of the scan.
UPLOAD_OPERATIONS = (EXTRACTION, KB_SCAN, DEPENDENCY_ANALYSIS)
HASH_OPERATIONS = (KB_SCAN, DEPENDENCY_ANALYSIS)
GIT_OPERATIONS = (GIT_CLONE, KB_SCAN, DEPENDENCY_ANALYSIS)


def wait_until_idle(
    client: "WorkbenchClient",
    scan_code: str,
    params: argparse.Namespace,
    operations: Sequence[Operation],
) -> None:
    """
    Wait until none of ``operations`` is running, before a command changes the scan.

    A status that cannot be read is skipped. An operation that is still running
    after the wait raises ``ProcessTimeoutError``, so it is not disturbed.
    """
    print("Ensuring the Scan is Idle...")
    for operation in operations:
        check = operation.check(client.status_check)
        try:
            if check(scan_code).is_active:
                print(
                    f"\nA prior {operation.name} operation is in progress, "
                    "waiting for it to complete."
                )
                check(
                    scan_code,
                    wait=True,
                    wait_retry_count=params.scan_number_of_tries,
                    wait_retry_interval=params.scan_wait_time,
                )
        except ProcessTimeoutError:
            raise
        except Exception as e:
            logger.debug("%s check skipped: %s", operation.name, e)


def _wait_for_kb_and_da_idle(
    client: "WorkbenchClient",
    scan_code: str,
    params: argparse.Namespace,
) -> Dict[str, StatusResult]:
    """
    Wait until KB scan and dependency analysis are idle; return how each ended.

    Shared by read-command pre-flight checks. Timeout, API, and network
    errors propagate so callers do not continue with unverified results.
    """
    print("\nEnsuring Scans are Complete...")

    results = {}
    for name, check in (
        ("KB Scan", client.status_check.check_scan_status),
        ("Dependency Analysis", client.status_check.check_dependency_analysis_status),
    ):
        status = check(scan_code)
        if status.is_active:
            print(f"{name} is still in progress, waiting for it to complete...")
            status = check(
                scan_code,
                wait=True,
                wait_retry_count=params.scan_number_of_tries,
                wait_retry_interval=params.scan_wait_time,
            )
        if status.is_failed:
            print(f"⚠️ Warning: {name} did not complete: {_why_failed(status)}")
        elif status.status == "NEW":
            print(f"{name} has not been run.")
        else:
            print(f"{name} has completed successfully.")
        results[name] = status

    logger.info("Verified scan '%s' is idle for read operations.", scan_code)
    return results


def _why_failed(status: StatusResult) -> str:
    """For example ``FAILED (The process was cancelled)``."""
    reason = f" ({status.error_message})" if status.error_message else ""
    return f"{status.status}{reason}"


def show_results_pre_flight_check(
    client: "WorkbenchClient",
    scan_code: str,
    params: argparse.Namespace,
) -> None:
    """
    Performs pre-flight checks for the show-results handler.

    Waits for KB scan and dependency analysis. Errors propagate so results
    are not fetched from an unverified scan.

    Args:
        client: The Workbench API client instance
        scan_code: Code of the scan to check
        params: Command line parameters containing:
            - scan_number_of_tries: Maximum attempts for waiting
            - scan_wait_time: Seconds to wait between attempts
    """
    _wait_for_kb_and_da_idle(client, scan_code, params)


def evaluate_gates_pre_flight_check(
    client: "WorkbenchClient",
    scan_code: str,
    params: argparse.Namespace,
) -> List[str]:
    """
    Performs pre-flight checks for the evaluate-gates handler.

    Waits for KB scan and dependency analysis. One that failed or was cancelled
    is an error: its results are incomplete, so the gates could pass on files
    that were never scanned. Errors propagate; the gates handler maps them to a
    failed command result without running gates. One that never ran is no error:
    scanning only files or only dependencies is a choice, which the gates report.

    Args:
        client: The Workbench API client instance
        scan_code: Code of the scan to check
        params: Command line parameters containing:
            - scan_number_of_tries: Maximum attempts for waiting
            - scan_wait_time: Seconds to wait between attempts

    Returns:
        What was never scanned: ``files``, ``dependencies``, both or neither

    Raises:
        ProcessError: If the KB scan or dependency analysis failed or was cancelled
        ProcessTimeoutError: If scan processes don't complete in time
        ApiError: If API operations fail
        NetworkError: If network operations fail
    """
    statuses = _wait_for_kb_and_da_idle(client, scan_code, params)
    for name, status in statuses.items():
        if status.is_failed:
            raise ProcessError(f"{name} ended as {_why_failed(status)}. Run it again first.")
    sources = {"KB Scan": SOURCE_FILES, "Dependency Analysis": SOURCE_DEPENDENCIES}
    return [source for name, source in sources.items() if statuses[name].status == "NEW"]


def download_reports_pre_flight_check(
    client: "WorkbenchClient",
    scan_code: str,
    params: argparse.Namespace,
) -> None:
    """
    Performs pre-flight checks for the download-reports handler.

    Waits for KB scan and dependency analysis before scan-scope reports.
    Errors propagate so reports are not generated from an unverified scan.

    Args:
        client: The Workbench API client instance
        scan_code: Code of the scan to check
        params: Command line parameters containing:
            - scan_number_of_tries: Maximum attempts for waiting
            - scan_wait_time: Seconds to wait between attempts

    Note:
        Call only for scan-scope reports. Project-scope reports do not use
        this check today.
    """
    _wait_for_kb_and_da_idle(client, scan_code, params)
