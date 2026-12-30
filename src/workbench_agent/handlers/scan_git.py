"""Handler for the ``scan-git`` command."""

import argparse
import logging
from typing import TYPE_CHECKING

from workbench_agent.exceptions import WorkbenchAgentError
from workbench_agent.utilities.error_handling import handler_error_wrapper
from workbench_agent.utilities.pre_flight_checks import GIT_OPERATIONS
from workbench_agent.utilities.prepare_scan import prepare_scan
from workbench_agent.utilities.scan_workflows import execute_scan_workflow
from workbench_agent.utilities.section import print_section

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")

CLONE_POLL_INTERVAL_SEC = 3


@handler_error_wrapper
def handle_scan_git(client: "WorkbenchClient", params: argparse.Namespace) -> bool:
    """Let Workbench clone a Git repository, and scan it."""
    print_section(f"Running {params.command.upper()} Command")
    scan = prepare_scan(client, params, GIT_OPERATIONS)

    print_section("Cloning the Target Repo")
    _clone(client, params, scan.scan_code)
    _remove_git_metadata(client, scan.scan_code)

    print_section("Running Scans")
    return execute_scan_workflow(
        client, params, scan.scan_code, target_project_code=scan.project_code
    )


def _clone(client: "WorkbenchClient", params: argparse.Namespace, scan_code: str) -> None:
    print("Starting Git Clone...")
    try:
        result = client.scan_content.download_git_and_wait(
            scan_code,
            wait_retry_count=params.scan_number_of_tries,
            wait_retry_interval=CLONE_POLL_INTERVAL_SEC,
        )
    except Exception as e:
        logger.debug("Could not clone the repository for '%s'", scan_code, exc_info=True)
        raise WorkbenchAgentError(
            f"Failed to clone Git repository: {e}", details={"error": str(e)}
        ) from e
    if result.is_failed:
        reason = result.error_message or result.status
        raise WorkbenchAgentError(f"Failed to clone Git repository: {reason}")
    print("Git Clone Completed.")


def _remove_git_metadata(client: "WorkbenchClient", scan_code: str) -> None:
    print("\nRemoving .git directory to optimize scan...")
    try:
        if client.scan_content.remove_uploaded_content(scan_code, ".git/"):
            print("Successfully removed .git directory.")
    except Exception as e:
        logger.warning("Error removing .git directory: %s", e)
        print(f"Warning: Error removing .git directory: {e}. Continuing with scan...")
