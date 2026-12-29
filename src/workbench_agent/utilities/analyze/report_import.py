"""Imports a Toolbox dependency report into a Workbench scan, for ``analyze``."""

from __future__ import annotations

import argparse
import logging
from typing import TYPE_CHECKING

from workbench_agent.api.exceptions import ProcessError, ProcessTimeoutError
from workbench_agent.exceptions import WorkbenchAgentError
from workbench_agent.utilities.interrupts import cancel_on_interrupt

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")


def import_dependency_report(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    scan_code: str,
    report_path: str,
) -> None:
    """Upload analyzer-result.json and wait for import-only DA."""
    print("\nImporting dependency analysis results...")
    try:
        client.scan_content.upload_da_results(scan_code=scan_code, path=report_path)
        logger.debug("Dependency analysis results uploaded for '%s'", scan_code)
    except Exception as e:
        logger.error(
            "Failed to upload dependency analysis file for '%s': %s",
            scan_code,
            e,
            exc_info=True,
        )
        raise WorkbenchAgentError(
            f"Failed to upload dependency analysis file: {e}",
            details={"error": str(e)},
        ) from e

    wait = not getattr(params, "no_wait", False)
    with cancel_on_interrupt(client, scan_code, "DEPENDENCY_ANALYSIS", enabled=wait):
        try:
            client.scan_operations.start_da_import(scan_code=scan_code)
            logger.debug("Dependency analysis import initiated for '%s'", scan_code)
        except Exception as e:
            logger.error(
                "Failed to start dependency analysis import for '%s': %s",
                scan_code,
                e,
                exc_info=True,
            )
            raise WorkbenchAgentError(
                f"Failed to start dependency analysis import: {e}",
                details={"error": str(e)},
            ) from e

        if not wait:
            print("Exiting without waiting for DA import completion (--no-wait).")
            return

        try:
            print("Waiting for Dependency Analysis import to complete...")
            client.status_check.check_dependency_analysis_status(
                scan_code,
                wait=True,
                wait_retry_count=params.scan_number_of_tries,
                wait_retry_interval=3,
            )
            print("✓ Dependency analysis imported")
        except (ProcessTimeoutError, ProcessError):
            raise
        except Exception as e:
            raise WorkbenchAgentError(
                f"Error during dependency analysis import: {e}",
                details={"error": str(e)},
            ) from e
