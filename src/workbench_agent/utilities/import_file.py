"""Imports a file with dependencies or an SBOM into a scan."""

from __future__ import annotations

import argparse
import logging
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Iterator

from workbench_agent.api.exceptions import ProcessError
from workbench_agent.exceptions import WorkbenchAgentError
from workbench_agent.utilities.interrupts import cancel_on_interrupt
from workbench_agent.utilities.pre_flight_checks import (
    DEPENDENCY_ANALYSIS,
    REPORT_IMPORT,
    Operation,
)

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")

#: An import takes seconds, so it is checked more often than a scan.
POLL_INTERVAL_SEC = 3


@dataclass(frozen=True)
class ImportKind:
    """What is imported, and the Workbench calls for it."""

    #: As used within a sentence, and at the start of one.
    name: str
    title: str
    operation: Operation
    #: Name of the operation when it is cancelled.
    process_type: str
    upload: Callable[["WorkbenchClient", str, str], Any]
    start: Callable[["WorkbenchClient", str], Any]


DEPENDENCIES = ImportKind(
    name="dependency analysis",
    title="Dependency Analysis",
    operation=DEPENDENCY_ANALYSIS,
    process_type="DEPENDENCY_ANALYSIS",
    upload=lambda client, scan, path: client.scan_content.upload_da_results(
        scan_code=scan, path=path
    ),
    start=lambda client, scan: client.scan_operations.start_da_import(scan_code=scan),
)
SBOM = ImportKind(
    name="SBOM",
    title="SBOM",
    operation=REPORT_IMPORT,
    process_type="REPORT_IMPORT",
    upload=lambda client, scan, path: client.scan_content.upload_sbom_file(
        scan_code=scan, path=path
    ),
    start=lambda client, scan: client.scan_operations.start_sbom_import(scan_code=scan),
)


def import_file(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    scan_code: str,
    kind: ImportKind,
    path: str,
    *,
    wait: bool = True,
) -> None:
    """
    Upload the file, start the import and wait for it.

    Raises:
        ProcessError: Workbench could not import the file, or did not finish in time.
        WorkbenchAgentError: A request failed.
    """
    print(f"\nUploading {kind.name} file...")
    with _explained(f"Failed to upload {kind.name} file"):
        kind.upload(client, scan_code, path)

    with cancel_on_interrupt(client, scan_code, kind.process_type, enabled=wait):
        with _explained(f"Failed to start {kind.name} import"):
            kind.start(client, scan_code)
        if not wait:
            print(f"{kind.title} import started. Not waiting for it to complete (--no-wait).")
            return
        print(f"Waiting for {kind.title} import to complete...")
        with _explained(f"Error during {kind.name} import"):
            result = kind.operation.check(client.status_check)(
                scan_code,
                wait=True,
                wait_retry_count=params.scan_number_of_tries,
                wait_retry_interval=POLL_INTERVAL_SEC,
            )
    if result.is_failed:
        reason = f": {result.error_message}" if result.error_message else ""
        outcome = "was cancelled" if result.status == "CANCELLED" else "failed"
        raise ProcessError(f"{kind.title} import {outcome} in Workbench{reason}")
    print(f"✓ {kind.title} import completed successfully.")


@contextmanager
def _explained(message: str) -> Iterator[None]:
    """Say which step an error comes from. An import that did not finish says so itself."""
    try:
        yield
    except ProcessError:
        raise
    except Exception as e:
        logger.debug("%s", message, exc_info=True)
        raise WorkbenchAgentError(f"{message}: {e}", details={"error": str(e)}) from e
