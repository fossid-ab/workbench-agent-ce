"""Puts content into a scan: uploads it, and unpacks the archives in it."""

from __future__ import annotations

import argparse
import logging
from typing import TYPE_CHECKING

from workbench_agent.api.exceptions import ProcessError
from workbench_agent.utilities.prepare_scan import TargetScan

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")

EXTRACTION_POLL_INTERVAL_SEC = 5


def upload_content(
    client: "WorkbenchClient",
    scan: TargetScan,
    path: str,
    *,
    name: str = "archive",
    keep_existing: bool = False,
) -> None:
    """
    Upload the file at ``path``, in place of what an existing scan holds.

    Call it when the file is ready: a run that fails before keeps the old content.
    """
    if not scan.is_new:
        if keep_existing:
            print("Incremental Upload - existing content will be kept.")
        else:
            _remove_content(client, scan.scan_code)
    print(f"Uploading {name} to Workbench...")
    client.scan_content.upload_scan_target(scan.scan_code, path)
    print("✓ Upload complete")


def _remove_content(client: "WorkbenchClient", scan_code: str) -> None:
    print("\nClearing existing scan content...")
    try:
        client.scan_content.remove_uploaded_content(scan_code, "")
        print("Successfully cleared existing scan content.")
    except Exception as e:
        logger.warning("Failed to clear existing scan content: %s", e)
        print(f"Warning: Could not clear existing scan content: {e}")
        print("Continuing with upload...")


def extract_archives(
    client: "WorkbenchClient", params: argparse.Namespace, scan_code: str, *, hint: str = ""
) -> None:
    """Unpack the uploaded archives and wait for it. ``hint`` is added to the error."""
    print("Extracting uploaded archive...")
    if not client.scan_content.extract_archives(
        scan_code=scan_code,
        recursively_extract_archives=params.recursively_extract_archives,
        jar_file_extraction=params.jar_file_extraction,
    ):
        print("No archives to extract")
        return
    result = client.status_check.check_extract_archives_status(
        scan_code,
        wait=True,
        wait_retry_count=params.scan_number_of_tries,
        wait_retry_interval=EXTRACTION_POLL_INTERVAL_SEC,
    )
    if result.status in {"FAILED", "CANCELLED"}:
        reason = result.error_message or "Archive extraction failed. Scan can not continue."
        raise ProcessError(f"Archive extraction failed for scan '{scan_code}': {reason}{hint}")
    print("✓ Archive extracted")
