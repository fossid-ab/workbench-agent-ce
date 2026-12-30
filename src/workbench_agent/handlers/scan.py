"""Handler for the ``scan`` command."""

import argparse
from typing import TYPE_CHECKING

from workbench_agent.utilities.error_handling import handler_error_wrapper
from workbench_agent.utilities.pre_flight_checks import UPLOAD_OPERATIONS
from workbench_agent.utilities.prepare_scan import prepare_scan
from workbench_agent.utilities.scan_content import extract_archives, upload_content
from workbench_agent.utilities.scan_workflows import execute_scan_workflow
from workbench_agent.utilities.section import print_section
from workbench_agent.utilities.upload_data_prep import prepare_scan_target

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient


@handler_error_wrapper
def handle_scan(client: "WorkbenchClient", params: argparse.Namespace) -> bool:
    """Upload the source in ``--path`` and scan it."""
    print_section(f"Running {params.command.upper()} Command")
    scan = prepare_scan(client, params, UPLOAD_OPERATIONS)

    print_section("Preparing Scan Target")
    with prepare_scan_target(params.path, require_files=True) as archive:
        upload_content(client, scan, archive, keep_existing=params.incremental_upload)
    extract_archives(client, params, scan.scan_code)

    print_section("Running Scans")
    return execute_scan_workflow(
        client, params, scan.scan_code, target_project_code=scan.project_code
    )
