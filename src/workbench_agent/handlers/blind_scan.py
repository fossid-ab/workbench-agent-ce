"""Handler for the ``blind-scan`` command."""

import argparse
import os
from contextlib import contextmanager
from typing import TYPE_CHECKING, Iterator

from workbench_agent.utilities.error_handling import handler_error_wrapper
from workbench_agent.utilities.pre_flight_checks import HASH_OPERATIONS
from workbench_agent.utilities.prepare_scan import prepare_scan
from workbench_agent.utilities.scan_content import upload_content
from workbench_agent.utilities.scan_workflows import execute_scan_workflow
from workbench_agent.utilities.section import print_section
from workbench_agent.utilities.source_hashes import hashed_sources
from workbench_agent.utilities.toolbox_wrapper import find_toolbox, validate_fossid_file

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient


@handler_error_wrapper
def handle_blind_scan(client: "WorkbenchClient", params: argparse.Namespace) -> bool:
    """
    Scan the hashes of the source in ``--path``, without uploading the source.

    The hashes are ready and valid before Workbench is changed.
    """
    print_section(f"Running {params.command.upper()} Command")
    with _hashes(params) as hashes:
        scan = prepare_scan(client, params, HASH_OPERATIONS)
        print_section("Preparing Scan Target")
        upload_content(client, scan, hashes, name="hashes")

    print_section("Running Scans")
    return execute_scan_workflow(
        client, params, scan.scan_code, target_project_code=scan.project_code
    )


@contextmanager
def _hashes(params: argparse.Namespace) -> Iterator[str]:
    """The ``.fossid`` file that the user passed, or a temporary one for the folder."""
    if os.path.isfile(params.path) and params.path.endswith(".fossid"):
        print("Validating pre-generated .fossid file...")
        validate_fossid_file(params.path)
        print("Validation successful. Skipping hash generation.")
        yield params.path
        return
    toolbox, _ = find_toolbox(params)
    with hashed_sources(
        toolbox, params, params.path, manifests=params.run_dependency_analysis
    ) as hashes:
        yield hashes
