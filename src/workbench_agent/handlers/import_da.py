"""Handler for the ``import-da`` command."""

import argparse
from typing import TYPE_CHECKING

from workbench_agent.utilities.error_handling import handler_error_wrapper
from workbench_agent.utilities.import_file import DEPENDENCIES, import_file
from workbench_agent.utilities.post_import_summary import print_import_summary
from workbench_agent.utilities.pre_flight_checks import DEPENDENCY_ANALYSIS
from workbench_agent.utilities.prepare_scan import prepare_scan
from workbench_agent.utilities.section import print_section

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient


@handler_error_wrapper
def handle_import_da(client: "WorkbenchClient", params: argparse.Namespace) -> bool:
    """Import the dependency analysis results in ``--path`` into a scan."""
    print_section(f"Running {params.command.upper()} Command")
    scan = prepare_scan(client, params, [DEPENDENCY_ANALYSIS])

    print_section("Importing Dependency Analysis")
    import_file(client, params, scan.scan_code, DEPENDENCIES, params.path)

    print_import_summary(
        client,
        params,
        scan.scan_code,
        True,
        show_summary=getattr(params, "show_summary", False),
    )
    return True
