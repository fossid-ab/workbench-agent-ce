"""Finds or creates the scan that a command writes to, and waits until it is free."""

from __future__ import annotations

import argparse
import logging
from typing import TYPE_CHECKING, NamedTuple, Sequence

from workbench_agent.utilities.pre_flight_checks import Operation, wait_until_idle
from workbench_agent.utilities.resolve_project_scan import find_or_create_project_and_scan
from workbench_agent.utilities.section import print_section

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")


class TargetScan(NamedTuple):
    """The scan that a command writes to."""

    project_code: str
    scan_code: str
    is_new: bool


def prepare_scan(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    operations: Sequence[Operation],
    *,
    import_from_report: bool = False,
) -> TargetScan:
    """Find or create the scan. In an existing one, wait for ``operations`` to end."""
    print_section("Project and Scan Checks")
    scan = TargetScan(
        *find_or_create_project_and_scan(client, params, import_from_report=import_from_report)
    )
    if scan.is_new:
        logger.debug("Skipping idle checks - new scan is guaranteed to be idle")
    else:
        print_section("Pre-Flight Checks")
        wait_until_idle(client, scan.scan_code, params, operations)
    return scan
