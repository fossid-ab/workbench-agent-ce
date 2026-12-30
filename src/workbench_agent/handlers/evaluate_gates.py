# workbench_agent/handlers/evaluate_gates.py

"""
``evaluate-gates``: whether a scan passes the gates, for CI.

The gates themselves are in ``workbench_agent.services.gates``, one module each;
this handler only runs them: it finds the scan, waits for it to be idle, reads
every gate, puts the results together, prints them and, with ``--annotate``,
hands them to an annotator.
"""

import argparse
import logging
import os
from typing import TYPE_CHECKING, Any, Dict, Optional, Tuple, Type

from workbench_agent.api.exceptions import (
    ApiError,
    NetworkError,
    ProcessError,
    ProcessTimeoutError,
)
from workbench_agent.services.annotators import (
    MODE_DETAILED,
    MODE_SUMMARY,
    Annotator,
    resolve_annotator,
    run_annotator,
)
from workbench_agent.services.annotators.console import print_results
from workbench_agent.services.gate_results.model import (
    GATE_LABELS,
    STATUS_FAILED,
    GateResults,
    Target,
)
from workbench_agent.services.gates import GateOptions, GateRead, GateRun
from workbench_agent.services.gates.results import (
    add_details,
    build_summary,
    look_up_details,
    read_gates,
)
from workbench_agent.utilities.error_handling import handler_error_wrapper
from workbench_agent.utilities.pre_flight_checks import (
    evaluate_gates_pre_flight_check,
)
from workbench_agent.utilities.resolve_project_scan import resolve_project_and_scan
from workbench_agent.utilities.section import print_section

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")


def _workbench_links(client: "WorkbenchClient", scan_info: Dict[str, Any], scan_id: int) -> Any:
    """The scan's Workbench pages; ``None`` when they cannot be built."""
    try:
        project_id = scan_info.get("project_id")
        return client.links.workbench_links(
            scan_id, project_id=int(project_id) if project_id else None
        )
    except Exception as e:  # links are never worth failing the run for
        logger.debug("Failed to generate Workbench links: %s", e)
        return None


def _annotator(params: "argparse.Namespace") -> Tuple[Optional[Type[Annotator]], str]:
    """The ``--annotate`` annotator and its mode; none, in ``summary`` mode, without it."""
    if not getattr(params, "annotate", None):
        return None, MODE_SUMMARY
    return resolve_annotator(params.annotate, getattr(params, "annotation_mode", None), os.environ)


def _with_details(
    run: GateRun,
    reads: Dict[str, GateRead],
    results: GateResults,
    annotator: Type[Annotator],
    workbench_links: Any,
) -> Tuple[Optional[GateResults], str]:
    """
    ``results`` with the findings that fail the job, in ``detailed`` mode. If they
    cannot be built, the annotator runs in ``summary`` mode: a report without them
    would look as if everything were fixed. ``None`` when it has no such mode.
    """
    if not run.options.can_fail:
        print(
            "\nNote: Annotations have no details: they list what fails the job, and no "
            "--fail-on-* option is given."
        )
        return results, MODE_DETAILED
    try:
        details = look_up_details(run, reads)
        detailed = add_details(
            results,
            reads=reads,
            options=run.options,
            details=details,
            workbench_links=workbench_links,
            source_root=run.source_root,
        )
        return detailed, MODE_DETAILED
    except Exception as e:  # extra output must never change the gate result
        logger.debug("Failed to build the findings", exc_info=True)
        if MODE_SUMMARY not in annotator.modes:
            print(f"\n⚠️ Warning: No annotations: details not built: {e}")
            return None, MODE_DETAILED
        print(f"\n⚠️ Warning: Annotations have no details: {e}")
        return results, MODE_SUMMARY


def _for_console(
    run: GateRun,
    reads: Dict[str, GateRead],
    results: Optional[GateResults],
    summary: GateResults,
    workbench_links: Any,
) -> GateResults:
    """
    What the console prints: the findings that fail the job, as detailed as the
    run made them. Without ``detailed`` mode they come from the gates' reads alone,
    so they cost no Workbench call.
    """
    if results is not None and results.findings:
        return results
    try:
        return add_details(
            summary,
            reads=reads,
            options=run.options,
            workbench_links=workbench_links,
            source_root=run.source_root,
        )
    except Exception:  # the console still has the summary
        logger.debug("Failed to build the findings for the console", exc_info=True)
        return summary


def _print_reads(reads: Dict[str, GateRead], passed: bool) -> None:
    """The console without ``GateResults``: each gate's outcome and count."""
    for gate, read in reads.items():
        outcome = (
            "could not be checked"
            if read.status == STATUS_FAILED
            else ("passes" if read.passed else "fails")
        )
        print(f"{GATE_LABELS.get(gate, gate)}: {outcome} ({read.count})")
    print(f"Overall Gate Status: {'✅ PASSED' if passed else '❌ FAILED'}")


@handler_error_wrapper
def handle_evaluate_gates(client: "WorkbenchClient", params: "argparse.Namespace") -> bool:
    """
    Whether the scan passes its gates: pending files, license policy warnings,
    vulnerabilities and component approvals (Workbench 2026.3.0+). Each gate fails
    only when its ``--fail-on-*`` option is given; otherwise it only reports.

    Returns ``True`` when every gate passes. What is printed, written or annotated
    never changes that.
    """
    print_section(f"Running {params.command.upper()} Command")

    print("Resolving scan for gate evaluation...")
    targets = resolve_project_and_scan(client, params, allow_create=False)
    scan_code = targets.scan_code
    scan_info = targets.scan_info or client.scans.get_information(scan_code)
    scan_id = int(scan_info.get("id", scan_info.get("scan_id", 0)))

    try:
        not_scanned = evaluate_gates_pre_flight_check(client, scan_code, params)
    except (ProcessError, ProcessTimeoutError, ApiError, NetworkError) as e:
        print(f"\n❌ Gate Evaluation Failed: Could not verify scan completion: {e}")
        return False

    workbench_links = _workbench_links(client, scan_info, scan_id)
    run = GateRun(client, targets.project_code, scan_code, GateOptions.from_params(params))

    print("\nChecking the gates...")
    reads = read_gates(run)
    passed = all(read.passed for read in reads.values())

    annotator, mode = _annotator(params)
    try:
        summary = build_summary(
            reads=reads,
            project=Target(name=getattr(params, "project_name", None) or "", code=run.project_code),
            scan=Target(
                name=getattr(params, "scan_name", None) or "", code=scan_code, id=scan_id or None
            ),
            overall_passed=passed,
            workbench_links=workbench_links,
            workbench_url=client.api_url.replace("/api.php", "").rstrip("/"),
            workbench_version=client.get_workbench_version(),
            not_scanned=not_scanned,
        )
    except Exception as e:  # extra output must never change the gate result
        logger.debug("Failed to build the gate results", exc_info=True)
        print(f"\n⚠️ Warning: Gate results not built, so no annotations: {e}")
        _print_reads(reads, passed)
        return passed

    results: Optional[GateResults] = summary
    if annotator is not None and mode == MODE_DETAILED:
        results, mode = _with_details(run, reads, summary, annotator, workbench_links)

    print_results(_for_console(run, reads, results, summary, workbench_links))
    if annotator is not None and results is not None:
        path = getattr(params, "annotation_file_path", None)
        run_annotator(results, annotator, mode, path, os.environ)
    return passed
