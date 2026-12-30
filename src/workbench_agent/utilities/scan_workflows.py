"""
Scan workflow orchestration utilities.

This module exposes a single public entry point:
- execute_scan_workflow(): called by all scan handlers after their
  setup phase (upload, git clone, or hash generation).
"""

import argparse
import logging
from typing import TYPE_CHECKING, Any, Dict, NamedTuple, Optional

from workbench_agent.api.utils.process_waiter import StatusResult
from workbench_agent.utilities.interrupts import cancel_on_interrupt
from workbench_agent.utilities.post_scan_summary import print_scan_summary
from workbench_agent.utilities.resolve_id_reuse import resolve_id_reuse

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")


def create_scan_progress_callback(scan_code: str):
    """
    Terminal progress callback for KB scan wait loops.

    Prints detailed status on changes or periodic intervals, and dots
    between updates.
    """

    class ScanProgressTracker:
        def __init__(self):
            self.last_status = None
            self.last_state = None
            self.last_step = None

        def callback(self, status_result, attempt, max_tries):
            raw_data = status_result.raw_data
            current_state = raw_data.get("state", "")
            current_step = raw_data.get("current_step", "")
            percentage = raw_data.get("percentage_done", "")
            total_files = raw_data.get("total_files", 0)
            current_file = raw_data.get("current_file", 0)

            should_print = (
                attempt == 1
                or attempt % 10 == 0
                or status_result.status != self.last_status
                or current_state != self.last_state
                or current_step != self.last_step
            )

            if should_print:
                msg = f"\nScan '{scan_code}' status: {status_result.status}"
                if current_state:
                    msg += f" ({current_state})"
                if total_files and int(total_files) > 0:
                    msg += f" - File {current_file}/{total_files}"
                    if percentage:
                        msg += f" ({percentage})"
                elif percentage:
                    msg += f" - Progress: {percentage}"
                if current_step:
                    msg += f" - Step: {current_step}"
                msg += f". Attempt {attempt}/{max_tries}"
                print(msg, end="", flush=True)

                self.last_status = status_result.status
                self.last_state = current_state
                self.last_step = current_step
            else:
                print(".", end="", flush=True)

    tracker = ScanProgressTracker()
    return tracker.callback


def _wait_for_kb_scan(
    client: "WorkbenchClient",
    scan_code: str,
    params: argparse.Namespace,
) -> StatusResult:
    result = client.status_check.check_scan_status(
        scan_code,
        wait=True,
        wait_retry_count=params.scan_number_of_tries,
        wait_retry_interval=params.scan_wait_time,
        progress_callback=create_scan_progress_callback(scan_code),
    )
    # Progress updates are printed with end="" so dots can append;
    # finish the line before the next section starts.
    print()
    return result


def _determine_scans_to_run(
    params: argparse.Namespace,
) -> Dict[str, bool]:
    """
    Decide which scans to run based on CLI parameters.

    Returns a dict with keys ``run_kb_scan`` and
    ``run_dependency_analysis``.
    """
    run_dependency_analysis = getattr(params, "run_dependency_analysis", False)
    dependency_analysis_only = getattr(params, "dependency_analysis_only", False)
    scan_operations: Dict[str, bool] = {
        "run_kb_scan": True,
        "run_dependency_analysis": False,
    }
    if run_dependency_analysis and dependency_analysis_only:
        logger.warning(
            "\nBoth --dependency-analysis-only and "
            "--run-dependency-analysis were specified. "
            "Using --dependency-analysis-only mode (skipping KB scan)."
        )
        scan_operations["run_kb_scan"] = False
        scan_operations["run_dependency_analysis"] = True
    elif dependency_analysis_only:
        scan_operations["run_kb_scan"] = False
        scan_operations["run_dependency_analysis"] = True
    elif run_dependency_analysis:
        scan_operations["run_kb_scan"] = True
        scan_operations["run_dependency_analysis"] = True
    logger.debug(f"Determined scan operations: {scan_operations}")
    return scan_operations


def _is_cancelled_scan_result(scan_result) -> bool:
    """
    Detect scans cancelled by a user, including API responses that report
    cancellation as FAILED with cancellation text in the payload.
    """
    if getattr(scan_result, "status", None) == "CANCELLED":
        return True

    raw_data = getattr(scan_result, "raw_data", {}) or {}
    cancellation_messages = [
        getattr(scan_result, "error_message", ""),
        raw_data.get("error", ""),
        raw_data.get("message", ""),
        raw_data.get("info", ""),
        raw_data.get("comment", ""),
    ]
    status_message = " ".join(str(message).lower() for message in cancellation_messages if message)
    return "cancel" in status_message


def _how_it_ended(result: StatusResult) -> str:
    """For example ``failed: out of disk space``, or ``was cancelled``."""
    if _is_cancelled_scan_result(result):
        return "was cancelled"
    return f"failed: {result.error_message}" if result.error_message else "failed"


class _Outcome(NamedTuple):
    #: False when results are incomplete.
    succeeded: bool = True
    da_completed: bool = False


def execute_scan_workflow(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    scan_code: str,
    durations: Optional[Dict[str, float]] = None,
    *,
    target_project_code: Optional[str] = None,
    emit_summary: bool = True,
) -> bool:
    """
    Run the scans that the options ask for, wait for them and print the summary.

    Every command that scans calls this after its content is in the scan. The time
    each scan took is added to ``durations``. ``emit_summary=False`` is for a caller
    that prints its own summary after later steps.

    Returns False when the KB scan, or a dependency analysis run on its own,
    did not finish: its results are incomplete.
    """
    durations = {} if durations is None else durations
    operations = _determine_scans_to_run(params)
    if operations["run_kb_scan"]:
        outcome = _run_kb_scan(
            client,
            params,
            scan_code,
            durations,
            target_project_code,
            with_da=operations["run_dependency_analysis"],
        )
    else:
        outcome = _run_dependency_analysis(client, params, scan_code, durations)

    operations["da_completed"] = outcome.da_completed
    if emit_summary:
        print_scan_summary(
            workbench=client,
            params=params,
            scan_code=scan_code,
            durations=durations,
            show_summary=_waits(params) and getattr(params, "show_summary", False),
            scan_operations=operations,
        )
    return outcome.succeeded


def _waits(params: argparse.Namespace) -> bool:
    return not getattr(params, "no_wait", False)


def _run_dependency_analysis(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    scan_code: str,
    durations: Dict[str, float],
) -> _Outcome:
    """Run the dependency analysis on its own."""
    print("Starting Dependency Analysis only (skipping KB scan)...")
    wait = _waits(params)
    with cancel_on_interrupt(client, scan_code, "DEPENDENCY_ANALYSIS", enabled=wait):
        client.scan_operations.start_da_only(scan_code)
        if not wait:
            print("Dependency Analysis has been started.")
            print("\nExiting without waiting for completion (--no-wait mode).")
            print("You can check the status later using the 'show-results' command.")
            return _Outcome()
        result = _wait_for_dependency_analysis(client, scan_code, params, durations)
    if result.is_failed:
        print(f"\n❌ Dependency Analysis {_how_it_ended(result)}.")
    return _Outcome(succeeded=not result.is_failed, da_completed=not result.is_failed)


def _run_kb_scan(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    scan_code: str,
    durations: Dict[str, float],
    target_project_code: Optional[str],
    *,
    with_da: bool,
) -> _Outcome:
    """Run the KB scan, and the dependency analysis after it when ``with_da`` is set."""
    print("Starting Scan Process...")
    options = _scan_options(client, params, target_project_code, with_da)
    wait = _waits(params)
    with cancel_on_interrupt(client, scan_code, enabled=wait):
        client.scan_operations.start_scan(
            scan_code=scan_code,
            scan_failed_only=getattr(params, "scan_failed_only", False),
            **options,
        )
        if not wait:
            print("\nKB Scan started successfully.")
            if with_da:
                print("Dependency Analysis will start when KB scan completes.")
            print("\nExiting without waiting for completion (--no-wait mode).")
            return _Outcome()

        print(f"\nWaiting for {'SCAN, DEPENDENCY_ANALYSIS' if with_da else 'SCAN'} to complete...")
        try:
            result = _wait_and_retry_once(client, params, scan_code, durations, options)
            if result.is_failed:
                print(f"\n❌ KB Scan {_how_it_ended(result)}. Results are incomplete.")
            da_completed = with_da and _dependency_analysis_completed(
                client, params, scan_code, durations
            )
            return _Outcome(succeeded=not result.is_failed, da_completed=da_completed)
        except Exception as e:
            logger.error(f"Error waiting for processes: {e}", exc_info=True)
            print(f"\nError: Process failed: {e}")
            return _Outcome(succeeded=False)


def _scan_options(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    target_project_code: Optional[str],
    with_da: bool,
) -> Dict[str, Any]:
    """The options of a KB scan, which its retry must use too."""
    id_reuse_type, id_reuse_specific_code = resolve_id_reuse(
        client, params, target_project_code=target_project_code
    )
    return {
        "limit": params.limit,
        "sensitivity": params.sensitivity,
        "autoid_file_licenses": params.autoid_file_licenses,
        "autoid_file_copyrights": params.autoid_file_copyrights,
        "autoid_pending_ids": params.autoid_pending_ids,
        "delta_scan": params.delta_scan,
        "id_reuse_type": id_reuse_type,
        "id_reuse_specific_code": id_reuse_specific_code,
        "run_dependency_analysis": with_da,
        "replace_existing_identifications": getattr(
            params, "replace_existing_identifications", False
        ),
        "full_file_only": getattr(params, "full_file_only", False),
        "advanced_match_scoring": getattr(params, "advanced_match_scoring", True),
        "match_filtering_threshold": getattr(params, "match_filtering_threshold", None),
        "scan_host": getattr(params, "scan_host", None),
        "use_projectscan": getattr(params, "use_projectscan", False),
    }


def _wait_and_retry_once(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    scan_code: str,
    durations: Dict[str, float],
    options: Dict[str, Any],
) -> StatusResult:
    """Wait for the KB scan. If it fails, scan the failed files once more."""
    result = _wait_for_kb_scan(client, scan_code, params)
    durations["kb_scan"] = result.duration or 0.0
    if not result.is_failed or _is_cancelled_scan_result(result):
        return result

    logger.warning(
        f"KB Scan '{scan_code}' ended in {result.status}. Attempting one "
        "automatic retry with scan_failed_only=True."
    )
    client.scan_operations.scan_failed_files(scan_code=scan_code, **options)
    result = _wait_for_kb_scan(client, scan_code, params)
    durations["kb_scan"] += result.duration or 0.0
    if result.is_failed:
        logger.error(f"KB Scan '{scan_code}' failed again after retry (status={result.status}).")
        print(f"\nKB Scan still {result.status} after retry.")
    return result


def _wait_for_dependency_analysis(
    client: "WorkbenchClient",
    scan_code: str,
    params: argparse.Namespace,
    durations: Dict[str, float],
) -> StatusResult:
    print("\nWaiting for Dependency Analysis to complete...")
    result = client.status_check.check_dependency_analysis_status(
        scan_code,
        wait=True,
        wait_retry_count=params.scan_number_of_tries,
        wait_retry_interval=params.scan_wait_time,
    )
    durations["dependency_analysis"] = result.duration or 0.0
    return result


def _dependency_analysis_completed(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    scan_code: str,
    durations: Dict[str, float],
) -> bool:
    """Wait for the one after a KB scan. Its failure does not discard the KB results."""
    try:
        result = _wait_for_dependency_analysis(client, scan_code, params, durations)
    except Exception as e:
        logger.warning(f"Error in dependency analysis: {e}")
        print(f"\nWarning: Error waiting for dependency analysis: {e}")
        return False
    if result.is_failed:
        print(f"\n⚠️ Warning: Dependency Analysis {_how_it_ended(result)}.")
    return not result.is_failed
