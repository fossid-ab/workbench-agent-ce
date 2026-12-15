# workbench_agent/handlers/evaluate_gates.py

import argparse
import logging
import os
from collections import Counter
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from workbench_agent.api.exceptions import (
    ApiError,
    NetworkError,
    ProcessTimeoutError,
)
from workbench_agent.api.services.component_approval_service import (
    APPROVAL_STATUSES,
    MIN_APPROVALS_VERSION,
    approval_status,
)
from workbench_agent.services.annotators import MODE_SUMMARY, detect_annotator, get_annotator
from workbench_agent.services.gate_results import (
    GateOptions,
    GateRead,
    build_gate_results,
    write_gate_results,
)
from workbench_agent.services.gate_results.model import (
    GATE_APPROVALS,
    GATE_PENDING,
    GATE_POLICY,
    GATE_VULNERABILITIES,
    STATUS_FAILED,
    STATUS_NOT_SUPPORTED,
    STATUS_OK,
)
from workbench_agent.services.gate_results.model import GateResults as ResultsModel
from workbench_agent.services.gate_results.model import Target
from workbench_agent.utilities.error_handling import handler_error_wrapper
from workbench_agent.utilities.pre_flight_checks import (
    evaluate_gates_pre_flight_check,
)
from workbench_agent.utilities.resolve_project_scan import resolve_project_and_scan
from workbench_agent.utilities.section import print_section

logger = logging.getLogger("workbench-agent")

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

# Constants
SEVERITY_ORDER = ["critical", "high", "medium", "low"]

# Scan-level VEX states (``vuln_exp_status``) that take a vulnerability out of
# the gate: CycloneDX ``not_affected``, ``false_positive``, ``resolved`` and
# ``resolved_with_pedigree``, plus ``fixed`` from VEX imported into Workbench.
# Everything else counts, ``exploitable`` included whatever its response:
# accepting an exploitable risk is the CI/CD system's call.
VEX_SUPPRESSING_STATES = frozenset(
    {"not_affected", "false_positive", "resolved", "resolved_with_pedigree", "fixed"}
)

#: Components listed when the approvals gate fails; the rest are only counted.
APPROVAL_LIST_LIMIT = 20


@dataclass
class GateResult:
    """Data class to represent the result of a gate check."""

    passed: bool
    count: int
    message: str
    #: Vulnerabilities left out by VEX (vulnerability gate only).
    suppressed: int = 0
    #: Components per approval status (approvals gate only).
    by_status: Optional[Dict[str, int]] = None
    #: Warnings in identified files and in dependencies (policy gate only).
    by_source: Optional[Dict[str, int]] = None
    #: The gate could not run on this Workbench version.
    unsupported: bool = False
    #: The check failed with an API or network error.
    errored: bool = False
    #: What the gate read, for the gate results output: pending paths, counted
    #: vulnerability rows, or the scan's component approval rows.
    items: List[Any] = field(default_factory=list)
    #: Vulnerability rows VEX took out of the gate (vulnerability gate only).
    suppressed_items: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class GateResults:
    """Container for all gate check results."""

    pending_files: GateResult
    policy_warnings: GateResult
    vulnerabilities: GateResult
    approvals: GateResult

    @property
    def all_passed(self) -> bool:
        return (
            self.pending_files.passed
            and self.policy_warnings.passed
            and self.vulnerabilities.passed
            and self.approvals.passed
        )


def _extract_policy_count(policy_data: Any) -> int:
    """
    Extract policy warning count from API response, handling different
    response formats.

    Args:
        policy_data: The API response data

    Returns:
        int: The policy warning count
    """
    if not isinstance(policy_data, dict):
        logger.warning(f"Unexpected policy warnings data format: {policy_data}")
        return 0

    # Handle nested data structure
    if "data" in policy_data and isinstance(policy_data["data"], dict):
        return int(policy_data["data"].get("policy_warnings_total") or 0)

    # Handle flat structure with fallback
    return int(policy_data.get("policy_warnings_total", policy_data.get("total")) or 0)


def _policy_sources(policy_data: Any) -> Optional[Dict[str, int]]:
    """Warnings in identified files and in dependencies, when the counter has both."""
    if isinstance(policy_data, dict) and isinstance(policy_data.get("data"), dict):
        policy_data = policy_data["data"]
    if not isinstance(policy_data, dict):
        return None
    keys = {"files": "identified_files_with_warnings", "dependencies": "dependencies_with_warnings"}
    if not all(key in policy_data for key in keys.values()):
        return None
    try:
        return {source: int(policy_data[key] or 0) for source, key in keys.items()}
    except (TypeError, ValueError):
        return None


def _display_vulnerability_breakdown(vuln_counts: Dict[str, int]) -> None:
    """
    Display vulnerability counts by severity.

    Args:
        vuln_counts: Dictionary of severity levels to counts
    """
    total_vulns = sum(vuln_counts.values())
    print(f"\n⚠️ Warning: Found {total_vulns} vulnerabilities. By CVSS Score:")

    for severity in (*SEVERITY_ORDER, "other"):
        if vuln_counts[severity] > 0:
            print(f" - {severity.upper()}: {vuln_counts[severity]}")


def _vex_state(vuln: Dict[str, Any]) -> str:
    """The row's scan-level VEX state, normalized; empty when it has none."""
    return str(vuln.get("vuln_exp_status") or "").strip().lower()


def _split_by_vex(
    vulnerabilities: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], Counter]:
    """
    Separate rows whose VEX state suppresses them from the rows the gate counts.

    Returns ``(counted_rows, suppressed_counts_by_state)``.
    """
    if vulnerabilities and not any("vuln_exp_status" in v for v in vulnerabilities):
        logger.debug("Vulnerability rows carry no VEX fields; every row counts.")
    counted: List[Dict[str, Any]] = []
    suppressed: Counter = Counter()
    for vuln in vulnerabilities:
        state = _vex_state(vuln)
        if state in VEX_SUPPRESSING_STATES:
            suppressed[state] += 1
            logger.debug(
                "Suppressed by VEX: %s in %s %s (state=%s, justification=%s)",
                vuln.get("cve") or "unknown CVE",
                vuln.get("component_name") or vuln.get("name") or "unknown component",
                vuln.get("version") or "",
                state,
                vuln.get("vuln_exp_justification") or "none",
            )
        else:
            counted.append(vuln)
    return counted, suppressed


def _vex_note(suppressed: Counter) -> str:
    """For example ``Suppressed by VEX: 5 (not_affected 3, resolved 2)``."""
    states = ", ".join(f"{state} {n}" for state, n in sorted(suppressed.items()))
    return f"Suppressed by VEX: {sum(suppressed.values())} ({states})"


def _check_pending_files_gate(
    client: "WorkbenchClient", scan_code: str, params: "argparse.Namespace"
) -> GateResult:
    """
    Check the pending files gate.

    Args:
        client: The Workbench API client
        scan_code: The scan identifier
        params: Command line parameters

    Returns:
        GateResult: The result of the pending files check
    """
    print("\nChecking for pending files...")
    pending_files = {}
    count = 0
    errored = False

    try:
        pending_files = client.identification.get_pending_files(scan_code)
        count = len(pending_files)
    except (ApiError, NetworkError) as e:
        errored = True
        print(f"\n⚠️ Warning: Failed to check for pending files: {e}")
        logger.warning(f"Error checking pending files for scan '{scan_code}': {e}")

        if params.fail_on_pending:
            return GateResult(
                passed=False,
                count=0,
                message=(
                    "❌ Gate Failed: Unable to verify pending files " "status due to API error"
                ),
                errored=True,
            )

    # Determine gate result
    paths = sorted(str(p) for p in pending_files.values() if p)
    if count > 0:
        print(f"\n⚠️ Warning: {count} files with " f"pending identifications.")
        if params.fail_on_pending:
            return GateResult(
                passed=False,
                count=count,
                message=(f"❌ Gate Failed: {count} files with " f"pending identifications."),
                items=paths,
            )
        else:
            print("\nNote: Gate is not set to fail " "(--fail-on-pending not specified).")
            return GateResult(
                passed=True,
                count=count,
                message=f"Found {count} pending files",
                items=paths,
            )
    else:
        print("\n✅ No pending files found - all files have been identified.")
        return GateResult(passed=True, count=0, message="No pending files found", errored=errored)


def _check_policy_warnings_gate(
    client: "WorkbenchClient", scan_code: str, params: "argparse.Namespace"
) -> GateResult:
    """
    Check the policy warnings gate.

    Args:
        client: The Workbench API client
        scan_code: The scan identifier
        params: Command line parameters

    Returns:
        GateResult: The result of the policy warnings check
    """
    print("\nChecking for license policy warnings...")

    try:
        policy_data = client.policy.get_policy_warnings(scan_code)
        count = _extract_policy_count(policy_data)
        by_source = _policy_sources(policy_data)

        if count > 0:
            print(f"\n⚠️ Warning: Found {count} license policy warnings.")
            if params.fail_on_policy:
                return GateResult(
                    passed=False,
                    count=count,
                    message=f"❌ Gate Failed: Found {count} policy warnings.",
                    by_source=by_source,
                )
            else:
                print("Note: Gate is not set to fail " "(--fail-on-policy not specified).")
                return GateResult(
                    passed=True,
                    count=count,
                    message=f"Found {count} policy warnings",
                    by_source=by_source,
                )
        else:
            print("\n✅ No policy warnings found.")
            return GateResult(passed=True, count=0, message="No policy warnings found")

    except (ApiError, NetworkError) as e:
        print(f"\n⚠️ Warning: Failed to check for policy warnings: {e}")
        logger.warning(f"Error checking policy warnings for scan '{scan_code}': {e}")

        if params.fail_on_policy:
            return GateResult(
                passed=False,
                count=0,
                message=(
                    "❌ Gate Failed: Unable to verify policy warnings " "status due to API error"
                ),
                errored=True,
            )
        else:
            return GateResult(passed=True, count=0, message="Policy check failed", errored=True)


def _count_by_severity(vulnerabilities: List[Dict[str, Any]]) -> Dict[str, int]:
    """Count rows by severity. A missing, null or unknown severity counts as ``other``."""
    counts = {severity: 0 for severity in (*SEVERITY_ORDER, "other")}
    for vuln in vulnerabilities:
        severity = str(vuln.get("severity") or "").strip().lower()
        counts[severity if severity in counts else "other"] += 1
    return counts


def _check_vulnerabilities_gate(
    client: "WorkbenchClient", scan_code: str, params: "argparse.Namespace"
) -> GateResult:
    """
    Check the vulnerabilities gate.

    Unless ``--ignore-vex`` is set, vulnerabilities whose scan-level VEX state
    is in ``VEX_SUPPRESSING_STATES`` are left out before counting.

    Args:
        client: The Workbench API client
        scan_code: The scan identifier
        params: Command line parameters

    Returns:
        GateResult: The result of the vulnerabilities check
    """
    print("\nChecking for vulnerabilities...")
    threshold = params.fail_on_vuln_severity

    try:
        vulnerabilities = client.vulnerability.list_scan_vulnerabilities(scan_code)
    except (ApiError, NetworkError) as e:
        print(f"\n⚠️ Warning: Failed to check for vulnerabilities: {e}")
        logger.warning(f"Error checking vulnerabilities for scan '{scan_code}': {e}")
        if threshold:
            return GateResult(
                passed=False,
                count=0,
                message="❌ Gate Failed: Unable to verify vulnerabilities status due to API error",
                errored=True,
            )
        return GateResult(passed=True, count=0, message="Vulnerability check failed", errored=True)

    suppressed: Counter = Counter()
    suppressed_rows: List[Dict[str, Any]] = []
    if not getattr(params, "ignore_vex", False):
        all_rows = vulnerabilities
        vulnerabilities, suppressed = _split_by_vex(vulnerabilities)
        counted_ids = {id(v) for v in vulnerabilities}
        suppressed_rows = [v for v in all_rows if id(v) not in counted_ids]
    suppressed_total = sum(suppressed.values())
    vex_note = _vex_note(suppressed) if suppressed else ""
    if vex_note:
        print(f"\n{vex_note}")
    suffix = f". {vex_note}" if vex_note else ""

    counts = _count_by_severity(vulnerabilities)
    total = sum(counts.values())

    if total == 0:
        if vex_note:
            print("\n✅ No vulnerabilities remain after VEX.")
            return GateResult(
                passed=True,
                count=0,
                message=f"No vulnerabilities remain{suffix}",
                suppressed=suppressed_total,
                items=vulnerabilities,
                suppressed_items=suppressed_rows,
            )
        print("\n✅ No vulnerabilities found.")
        return GateResult(passed=True, count=0, message="No vulnerabilities found")

    _display_vulnerability_breakdown(counts)

    if not threshold:
        print("\nNote: Gate is not set to fail (--fail-on-vuln-severity not specified).")
        return GateResult(
            passed=True,
            count=total,
            message=f"Found {total} vulnerabilities{suffix}",
            suppressed=suppressed_total,
            items=vulnerabilities,
            suppressed_items=suppressed_rows,
        )

    gated = SEVERITY_ORDER[: SEVERITY_ORDER.index(threshold) + 1]
    failing = {severity: counts[severity] for severity in gated if counts[severity]}
    if failing:
        detail = ", ".join(f"{severity.upper()} {n}" for severity, n in failing.items())
        message = (
            f"❌ Gate Failed: {sum(failing.values())} vulnerabilities at "
            f"{threshold.upper()} or above ({detail})"
        )
        print(f"\n{message}")
        return GateResult(
            passed=False,
            count=total,
            message=message,
            suppressed=suppressed_total,
            items=vulnerabilities,
            suppressed_items=suppressed_rows,
        )

    print(f"\n✅ No vulnerabilities found with severity {threshold.upper()} or higher.")
    return GateResult(
        passed=True,
        count=total,
        message=f"Found {total} vulnerabilities below threshold{suffix}",
        suppressed=suppressed_total,
        items=vulnerabilities,
        suppressed_items=suppressed_rows,
    )


def _components(n: int) -> str:
    """``1 component``, ``2 components``."""
    return f"{n} component" if n == 1 else f"{n} components"


def _status_label(status: str) -> str:
    return status.replace("_", " ").upper()


def _describe_component(row: Dict[str, Any]) -> str:
    """For example ``openssl 1.1.1 [REJECTED] by jdoe: GPL not allowed``."""
    name = " ".join(str(part) for part in (row.get("name"), row.get("version")) if part)
    status = approval_status(row)
    line = f"{name or 'unknown component'} [{_status_label(status)}]"
    approver = row.get("approver_username")
    if approver and status in ("approved", "rejected"):
        line += f" by {approver}"
    comment = str(row.get("approval_comment") or "").strip()
    if comment:
        line += f": {comment}"
    return line


def _check_approvals_gate(
    client: "WorkbenchClient",
    project_code: str,
    scan_code: str,
    params: "argparse.Namespace",
) -> GateResult:
    """
    Check the component approvals gate for the scan's components.

    Reads the approval status of each component of the scan from the project
    list. With ``--request-approvals`` it first requests approval for the scan's
    components that have none yet; otherwise it only reads. ``--fail-on-approval-status``
    fails the gate when any component has one of the given statuses. Needs
    Workbench 2026.3.0 or later.
    """
    print("\nChecking component approvals...")
    fail_on: List[str] = list(getattr(params, "fail_on_approval_status", None) or [])
    approvals = client.approvals

    if not approvals.is_supported():
        message = (
            "The component approvals gate is not supported for Workbench versions "
            f"before {MIN_APPROVALS_VERSION}"
        )
        print(f"\n⚠️ {message}.")
        if fail_on:
            return GateResult(
                passed=False, count=0, message=f"❌ Gate Failed: {message}", unsupported=True
            )
        return GateResult(passed=True, count=0, message=message, unsupported=True)

    request_approvals = bool(getattr(params, "request_approvals", False))
    request_failed = False
    if request_approvals:
        try:
            created = approvals.request_approvals(scan_code)
            if created:
                print(f"Requested approval for {_components(len(created))} of this scan.")
            else:
                print("No new approval requests were needed for this scan.")
        except (ApiError, NetworkError) as e:
            # Keep going: the components without a request show as not requested.
            request_failed = True
            print(f"\n⚠️ Warning: Failed to request component approvals: {e}")
            logger.debug(f"Error requesting component approvals for scan '{scan_code}': {e}")

    try:
        scan_approvals = approvals.get_scan_approvals(project_code, scan_code)
    except (ApiError, NetworkError) as e:
        print(f"\n⚠️ Warning: Failed to check component approvals: {e}")
        logger.debug(f"Error checking component approvals for scan '{scan_code}': {e}")
        if fail_on:
            return GateResult(
                passed=False,
                count=0,
                message="❌ Gate Failed: Unable to verify component approvals due to API error",
                errored=True,
            )
        return GateResult(
            passed=True, count=0, message="Component approvals check failed", errored=True
        )

    if scan_approvals.missing_ids:
        print(
            f"\n⚠️ Warning: {_components(len(scan_approvals.missing_ids))} of this scan "
            "not found in the project's component list; not counted."
        )

    counts = scan_approvals.counts()
    rows = list(scan_approvals.components)
    total = len(rows)
    if total == 0:
        print("\n✅ This scan has no components to approve.")
        return GateResult(passed=True, count=0, message="No components", by_status=counts)

    print(f"\nComponent approvals for this scan ({_components(total)}):")
    for status, n in counts.items():
        print(f" - {_status_label(status)}: {n}")
    not_requested = counts.get("not_requested", 0)
    if not_requested and request_failed:
        print("Note: approval could not be requested, so these components show as NOT REQUESTED.")
    elif not_requested and not request_approvals:
        print(
            f"Note: {_components(not_requested)} without an approval request. Request "
            "approvals in Workbench, or re-run with --request-approvals."
        )

    if not fail_on:
        print("\nNote: Gate is not set to fail (--fail-on-approval-status not specified).")
        return GateResult(
            passed=True, count=total, message=_components(total), by_status=counts, items=rows
        )

    failing = {status: counts.get(status, 0) for status in fail_on if counts.get(status)}
    if not failing:
        statuses = ", ".join(_status_label(s) for s in fail_on)
        print(f"\n✅ No components of this scan are {statuses}.")
        return GateResult(
            passed=True, count=total, message=_components(total), by_status=counts, items=rows
        )

    detail = ", ".join(f"{_status_label(s)} {n}" for s, n in failing.items())
    message = f"❌ Gate Failed: {_components(sum(failing.values()))} ({detail})"
    print(f"\n{message}")
    listed = [r for r in rows if approval_status(r) in failing]
    listed.sort(key=lambda r: (fail_on.index(approval_status(r)), str(r.get("name") or "")))
    for row in listed[:APPROVAL_LIST_LIMIT]:
        print(f" - {_describe_component(row)}")
    if len(listed) > APPROVAL_LIST_LIMIT:
        print(f" ... and {len(listed) - APPROVAL_LIST_LIMIT} more")
    return GateResult(passed=False, count=total, message=message, by_status=counts, items=rows)


def _print_next_steps(
    workbench_links,
    params: "argparse.Namespace",
    results: GateResults,
) -> None:
    """
    Print Next Steps section with Workbench links based on failed gates.

    Args:
        workbench_links: WorkbenchLinks from LinksService
        params: Command line parameters
        results: The gate results containing link information
    """
    if not workbench_links:
        return

    # Collect links for failed gates or actionable items
    next_steps = []

    # Check pending files gate - show link if gate fails or files are pending
    if not results.pending_files.passed or results.pending_files.count > 0:
        next_steps.append(workbench_links.pending)

    # Check policy warnings gate - show link if gate failed
    if not results.policy_warnings.passed:
        next_steps.append(workbench_links.policy)

    # Check vulnerabilities gate - show link if gate failed
    if not results.vulnerabilities.passed:
        # Use link for vulnerabilities to direct users to Vulnerable Tab
        next_steps.append(workbench_links.vulnerabilities)

    # Approvals gate - point at where each failing status is acted on
    if not results.approvals.passed:
        fail_on = getattr(params, "fail_on_approval_status", None) or []
        by_status = results.approvals.by_status or {}
        failing = {status for status in fail_on if by_status.get(status)}
        if "not_requested" in failing:
            link = workbench_links.project_scans
            if link:
                if not getattr(params, "request_approvals", False):
                    link = dict(
                        link, message=f"{link['message']}, or re-run with --request-approvals"
                    )
                next_steps.append(link)
        if failing & {"pending", "rejected"} and workbench_links.project_components:
            next_steps.append(workbench_links.project_components)

    # Only show Next Steps if there are failed gates or actionable items
    if next_steps:
        print("\nNext Steps:")
        print("=" * 50)
        for link_info in next_steps:
            print(f"\n🔗 {link_info['message']}:")
            print(f"{link_info['url']}\n")
        print("=" * 50)


def _gate_read(result: GateResult, enabled: bool) -> GateRead:
    """The gate results builder's view of one gate."""
    if result.unsupported:
        status = STATUS_NOT_SUPPORTED
    elif result.errored:
        status = STATUS_FAILED
    else:
        status = STATUS_OK
    return GateRead(
        status=status,
        enabled=enabled,
        passed=result.passed,
        count=result.count,
        items=list(result.items),
        suppressed=list(result.suppressed_items),
        by_source=dict(result.by_source or {}),
        error=result.message if result.errored else "",
    )


#: Where ``--annotate`` writes the gate results JSON without ``--gate-result-save-path``.
DEFAULT_GATE_RESULTS_PATH = "fossid-gate-results.json"


def _build_gate_results(
    client: "WorkbenchClient",
    params: "argparse.Namespace",
    targets: Any,
    scan_id: int,
    results: GateResults,
    workbench_links: Any,
    path: str,
    look_up: bool = True,
    annotating: bool = False,
) -> Optional[ResultsModel]:
    """
    The gate results model of what the gates read; ``None``, with a warning, on
    any error. Extra output never changes the command's result. Without
    ``look_up``, no Workbench calls are made beyond the gates' own.
    """
    approval_fail_on = list(getattr(params, "fail_on_approval_status", None) or [])
    try:
        return build_gate_results(
            reads={
                GATE_PENDING: _gate_read(results.pending_files, bool(params.fail_on_pending)),
                GATE_POLICY: _gate_read(results.policy_warnings, bool(params.fail_on_policy)),
                GATE_VULNERABILITIES: _gate_read(
                    results.vulnerabilities, bool(params.fail_on_vuln_severity)
                ),
                GATE_APPROVALS: _gate_read(results.approvals, bool(approval_fail_on)),
            },
            options=GateOptions(
                fail_on_pending=bool(params.fail_on_pending),
                fail_on_policy=bool(params.fail_on_policy),
                vuln_threshold=params.fail_on_vuln_severity,
                approval_fail_on=approval_fail_on,
            ),
            project=Target(
                name=getattr(params, "project_name", None) or "",
                code=targets.project_code,
            ),
            scan=Target(
                name=getattr(params, "scan_name", None) or "",
                code=targets.scan_code,
                id=scan_id or None,
            ),
            overall_passed=results.all_passed,
            client=client,
            look_up=look_up,
            workbench_links=workbench_links,
            workbench_url=client.api_url.replace("/api.php", "").rstrip("/"),
            workbench_version=client.get_workbench_version(),
        )
    except Exception as e:  # extra output must never change the gate result
        skipped = (
            "Gate results not written, and no annotations"
            if annotating
            else "Gate results not written"
        )
        print(f"\n⚠️ Warning: {skipped} ({path}): {e}")
        logger.debug("Failed to build gate results", exc_info=True)
        return None


def _save_gate_results(gate_results: ResultsModel, path: str) -> None:
    """Write the gate results JSON to ``path``; a failure only warns."""
    try:
        write_gate_results(gate_results, path)
    except Exception as e:  # extra output must never change the gate result
        print(f"\n⚠️ Warning: Gate results not written to {path}: {e}")
        logger.debug("Failed to write gate results to '%s'", path, exc_info=True)
        return
    print(f"\nGate results: {len(gate_results.findings)} finding(s) written to {path}")


def _resolve_annotator(target: str, requested: Optional[str]) -> Tuple[Any, str]:
    """
    The ``--annotate`` target's annotator (``auto`` detects the CI; ``None``,
    with a warning, when none is) and the mode it runs in: the one asked for,
    else ``summary``. An annotator without that mode uses its first, with a
    warning only when the mode was asked for.
    """
    mode = requested or MODE_SUMMARY
    annotator = detect_annotator(os.environ) if target == "auto" else get_annotator(target)
    if annotator is None:
        print(
            "\n⚠️ Warning: No annotations: no supported CI detected. "
            "Name one with --annotate <target>."
        )
    elif mode not in annotator.modes:
        if requested:
            print(
                f"\n⚠️ Warning: {annotator.name} has no {mode} annotation mode; "
                f"using {annotator.modes[0]}."
            )
        mode = annotator.modes[0]
    return annotator, mode


def _annotate(gate_results: ResultsModel, annotator: Any, mode: str, path: Optional[str]) -> None:
    """Run ``annotator`` in ``mode``; an annotator error only warns."""
    env = os.environ
    try:
        outcome = annotator().write(
            gate_results, path or annotator.default_paths.get(mode), env, mode
        )
    except Exception as e:  # annotation must never change the gate result
        print(f"\n⚠️ Warning: {annotator.name} annotations failed: {e}")
        logger.debug("Annotator '%s' failed", annotator.name, exc_info=True)
        return
    count = outcome.annotated
    line = f"\nAnnotations ({annotator.name}): {count} annotation{'' if count == 1 else 's'}"
    if outcome.path:
        line += f", written to {outcome.path}"
    print(line + (f"; {outcome.note}" if outcome.note else ""))


def _print_gate_summary(params: "argparse.Namespace", results: GateResults) -> None:
    """
    Print the final gate evaluation summary.

    Args:
        params: Command line parameters
        results: The gate results
    """
    print("\n" + "=" * 50)
    print("\nGate Evaluation Summary:")
    print("=" * 50)

    # Pending files summary
    if params.fail_on_pending:
        status = "✅ PASSED" if results.pending_files.passed else "❌ FAILED"
        print(f"Pending Files Gate: {status} " f"({results.pending_files.count} pending files)")
    else:
        icon = "✅" if results.pending_files.count == 0 else "⚠️"
        print(f"Pending Files: {results.pending_files.count} files {icon}")

    # Policy warnings summary
    if params.fail_on_policy:
        status = "✅ PASSED" if results.policy_warnings.passed else "❌ FAILED"
        print(f"Policy Warnings Gate: {status} " f"({results.policy_warnings.count} warnings)")
    else:
        icon = "✅" if results.policy_warnings.count == 0 else "⚠️"
        print(f"Policy Warnings: {results.policy_warnings.count} " f"warnings {icon}")

    # Vulnerabilities summary
    vulns = results.vulnerabilities
    vex = f", {vulns.suppressed} suppressed by VEX" if vulns.suppressed else ""
    if params.fail_on_vuln_severity:
        status = "✅ PASSED" if vulns.passed else "❌ FAILED"
        print(
            f"Vulnerability Gate: {status} "
            f"(Threshold: {params.fail_on_vuln_severity.upper()}; {vulns.count} counted{vex})"
        )
    else:
        icon = "✅" if vulns.count == 0 else "⚠️"
        print(f"Vulnerabilities: {vulns.count}{vex} {icon}")

    # Component approvals summary
    approvals = results.approvals
    fail_on = getattr(params, "fail_on_approval_status", None) or []
    by_status = approvals.by_status or {}
    breakdown = ", ".join(
        f"{by_status[s]} {s.replace('_', ' ')}" for s in APPROVAL_STATUSES if by_status.get(s)
    )
    if approvals.unsupported:
        detail = f"requires Workbench {MIN_APPROVALS_VERSION}+"
    elif approvals.errored:
        detail = "check failed"
    else:
        detail = breakdown or _components(approvals.count)
    if fail_on:
        status = "✅ PASSED" if approvals.passed else "❌ FAILED"
        print(f"Component Approvals Gate: {status} (Fail on: {', '.join(fail_on)}; {detail})")
    else:
        unapproved = sum(n for s, n in by_status.items() if s != "approved")
        icon = (
            "✅" if unapproved == 0 and not (approvals.unsupported or approvals.errored) else "⚠️"
        )
        print(f"Component Approvals: {detail} {icon}")

    print("=" * 50)
    status = "✅ PASSED" if results.all_passed else "❌ FAILED"
    print(f"Overall Gate Status: {status}")
    print("=" * 50)


@handler_error_wrapper
def handle_evaluate_gates(client: "WorkbenchClient", params: "argparse.Namespace") -> bool:
    """
    Handler for the 'evaluate-gates' command.

    Evaluates quality gates for a scan including:
    - Pending files (unidentified files)
    - License policy warnings
    - Security vulnerabilities (with severity thresholds)
    - Component approvals of the scan's components (Workbench 2026.3.0+)

    Gates can be configured to pass/fail based on command line flags,
    making this useful for CI/CD integration.

    Args:
        client: The Workbench API client
        params: Command line parameters including:
            - project_name: Name of the project
            - scan_name: Name of the scan
            - fail_on_pending: Fail if pending files exist
            - fail_on_policy: Fail if policy warnings exist
            - fail_on_vuln_severity: Severity threshold for vulnerabilities

    Returns:
        bool: True if all gates passed, False if any gate failed

    Raises:
        Various exceptions based on errors that occur during the process
    """
    print_section(f"Running {params.command.upper()} Command")

    # Resolve project and scan (find only - don't create)
    print("Resolving scan for gate evaluation...")
    targets = resolve_project_and_scan(client, params, allow_create=False)
    scan_code = targets.scan_code
    scan_info = targets.scan_info or client.scans.get_information(scan_code)
    scan_id = int(scan_info.get("id", scan_info.get("scan_id", 0)))

    # Ensure scan processes are idle before evaluating gates
    try:
        evaluate_gates_pre_flight_check(client, scan_code, params)
    except (ProcessTimeoutError, ApiError, NetworkError) as e:
        print(f"\n❌ Gate Evaluation Failed: Could not verify scan " f"completion: {e}")
        return False

    # Generate all Workbench links once for use throughout the handler
    workbench_links = None
    try:
        project_id = scan_info.get("project_id")
        workbench_links = client.links.workbench_links(
            scan_id, project_id=int(project_id) if project_id else None
        )
    except Exception as e:
        logger.debug(f"Failed to generate Workbench links: {e}")

    # Run all gate checks
    results = GateResults(
        pending_files=_check_pending_files_gate(client, scan_code, params),
        policy_warnings=_check_policy_warnings_gate(client, scan_code, params),
        vulnerabilities=_check_vulnerabilities_gate(client, scan_code, params),
        approvals=_check_approvals_gate(client, targets.project_code, scan_code, params),
    )

    # Print final summary
    _print_gate_summary(params, results)

    # Show Next Steps section with relevant Workbench links
    _print_next_steps(workbench_links, params, results)

    # Write what the gates found, and annotate the merge or pull request with it
    annotate = getattr(params, "annotate", None)
    save_path = getattr(params, "gate_result_save_path", None)
    if annotate and not save_path:
        save_path = DEFAULT_GATE_RESULTS_PATH
    annotator, mode = None, MODE_SUMMARY
    if annotate:
        # Before building: the mode the annotator runs in decides the lookups.
        annotator, mode = _resolve_annotator(annotate, getattr(params, "annotation_mode", None))
    if save_path:
        # Summaries need only the gates' own reads; skip the extra lookups for them.
        look_up = not (annotate and mode == MODE_SUMMARY)
        gate_results = _build_gate_results(
            client,
            params,
            targets,
            scan_id,
            results,
            workbench_links,
            save_path,
            look_up,
            bool(annotator),
        )
        if gate_results is not None:
            _save_gate_results(gate_results, save_path)
            if annotator is not None:
                _annotate(gate_results, annotator, mode, getattr(params, "annotate_path", None))

    return results.all_passed
