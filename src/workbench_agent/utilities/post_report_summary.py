import argparse
import logging
from typing import TYPE_CHECKING, Optional, Set

from workbench_agent.services.types import target_label
from workbench_agent.utilities.section import print_section

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")


def _print_workbench_link(workbench: "WorkbenchClient", scan_code: str):
    """Helper to display Workbench link."""
    try:
        links = workbench.links.get_workbench_links(scan_code)
        print("\n🔗 View this Scan in Workbench:\n")
        print(f"{links.scan['url']}")
    except Exception as e:
        logger.debug(f"Could not create link to Workbench: {e}")


def _format_report_parameters(
    workbench: "WorkbenchClient",
    report_type: str,
    params: argparse.Namespace,
) -> str:
    """
    Format report parameters based on report type capabilities.
    Shows all applicable parameters for the report type, including
    default values when parameters are not explicitly provided.

    Returns a formatted string showing which parameters were used.
    """
    capabilities = (workbench.reports.REPORT_DEFS.get(report_type) or {}).get("capabilities") or {}

    param_parts = []

    # Selection Type - defaults to "include_all_licenses" if not specified
    if capabilities.get("supports_selection_type"):
        if params.selection_type:
            param_parts.append(f"Selection Type: {params.selection_type}")
        else:
            param_parts.append("Selection Type: include_all_licenses")

    # Selection View - defaults to "all" if not specified
    if capabilities.get("supports_selection_view"):
        if params.selection_view:
            param_parts.append(f"Selection View: {params.selection_view}")
        else:
            param_parts.append("Selection View: all")

    # VEX - defaults to true if not set (for supported report types)
    if capabilities.get("supports_vex"):
        include_vex = getattr(params, "include_vex", True)
        param_parts.append(f"VEX: {'Yes' if include_vex else 'No'}")

    # Disclaimer - no default, only show if provided
    if capabilities.get("supports_disclaimer"):
        if params.disclaimer:
            param_parts.append("Disclaimer: Yes")
        # Don't show disclaimer if not provided (it's truly optional)

    # Dependency path column - off unless --xlsx-include-dependency-details
    if capabilities.get("supports_dep_det_info"):
        include_dep_det_info = getattr(params, "xlsx_include_dependency_details", False)
        param_parts.append(f"Dependency Details: {'Yes' if include_dep_det_info else 'No'}")

    # Abbreviated (no file paths) - --xlsx-abbreviated / --html-abbreviated
    if capabilities.get("supports_report_content_type"):
        abbreviated = getattr(params, f"{report_type}_abbreviated", False)
        param_parts.append(f"Abbreviated: {'Yes' if abbreviated else 'No'}")

    # SPDX file-level information - included unless --spdx-omit-file-info
    if capabilities.get("supports_file_info"):
        omit = getattr(params, "spdx_omit_file_info", False)
        param_parts.append(f"File Info: {'No' if omit else 'Yes'}")

    # CycloneDX version - server default (1.5) unless --cyclonedx-version
    if capabilities.get("supports_cdx_spec_version"):
        cdx_version = getattr(params, "cyclonedx_version", None)
        param_parts.append(f"CycloneDX Version: {cdx_version or '1.5 (server default)'}")

    if capabilities.get("supports_cdx_content_options"):
        cdx_format = getattr(params, "cyclonedx_format", None) or "json"
        param_parts.append(f"Format: {cdx_format.upper()}")
        add_files = getattr(params, "cyclonedx_add_file_info", False)
        param_parts.append(f"File Info: {'Yes' if add_files else 'No'}")

    if param_parts:
        return " (" + ", ".join(param_parts) + ")"
    return ""


def print_report_summary(
    workbench: "WorkbenchClient",
    params: argparse.Namespace,
    report_types: Set[str],
    success_count: int,
    error_count: int,
    error_types: list,
    scan_code: Optional[str] = None,
    show_summary: bool = False,
):
    """
    Post-report summary for download-reports command.

    When show_summary is True, show report generation details
    including types, parameters, and results. When False, only show
    the Workbench link (for scan-scope reports).

    Args:
        workbench: WorkbenchClient instance
        params: Command line parameters
        report_types: Set of report types that were requested
        success_count: Number of successfully downloaded reports
        error_count: Number of failed reports
        error_types: List of report types that failed
        scan_code: Scan code (for scan-scope reports)
        show_summary: Whether to show a summary (True) or just a link (False)
    """

    # Only show detailed summary if requested
    if not show_summary:
        # For scan-scope reports, show Workbench link
        if params.report_scope == "scan" and scan_code:
            _print_workbench_link(workbench, scan_code)
        return

    print_section("Post-Report Summary")

    # Report Scope
    scope_label = "Project" if params.report_scope == "project" else "Scan"
    scope_name = target_label(
        params,
        "project" if params.report_scope == "project" else "scan",
    )
    print(f"Report Scope: {scope_label} '{scope_name}'")

    # Output Directory
    output_dir = getattr(params, "report_save_path", ".")
    print(f"Output Directory: {output_dir}")

    # Report Generation Summary
    print("\nReport Generation Summary:")
    print(f"  - Total Reports Requested: {len(report_types)}")
    print(f"  - Successfully Generated: {success_count}")
    if error_count > 0:
        print(f"  - Failed: {error_count}")

    # Report Types and Parameters
    print("\nReport Types Generated:")
    for report_type in sorted(report_types):
        status = "✓" if report_type not in error_types else "✗"
        param_str = _format_report_parameters(workbench, report_type, params)

        print(f"  {status} {report_type}{param_str}")

    # Show failed report types if any
    if error_types:
        print("\nFailed Report Types:")
        for error_type in error_types:
            print(f"  - {error_type}")

    print("------------------------------------")

    # Always show Workbench link for scan-scope reports
    if params.report_scope == "scan" and scan_code:
        _print_workbench_link(workbench, scan_code)
