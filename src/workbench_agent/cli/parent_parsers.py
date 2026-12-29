# workbench_agent/cli/parent_parsers.py

"""
Parent parser definitions for CLI argument groups.

This module contains all the parent parsers that define common argument groups
used across different CLI commands.
"""

import argparse
import os


def create_workbench_connection_parser():
    """Create parent parser for Workbench connection arguments."""
    workbench_connection_parent = argparse.ArgumentParser(add_help=False)
    workbench_connection_args = workbench_connection_parent.add_argument_group(
        "Workbench Connection"
    )
    workbench_connection_args.add_argument(
        "--api-url",
        help=(
            "Workbench API Endpoint (e.g., https://workbench.example.com/api.php). Overrides "
            "WORKBENCH_URL env var."
        ),
        default=os.getenv("WORKBENCH_URL"),
        required=not os.getenv("WORKBENCH_URL"),
        metavar="URL",
    )
    workbench_connection_args.add_argument(
        "--api-user",
        help="Workbench Username. Overrides WORKBENCH_USER env var.",
        default=os.getenv("WORKBENCH_USER"),
        required=not os.getenv("WORKBENCH_USER"),
        metavar="USER",
    )
    workbench_connection_args.add_argument(
        "--api-token",
        help="Workbench API Token. Overrides WORKBENCH_TOKEN env var.",
        default=os.getenv("WORKBENCH_TOKEN"),
        required=not os.getenv("WORKBENCH_TOKEN"),
        metavar="TOKEN",
    )
    return workbench_connection_parent


def create_cli_behaviors_parser():
    """Create parent parser for Workbench Agent behavior arguments."""
    cli_behaviors_parent = argparse.ArgumentParser(add_help=False)
    cli_behaviors_args = cli_behaviors_parent.add_argument_group("CLI Behavior")
    cli_behaviors_args.add_argument(
        "--log",
        help="Logging level (Default: WARNING)",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="WARNING",
    )
    cli_behaviors_args.add_argument(
        "--show-config",
        help="Display configuration parameters at startup (Default: False)",
        action="store_true",
        default=False,
    )
    cli_behaviors_args.add_argument(
        "--show-summary",
        help=(
            "Show post-op summary with details, identification "
            "metrics, components/licenses, and CVEs."
        ),
        action="store_true",
        default=False,
    )
    return cli_behaviors_parent


def create_id_assist_control_parser():
    """Create parent parser for ID Assist control arguments."""
    id_assist_control_parent = argparse.ArgumentParser(add_help=False)
    id_assist_control_args = id_assist_control_parent.add_argument_group("ID Assist Controls")
    id_assist_control_args.add_argument(
        "--no-advanced-match-scoring",
        help="Disable advanced match scoring (enabled by default).",
        dest="advanced_match_scoring",
        action="store_false",
        default=True,
    )
    id_assist_control_args.add_argument(
        "--match-filtering-threshold",
        help=(
            "Minimum character count for match filtering. Set 0 to disable (Default: use server "
            "config)."
        ),
        type=int,
        metavar="CHARS",
    )
    return id_assist_control_parent


def create_identification_control_parser():
    """Create parent parser for identification control arguments."""
    identification_control_parent = argparse.ArgumentParser(add_help=False)
    identification_control_args = identification_control_parent.add_argument_group(
        "Identification Controls"
    )
    identification_control_args.add_argument(
        "--autoid-file-licenses",
        help="Auto-Identify license declarations in files.",
        action="store_true",
        default=False,
    )
    identification_control_args.add_argument(
        "--autoid-file-copyrights",
        help="Auto-Identify copyright statements in files.",
        action="store_true",
        default=False,
    )
    identification_control_args.add_argument(
        "--autoid-pending-ids",
        help="Auto-Identify pending files using the Top Match.",
        action="store_true",
        default=False,
    )

    # Mutually exclusive group for identification reuse options
    reuse_group = identification_control_parent.add_mutually_exclusive_group()
    reuse_group.add_argument(
        "--reuse-any-identification",
        help="Reuse any existing identification from the system.",
        action="store_true",
        default=False,
    )
    reuse_group.add_argument(
        "--reuse-my-identifications",
        help="Only reuse identifications made by the current user.",
        action="store_true",
        default=False,
    )
    reuse_group.add_argument(
        "--reuse-scan-ids",
        help="Reuse identifications from a specific scan (code or name).",
        metavar="CODE_OR_NAME",
    )
    reuse_group.add_argument(
        "--reuse-project-ids",
        help="Reuse identifications from a specific project (code or name).",
        metavar="CODE_OR_NAME",
    )

    identification_control_args.add_argument(
        "--replace-existing-identifications",
        help="Replace existing identifications during scan.",
        action="store_true",
        default=False,
    )
    return identification_control_parent


def create_scan_control_parser(limit_default: int = 10):
    """Create parent parser for scan control arguments."""
    scan_control_parent = argparse.ArgumentParser(add_help=False)
    scan_control_args = scan_control_parent.add_argument_group("Scan Configuration")
    scan_control_args.add_argument(
        "--limit",
        help=f"Limits KB scan results (Default: {limit_default})",
        type=int,
        default=limit_default,
    )
    scan_control_args.add_argument(
        "--sensitivity",
        help="Sets Snippet Detection sensitivity (Default: 10)",
        type=int,
        default=10,
    )

    return scan_control_parent


def create_archive_operations_parser():
    """Create parent parser for archive operation control arguments."""
    archive_operations_parent = argparse.ArgumentParser(add_help=False)
    archive_operations_args = archive_operations_parent.add_argument_group(
        "Archive Extraction Operations"
    )
    archive_operations_args.add_argument(
        "--disable-recursive-extraction",
        dest="recursively_extract_archives",
        help="Do not extract archives inside the uploaded source (Default: they are extracted).",
        action="store_false",
        default=True,
    )
    # Earlier name of the same setting. --no-recursively-extract-archives still works.
    archive_operations_args.add_argument(
        "--recursively-extract-archives",
        help=argparse.SUPPRESS,
        action=argparse.BooleanOptionalAction,
        default=True,
    )
    archive_operations_args.add_argument(
        "--jar-file-extraction",
        help="Control extraction of jar files (Default: False).",
        action=argparse.BooleanOptionalAction,
        default=False,
    )

    return archive_operations_parent


def create_scan_operations_parser():
    """Create parent parser for scan operation control arguments."""
    scan_operations_parent = argparse.ArgumentParser(add_help=False)
    scan_ops_args = scan_operations_parent.add_argument_group("Scan Operations")
    scan_ops_args.add_argument(
        "--run-dependency-analysis",
        help="Run dependency analysis after KB scan.",
        action="store_true",
        default=False,
    )
    scan_ops_args.add_argument(
        "--dependency-analysis-only",
        help=(
            "Run dependency analysis without a KB scan. Mutually exclusive with "
            "--run-dependency-analysis."
        ),
        action="store_true",
        default=False,
    )
    scan_ops_args.add_argument(
        "--no-wait",
        help="Exit after scan starts instead of waiting for completion.",
        action="store_true",
        default=False,
    )
    scan_ops_args.add_argument(
        "--delta-scan",
        help="For recurring scans, only scan new/modified files.",
        action="store_true",
        default=False,
    )
    scan_ops_args.add_argument(
        "--scan-failed-only",
        help="Only scan files that failed in the previous scan.",
        action="store_true",
        default=False,
    )
    return scan_operations_parent


def create_projectscan_parser():
    """Create parent parser for Workbench projectscan mode options."""
    projectscan_parent = argparse.ArgumentParser(add_help=False)
    projectscan_args = projectscan_parent.add_argument_group("Projectscan")
    projectscan_args.add_argument(
        "--use-projectscan",
        help=(
            "Run Workbench projectscan mode on the scan server "
            "(setscan + grouped filescan) instead of classic file scan."
        ),
        action="store_true",
        default=False,
    )
    return projectscan_parent


def create_signature_scan_type_parser():
    """Create parent parser for the ``analyze`` signature scan type.

    The validator turns the choice into ``use_projectscan``, which the scan
    workflow reads for every command.
    """
    scan_type_parent = argparse.ArgumentParser(add_help=False)
    scan_type_args = scan_type_parent.add_argument_group("Signature Scan")
    scan_type_args.add_argument(
        "--signature-scan-type",
        dest="signature_scan_type",
        help=(
            "How the signature scan matches source files (Default: file).\n"
            "  file: matches every file by itself. Finds libraries copied into\n"
            "        other code and single archives such as a jar.\n"
            "  project: matches folders as a whole. Fewer matches to review, but\n"
            "           a copied library can be named after the project around it."
        ),
        choices=["file", "project"],
        default=None,
    )
    scan_type_args.add_argument(
        "--use-projectscan",
        help="Same as --signature-scan-type project.",
        action="store_true",
        default=False,
    )
    return scan_type_parent


def create_monitoring_parser():
    """Create parent parser for monitoring options."""
    monitoring_parent = argparse.ArgumentParser(add_help=False)
    monitor_args = monitoring_parent.add_argument_group("Scan Monitoring Options")
    monitor_args.add_argument(
        "--scan-number-of-tries",
        help="Number of status checks before timeout (Default: 960)",
        type=int,
        default=960,
    )
    monitor_args.add_argument(
        "--scan-wait-time",
        help="Seconds between status checks (Default: 30)",
        type=int,
        default=30,
    )
    return monitoring_parent


def create_result_options_parser():
    """Create parent parser for result display and save options."""
    result_options_parent = argparse.ArgumentParser(add_help=False)
    results_display_args = result_options_parent.add_argument_group("Result Display & Save Options")
    results_display_args.add_argument(
        "--show-licenses",
        help="Shows all licenses found by the identification process.",
        action="store_true",
        default=False,
    )
    results_display_args.add_argument(
        "--show-components",
        help="Shows all components found by the identification process.",
        action="store_true",
        default=False,
    )
    results_display_args.add_argument(
        "--show-matches",
        help="Shows raw KB scan matches (scans.get_results).",
        action="store_true",
        default=False,
    )
    results_display_args.add_argument(
        "--show-dependencies",
        help="Shows all components found by Dependency Analysis.",
        action="store_true",
        default=False,
    )
    results_display_args.add_argument(
        "--show-scan-metrics",
        help=(
            "Show metrics on file identifications (total files, pending id, identified, no "
            "matches)."
        ),
        action="store_true",
        default=False,
    )
    results_display_args.add_argument(
        "--show-policy-warnings",
        help="Shows Policy Warnings in identified components or dependencies.",
        action="store_true",
        default=False,
    )
    results_display_args.add_argument(
        "--show-project-policy-warnings",
        help=(
            "Shows project-level policy warnings across scans "
            "(projects.get_policy_warnings_info)."
        ),
        action="store_true",
        default=False,
    )
    results_display_args.add_argument(
        "--show-vulnerabilities",
        help="Shows a summary of vulnerabilities found in the scan.",
        action="store_true",
        default=False,
    )
    results_display_args.add_argument(
        "--result-save-path",
        help="Save requested results to this file/directory (JSON format).",
        metavar="PATH",
    )
    return result_options_parent


def create_project_scan_target_parser():
    """Create parent parser for project and scan target options."""
    project_scan_target_parent = argparse.ArgumentParser(add_help=False)
    target_args = project_scan_target_parent.add_argument_group("Project & Scan Target")
    target_args.add_argument(
        "--project-name",
        "--project",
        dest="project_name",
        help="The Name of the Workbench Project to interact with.",
        metavar="NAME",
    )
    target_args.add_argument(
        "--project-code",
        help="Internal Workbench project code (bypasses name resolution).",
        metavar="CODE",
    )
    target_args.add_argument(
        "--scan-name",
        "--scan",
        dest="scan_name",
        help="The Name of the Workbench Scan to interact with.",
        metavar="NAME",
    )
    target_args.add_argument(
        "--scan-code",
        help="Internal Workbench scan code (requires --project-code).",
        metavar="CODE",
    )
    return project_scan_target_parent


def create_fossid_toolbox_parser():
    """Create parent parser for FossID Toolbox options (blind-scan)."""
    fossid_toolbox_parent = argparse.ArgumentParser(add_help=False)
    toolbox_args = fossid_toolbox_parent.add_argument_group("FossID Toolbox Options")
    toolbox_args.add_argument(
        "--fossid-toolbox-path",
        help=(
            "Path to fossid-toolbox executable. If omitted, "
            "'fossid-toolbox' is resolved from the system PATH."
        ),
        type=str,
        default=None,
        dest="fossid_toolbox_path",
    )
    toolbox_args.add_argument(
        "--fossid-toolbox-timeout",
        help=(
            "Maximum seconds to wait for fossid-toolbox subprocesses "
            "(hash generation and version check) (Default: 300)"
        ),
        type=int,
        default=300,
        dest="fossid_toolbox_timeout",
        metavar="SECONDS",
    )
    toolbox_args.add_argument(
        "--skip-lac-extraction",
        help=(
            "Disable License and Copyright (LAC) extraction during hashing. "
            "LAC extraction is enabled by default."
        ),
        action="store_true",
        default=False,
        dest="skip_lac_extraction",
    )
    return fossid_toolbox_parent


def create_git_options_parser():
    """Create parent parser for Git scanning options."""
    git_options_parent = argparse.ArgumentParser(add_help=False)
    git_args = git_options_parent.add_argument_group("Git Scanning Options")
    git_args.add_argument(
        "--git-url",
        help="URL of the Git repository to scan.",
        type=str,
        required=True,
    )
    git_args.add_argument(
        "--git-depth",
        help="Specify clone depth (integer, optional).",
        type=int,
        metavar="DEPTH",
    )

    # Use mutually exclusive group for git references
    ref_group = git_options_parent.add_mutually_exclusive_group(required=True)
    ref_group.add_argument(
        "--git-branch",
        help="The git branch to scan.",
        type=str,
        metavar="BRANCH",
    )
    ref_group.add_argument("--git-tag", help="The git tag to scan.", type=str, metavar="TAG")
    ref_group.add_argument(
        "--git-commit",
        help="The git commit to scan.",
        type=str,
        metavar="COMMIT",
    )
    return git_options_parent


def create_analyze_shared_parser():
    """Flags shared by every ``analyze`` ecosystem.

    Ecosystem plugins add their own flags (``--bazel-target``, ``--maven-path``).
    A flag belongs here when the next ecosystem would otherwise redeclare it.
    """
    analyze_shared_parent = argparse.ArgumentParser(add_help=False)
    analyze_shared_args = analyze_shared_parent.add_argument_group("Analyze")
    analyze_shared_args.add_argument(
        "--exclude",
        dest="exclude",
        help=(
            "Comma-separated folder or file names to leave out of the source scan. "
            "Added to what is left out already: .git, installed packages, and build "
            "output next to its build file, e.g. target beside pom.xml. "
            "No effect on a Bazel build, which lists its own source files."
        ),
        required=False,
        metavar="NAMES",
    )
    analyze_shared_args.add_argument(
        "--buildless",
        dest="buildless",
        help=(
            "Read the manifests instead of running the build tool. Works for every "
            "ecosystem that Toolbox supports. Used automatically when the project has "
            "no Maven, Gradle, Bazel or make build."
        ),
        action="store_true",
        default=False,
    )
    analyze_shared_args.add_argument(
        "--no-buildless-fallback",
        dest="buildless_fallback",
        help=(
            "Stop when Maven or Gradle fails. By default the manifests are read "
            "instead, as with --buildless, and versions can be less exact."
        ),
        action="store_false",
        default=True,
    )
    analyze_shared_args.add_argument(
        "--install",
        "--force-pipeline-build",
        dest="force_pipeline_build",
        help=(
            "Let the build tool build the project before its dependencies are "
            "read (Maven, Gradle, make). Bazel does not need it."
        ),
        action="store_true",
        default=False,
    )
    analyze_shared_args.add_argument(
        "--import-search",
        dest="import_search",
        help=(
            "Read the imports in Python and Go source files and list the libraries that "
            "neither the dependency list nor the signature scan accounts for "
            "(Default: on, except with --dependency-analysis-only)."
        ),
        action=argparse.BooleanOptionalAction,
        default=None,
    )
    return analyze_shared_parent


def create_common_parent_parsers():
    """
    Create parent parsers for common argument groups.

    Returns:
        dict: Dictionary of parent parsers keyed by name
    """
    return {
        "workbench_connection": create_workbench_connection_parser(),
        "cli_behaviors": create_cli_behaviors_parser(),
        "id_assist_control": create_id_assist_control_parser(),
        "identification_control": create_identification_control_parser(),
        "scan_control": create_scan_control_parser(),
        "archive_operations": create_archive_operations_parser(),
        "scan_operations": create_scan_operations_parser(),
        "projectscan": create_projectscan_parser(),
        "monitoring": create_monitoring_parser(),
        "result_options": create_result_options_parser(),
        "project_scan_target": create_project_scan_target_parser(),
        "fossid_toolbox": create_fossid_toolbox_parser(),
        "git_options": create_git_options_parser(),
        "analyze_shared": create_analyze_shared_parser(),
    }
