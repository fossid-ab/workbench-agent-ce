"""
Handler for the ``analyze`` command.

Runs the steps of an analysis and holds no rules of its own. Each step is a
module in ``utilities/analyze``, and what is specific to a build tool or a
language is in ``ecosystems`` and ``languages`` there.
"""

from __future__ import annotations

import argparse
import logging
from typing import TYPE_CHECKING, Optional, Tuple

from workbench_agent.api.exceptions import ProcessError
from workbench_agent.utilities.analyze.builds import plan_builds
from workbench_agent.utilities.analyze.coverage import (
    find_uncovered_packages,
    print_coverage,
)
from workbench_agent.utilities.analyze.dependencies import resolve_dependencies
from workbench_agent.utilities.analyze.ecosystem import (
    AnalyzeEcosystem,
    prepare_analyze_run,
)
from workbench_agent.utilities.analyze.import_search import run_import_search
from workbench_agent.utilities.analyze.report_import import import_dependency_report
from workbench_agent.utilities.analyze.source_scan import scan_sources
from workbench_agent.utilities.analyze.summary import print_analysis_summary
from workbench_agent.utilities.error_handling import handler_error_wrapper
from workbench_agent.utilities.pre_flight_checks import scan_pre_flight_check
from workbench_agent.utilities.resolve_project_scan import (
    find_or_create_project_and_scan,
)
from workbench_agent.utilities.section import print_section
from workbench_agent.utilities.toolbox_wrapper import (
    RESOLVER_TOOLBOX_VERSION,
    ToolboxWrapper,
    resolve_fossid_toolbox_path,
    toolbox_at_least,
)

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")


@handler_error_wrapper
def handle_analyze(client: "WorkbenchClient", params: argparse.Namespace) -> bool:
    """
    Handler for the ``analyze`` command.

    Workflow:
    1. Resolve the dependencies with Toolbox. Without a usable result the
       command stops here, before Workbench is changed.
    2. Scan the first-party sources, unless ``--dependency-analysis-only``.
    3. Import the Toolbox report into the same scan.
    4. Search the source imports, and report the coverage.
    """
    print_section(f"Running {params.command.upper()} Command")
    ecosystem = prepare_analyze_run(params)
    if ecosystem is None:
        print("Resolving dependencies from manifests, without a build tool.")
    search_imports = getattr(params, "import_search", None)
    if search_imports is None:
        # Without a source scan, a copied library cannot be told from a missing one.
        search_imports = not getattr(params, "dependency_analysis_only", False)
    if getattr(params, "run_dependency_analysis", False):
        logger.debug(
            "--run-dependency-analysis is ignored on analyze; "
            "Toolbox DA results are always imported."
        )
    toolbox, version = _find_toolbox(params, ecosystem)
    plan = plan_builds(
        params, ecosystem, resolver=toolbox_at_least(version, RESOLVER_TOOLBOX_VERSION)
    )

    with resolve_dependencies(client, params, toolbox, plan) as dependencies:
        scan_code, scan_is_new = _prepare_scan(client, params)
        durations = {"kb_scan": 0.0, "dependency_analysis": 0.0, "extraction_duration": 0.0}
        with scan_sources(
            client,
            params,
            toolbox,
            ecosystem,
            dependencies.sources_path,
            scan_code,
            scan_is_new,
            durations,
        ) as sources:
            if not sources.succeeded:
                return False
            import_dependency_report(client, params, scan_code, dependencies.report_path)
            print_analysis_summary(
                client,
                params,
                scan_code,
                durations,
                kb_performed=sources.performed,
                da_imported=not getattr(params, "no_wait", False),
            )
            if search_imports:
                run_import_search(
                    client,
                    params,
                    toolbox,
                    dependencies.report,
                    sources.root or params.path,
                    scan_code,
                    signature_scan=sources.performed,
                    incomplete_dependencies=bool(dependencies.gaps),
                )
            gaps = [
                *dependencies.gaps,
                *find_uncovered_packages(params.path, sources.skipped, dependencies.report),
            ]
            print_coverage(params.path, dependencies.report, gaps, sources.skipped)
            return True


def _find_toolbox(
    params: argparse.Namespace, ecosystem: Optional[AnalyzeEcosystem]
) -> Tuple[ToolboxWrapper, str]:
    """The installed Toolbox and its version, when it is recent enough."""
    toolbox = ToolboxWrapper(
        toolbox_path=resolve_fossid_toolbox_path(getattr(params, "fossid_toolbox_path", None)),
        timeout=str(getattr(params, "fossid_toolbox_timeout", 300)),
    )
    version = toolbox.get_version()
    toolbox.validate_toolbox_version(version)
    if ecosystem is not None and ecosystem.minimum_toolbox:
        if not toolbox_at_least(version, ecosystem.minimum_toolbox):
            raise ProcessError(
                f"analyze -e {ecosystem.name} needs FossID Toolbox {ecosystem.minimum_toolbox} "
                f"or later (found: {version})."
            )
    return toolbox, version


def _prepare_scan(client: "WorkbenchClient", params: argparse.Namespace) -> Tuple[str, bool]:
    """Find or create the scan. Returns its code and whether it is new."""
    print_section("Project and Scan Checks")
    _, scan_code, scan_is_new = find_or_create_project_and_scan(client, params)
    if not scan_is_new:
        print_section("Pre-Flight Checks")
        scan_pre_flight_check(client, scan_code, params)
    else:
        logger.debug("Skipping idle checks - new scan is guaranteed to be idle")
    return scan_code, scan_is_new
