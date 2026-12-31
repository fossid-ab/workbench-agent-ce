"""Resolves the dependencies of a project with Toolbox, for ``analyze``."""

from __future__ import annotations

import argparse
import logging
import shutil
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Iterator, List, Optional, Tuple

from workbench_agent.api.exceptions import ProcessError, ProcessTimeoutError
from workbench_agent.utilities.analyze.builds import BuildPlan
from workbench_agent.utilities.analyze.coverage import (
    Gap,
    find_gaps,
    print_dependency_result,
)
from workbench_agent.utilities.analyze.discovery import (
    find_orphan_packages,
    find_other_manifests,
    find_unread_manifests,
)
from workbench_agent.utilities.analyze.first_party import FirstPartyStrategy
from workbench_agent.utilities.analyze.languages import LANGUAGES
from workbench_agent.utilities.analyze.project_da_settings import (
    ProjectDaSettings,
    limited_to_ecosystem,
    prepare_project_da_settings,
    with_setting_on,
)
from workbench_agent.utilities.analyze.registry import (
    AnalyzeEcosystem,
    first_party_strategy,
)
from workbench_agent.utilities.analyze.report import (
    BUILD_FAILED,
    DependencyReport,
    failed_build,
    failure_cause,
    load_dependency_report,
    with_failed_build,
)
from workbench_agent.utilities.toolbox_wrapper import DaPipelineResult, ToolboxWrapper

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")


@dataclass(frozen=True)
class ResolvedDependencies:
    """What Toolbox found. The files exist until ``resolve_dependencies`` ends."""

    report: DependencyReport
    report_path: str
    #: Toolbox's list of first-party sources, for build tools that provide one.
    sources_path: Optional[str]
    gaps: Tuple[Gap, ...]


@contextmanager
def resolve_dependencies(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    toolbox: ToolboxWrapper,
    plan: BuildPlan,
) -> Iterator[ResolvedDependencies]:
    """
    Run Toolbox and check its report.

    Raises:
        ProcessError: If there is no usable result. Workbench is not changed then.
    """
    settings: Optional[ProjectDaSettings] = None
    result: Optional[DaPipelineResult] = None
    try:
        settings = _project_da_settings(client, params, toolbox)
        settings = _read_orphan_packages(params, toolbox, plan, settings)
        if plan.main is None:
            settings = _limit_manifests(toolbox, plan, settings)
        settings_path = settings.path if settings else None
        build_error: Optional[ProcessError] = None
        try:
            result = _run_toolbox(params, toolbox, plan, settings_path)
        except ProcessError as e:
            # A later Toolbox falls back itself, and says so in its report.
            timed_out = isinstance(e, ProcessTimeoutError)
            if plan.resolver or timed_out or not _falls_back(params, plan.main):
                raise
            build_error = e
            settings = _limit_manifests(toolbox, plan, settings)
            result = _scan_manifests(
                params,
                toolbox,
                plan,
                settings.path if settings else None,
                ecosystem=None if plan.detected else params.ecosystem,
            )
        report = load_dependency_report(result.report_path)
        if build_error and plan.main:
            report = with_failed_build(report, plan.main.label, str(build_error))
        _check_report(params, report, plan)
        print_dependency_result(report, plan.main)
        gaps = _find_gaps(params, report, plan, fell_back=build_error is not None)
        yield ResolvedDependencies(report, result.report_path, result.sources_path, tuple(gaps))
    finally:
        if result:
            shutil.rmtree(result.output_dir, ignore_errors=True)
        if settings:
            shutil.rmtree(settings.directory, ignore_errors=True)


def _project_da_settings(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    toolbox_wrapper: ToolboxWrapper,
) -> Optional[ProjectDaSettings]:
    """The target project's Workbench DA settings, written for this Toolbox run."""
    settings = prepare_project_da_settings(client, params)
    if settings is None:
        return None
    if not toolbox_wrapper.supports_project_settings():
        logger.warning(
            "The project has Dependency Analysis settings in Workbench, but this "
            "FossID Toolbox does not support --project-settings. Upgrade Toolbox "
            "to apply them; continuing without them."
        )
        shutil.rmtree(settings.directory, ignore_errors=True)
        return None
    print("Applied Workbench project DA settings.")
    return settings


def _read_orphan_packages(
    params: argparse.Namespace,
    toolbox: ToolboxWrapper,
    plan: BuildPlan,
    settings: Optional[ProjectDaSettings],
) -> Optional[ProjectDaSettings]:
    """Have Toolbox read installed packages that no manifest names."""
    for language in LANGUAGES:
        installed = language.installed_packages
        if installed is None or not plan.reads_manifests_of(installed.ecosystem):
            continue
        orphans = find_orphan_packages(params.path, installed, getattr(params, "exclude", None))
        if orphans and toolbox.supports_project_settings():
            settings = with_setting_on(settings, installed.setting)
            print(
                f"No {installed.manifest} next to {orphans[0]}: "
                "reading the installed packages instead."
            )
    return settings


def _limit_manifests(
    toolbox: ToolboxWrapper, plan: BuildPlan, settings: Optional[ProjectDaSettings]
) -> Optional[ProjectDaSettings]:
    """Apply ``-e`` to a manifest scan. Toolbox ignores its own option for a folder."""
    if plan.limited_to is None or plan.detected:
        return settings
    if not toolbox.supports_project_settings():
        logger.warning(
            "This FossID Toolbox cannot limit the analysis to '%s': all manifests are read. "
            "Upgrade Toolbox to 1.8.6 or later.",
            plan.limited_to,
        )
        return settings
    return limited_to_ecosystem(settings, plan.limited_to)


def _run_toolbox(
    params: argparse.Namespace,
    toolbox: ToolboxWrapper,
    plan: BuildPlan,
    settings_path: Optional[str],
) -> DaPipelineResult:
    """Run the Toolbox mode that fits the build tool and the Toolbox version."""
    if plan.main is None:
        return _scan_manifests(
            params, toolbox, plan, settings_path, ecosystem=(params.ecosystem or "").strip() or None
        )
    fossid_conf_path = getattr(params, "fossid_conf_path", None)
    timeout = int(getattr(params, "da_timeout", 3600))
    if plan.uses_resolver:
        options = {}
        for build in reversed(plan.running):
            options.update(build.pipeline_kwargs(params))
        return toolbox.run_da_resolver(
            input_path=params.path,
            build_tool=plan.main.name,
            other_build_tools=[build.name for build in plan.running[1:]],
            only_build_tool=not plan.detected,
            install=bool(options.get("force_pipeline_build")),
            options=options,
            fossid_conf_path=fossid_conf_path,
            project_settings_path=settings_path,
            timeout=timeout,
        )
    dependencies_only = bool(getattr(params, "dependency_analysis_only", False))
    return toolbox.run_da_pipeline(
        input_path=params.path,
        # Only a source scan that follows needs the list.
        emit_source_files=(
            not dependencies_only and plan.main.first_party is FirstPartyStrategy.SIDECAR
        ),
        fossid_conf_path=fossid_conf_path,
        project_settings_path=settings_path,
        timeout=timeout,
        **plan.main.pipeline_kwargs(params),
    )


def _scan_manifests(
    params: argparse.Namespace,
    toolbox: ToolboxWrapper,
    plan: BuildPlan,
    settings_path: Optional[str],
    *,
    ecosystem: Optional[str],
) -> DaPipelineResult:
    return toolbox.run_da_manifest_scan(
        input_path=params.path,
        ecosystem=ecosystem,
        pin_resolver=plan.resolver,
        fossid_conf_path=getattr(params, "fossid_conf_path", None),
        project_settings_path=settings_path,
        timeout=int(getattr(params, "da_timeout", 3600)),
    )


def _falls_back(params: argparse.Namespace, eco: Optional[AnalyzeEcosystem]) -> bool:
    """Whether the manifests may stand in for a failed build of ``eco``."""
    return (
        eco is not None and eco.buildless_fallback and getattr(params, "buildless_fallback", True)
    )


def _check_report(params: argparse.Namespace, report: DependencyReport, plan: BuildPlan) -> None:
    """
    Stop before Workbench is changed when the build tool did not give a usable report.

    A failed Maven or Gradle build is no reason to stop, unless the user asked for that:
    the report then has what its manifests say.
    """
    eco = plan.main
    if eco is None:
        if plan.limited_to and not report.manifests and not report.packages:
            raise ProcessError(
                f"No manifests of '{plan.limited_to}' were found in {params.path}. Nothing was "
                "imported. Check the name passed with -e, or leave -e out to read all manifests."
            )
        return
    for issue in report.issues_of(BUILD_FAILED):
        label = failed_build(issue)
        failed = next((build for build in plan.running if build.label == label), eco)
        hint = f" {failed.failure_hint}" if failed.failure_hint else ""
        cause = failure_cause(issue)
        if not cause.endswith((".", "!", "?")):
            cause += "."
        problem = f"{failed.label} could not resolve the project: {cause}{hint}"
        if not _falls_back(params, failed):
            option = (
                " To read the manifests instead, leave out --no-buildless-fallback."
                if failed.buildless_fallback
                else ""
            )
            raise ProcessError(f"{problem} Nothing was imported.{option}")
        if not report.packages:
            # Importing an empty list would replace the results of an earlier good run.
            raise ProcessError(
                f"{problem} Its manifests name no dependencies either. Nothing was imported."
            )
        print(f"Warning: {problem}")
        print(
            f"The {failed.label} manifests were read instead, so versions can be less exact. "
            "Use --no-buildless-fallback to stop here."
        )
    error = eco.check_report(report) if eco.check_report is not None else None
    if error:
        raise ProcessError(f"The {eco.label} dependency analysis is incomplete: {error}")


def _find_gaps(
    params: argparse.Namespace, report: DependencyReport, plan: BuildPlan, *, fell_back: bool
) -> List[Gap]:
    excludes = getattr(params, "exclude", None)
    failed = {failed_build(issue) for issue in report.issues_of(BUILD_FAILED)}
    # The Knowledge Base read the manifests of the builds that failed.
    succeeded = [build for build in plan.running if build.label not in failed]
    unread = {}
    # A sidecar run scans the sources of one target, not the project tree.
    if first_party_strategy(plan.main) is FirstPartyStrategy.PATH:
        unread = find_unread_manifests(params.path, succeeded, excludes)
    unchecked: List[str] = []
    if plan.main and plan.only_main_is_read and not fell_back:
        # The builds that did not run are listed on their own.
        unchecked = find_other_manifests(params.path, [plan.main, *plan.beside], excludes)
    return find_gaps(
        report,
        plan.main,
        unread_manifests=unread,
        unchecked_manifests=unchecked,
        unchecked_builds=[build.name for build in plan.not_read(fell_back=fell_back)],
    )
