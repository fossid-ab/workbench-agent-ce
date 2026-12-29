"""
Handler for the ``analyze`` command.

Orchestrates FossID Toolbox DA pipeline mode (managed dependencies)
plus a scan of first-party sources (unmanaged code) into the same
Workbench Project/Scan. How first-party sources are chosen is
ecosystem-specific via the analyze ecosystem registry.

By default first-party sources are uploaded. Pass ``--blind-scan``
to hash with FossID Toolbox instead of uploading source.

"""

from __future__ import annotations

import argparse
import logging
import shutil
from typing import TYPE_CHECKING, List, Optional

from workbench_agent.api.exceptions import ProcessError, ProcessTimeoutError
from workbench_agent.exceptions import WorkbenchAgentError
from workbench_agent.utilities.analyze.coverage import (
    Gap,
    find_gaps,
    find_other_manifests,
    find_uncovered_packages,
    find_unread_manifests,
    print_coverage,
    print_dependency_result,
)
from workbench_agent.utilities.analyze.ecosystem import (
    AnalyzeEcosystem,
    prepare_analyze_run,
)
from workbench_agent.utilities.analyze.first_party import (
    FirstPartyStrategy,
    ResolvedFirstParty,
    resolve_first_party,
)
from workbench_agent.utilities.analyze.import_search import (
    collect_imports,
    compare_imports,
    name_packages,
    print_import_search,
)
from workbench_agent.utilities.analyze.project_da_settings import (
    ProjectDaSettings,
    enabled_java_scopes,
    find_orphan_node_modules,
    prepare_project_da_settings,
    read_node_modules,
)
from workbench_agent.utilities.analyze.registry import other_builds
from workbench_agent.utilities.analyze.report import (
    BUILD_FAILED,
    DependencyReport,
    drop_unshipped_gradle_packages,
    failure_cause,
    load_dependency_report,
    with_failed_build,
)
from workbench_agent.utilities.analyze.summary import print_analysis_summary
from workbench_agent.utilities.error_handling import handler_error_wrapper
from workbench_agent.utilities.interrupts import cancel_on_interrupt
from workbench_agent.utilities.pre_flight_checks import scan_pre_flight_check
from workbench_agent.utilities.resolve_project_scan import (
    find_or_create_project_and_scan,
)
from workbench_agent.utilities.scan_workflows import execute_scan_workflow
from workbench_agent.utilities.section import print_section
from workbench_agent.utilities.toolbox_wrapper import (
    RESOLVER_TOOLBOX_VERSION,
    DaPipelineResult,
    ToolboxWrapper,
    find_da_settings_file,
    make_hash_paths_relative,
    resolve_fossid_toolbox_path,
    toolbox_at_least,
    validate_fossid_file,
)
from workbench_agent.utilities.upload_data_prep import (
    SkippedFolder,
    cleanup_temp_path,
    prepare_scan_target,
)

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")


def _force_kb_only(params: argparse.Namespace) -> None:
    """Managed deps come from Toolbox DA import, not Workbench DA."""
    params.run_dependency_analysis = False
    params.dependency_analysis_only = False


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


def _run_blind_scan_sources(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    scan_code: str,
    scan_is_new: bool,
    staging_dir: str,
    durations: dict,
) -> bool:
    """Hash staged sources, upload, and run the KB scan (no Workbench DA)."""
    print_section("Blind-scanning first-party sources")
    toolbox_wrapper = ToolboxWrapper(
        toolbox_path=resolve_fossid_toolbox_path(getattr(params, "fossid_toolbox_path", None)),
        timeout=str(getattr(params, "fossid_toolbox_timeout", 300)),
    )
    version = toolbox_wrapper.get_version()
    toolbox_wrapper.validate_toolbox_version(version)

    enable_lac = not getattr(params, "skip_lac_extraction", False)
    print("Hashing staged sources with Toolbox...")
    hash_file_path = toolbox_wrapper.generate_hashes(
        path=staging_dir,
        run_dependency_analysis=False,
        enable_lac_extraction=enable_lac,
    )
    try:
        # Hashes carry the path that was hashed. The staging folder has a new name
        # on every run, so files would never be recognized again.
        make_hash_paths_relative(hash_file_path, staging_dir)
        validate_fossid_file(hash_file_path)
        print("Hash validation successful.")

        if not scan_is_new:
            _clear_scan_content(client, scan_code)

        print("\nUploading hashes to Workbench...")
        client.scan_content.upload_scan_target(scan_code, hash_file_path)
        print("Hashes uploaded successfully!")

        _force_kb_only(params)
        print_section("Running Scans")
        return execute_scan_workflow(client, params, scan_code, durations, emit_summary=False)
    finally:
        cleanup_temp_path(hash_file_path)


def _clear_scan_content(client: "WorkbenchClient", scan_code: str) -> None:
    print("\nClearing existing scan content...")
    try:
        client.scan_content.remove_uploaded_content(scan_code, "")
        print("Successfully cleared existing scan content.")
    except Exception as e:
        logger.warning("Failed to clear existing scan content: %s", e)
        print("Continuing with upload...")


def _run_upload_sources(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    scan_code: str,
    scan_is_new: bool,
    sources: ResolvedFirstParty,
    durations: dict,
) -> bool:
    """Upload first-party sources and run the KB scan."""
    assert sources.scan_root is not None
    print_section("Preparing Scan Target")
    with prepare_scan_target(
        sources.scan_root,
        exclusions=sources.archive_exclusions,
        folder_rules=sources.folder_rules,
        skipped=sources.skipped,
        require_files=True,
        skip_broken_archives=getattr(params, "recursively_extract_archives", True),
    ) as upload_path:
        # Cleared only now, so a run with nothing to upload keeps the old content.
        if not scan_is_new:
            _clear_scan_content(client, scan_code)
        print("Uploading archive to Workbench...")
        client.scan_content.upload_scan_target(scan_code, upload_path)
        print("✓ Upload complete")

    print("Extracting uploaded archive...")
    extraction_triggered = client.scan_content.extract_archives(
        scan_code=scan_code,
        recursively_extract_archives=getattr(params, "recursively_extract_archives", True),
        jar_file_extraction=getattr(params, "jar_file_extraction", False),
    )

    durations.setdefault("kb_scan", 0.0)
    durations.setdefault("dependency_analysis", 0.0)
    durations.setdefault("extraction_duration", 0.0)

    if extraction_triggered:
        extraction_result = client.status_check.check_extract_archives_status(
            scan_code,
            wait=True,
            wait_retry_count=params.scan_number_of_tries,
            wait_retry_interval=5,
        )
        durations["extraction_duration"] = extraction_result.duration or 0.0

        if extraction_result.status in {"FAILED", "CANCELLED"}:
            error_msg = (
                extraction_result.error_message
                or "Archive extraction failed. Scan can not continue."
            )
            error_msg += (
                " An archive in the source can be damaged. Leave it out with --exclude, or "
                "use --disable-recursive-extraction."
            )
            raise ProcessError(f"Archive extraction failed for scan '{scan_code}': {error_msg}")
        print("✓ Archive extracted")
    else:
        print("No archives to extract")

    _force_kb_only(params)
    print_section("Running Scans")
    return execute_scan_workflow(client, params, scan_code, durations, emit_summary=False)


def _import_da_report(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    scan_code: str,
    report_path: str,
) -> bool:
    """Upload analyzer-result.json and wait for import-only DA."""
    print("\nImporting dependency analysis results...")
    try:
        client.scan_content.upload_da_results(scan_code=scan_code, path=report_path)
        logger.debug("Dependency analysis results uploaded for '%s'", scan_code)
    except Exception as e:
        logger.error(
            "Failed to upload dependency analysis file for '%s': %s",
            scan_code,
            e,
            exc_info=True,
        )
        raise WorkbenchAgentError(
            f"Failed to upload dependency analysis file: {e}",
            details={"error": str(e)},
        ) from e

    wait = not getattr(params, "no_wait", False)
    with cancel_on_interrupt(client, scan_code, "DEPENDENCY_ANALYSIS", enabled=wait):
        try:
            client.scan_operations.start_da_import(scan_code=scan_code)
            logger.debug("Dependency analysis import initiated for '%s'", scan_code)
        except Exception as e:
            logger.error(
                "Failed to start dependency analysis import for '%s': %s",
                scan_code,
                e,
                exc_info=True,
            )
            raise WorkbenchAgentError(
                f"Failed to start dependency analysis import: {e}",
                details={"error": str(e)},
            ) from e

        if not wait:
            print("Exiting without waiting for DA import completion (--no-wait).")
            return True

        try:
            print("Waiting for Dependency Analysis import to complete...")
            client.status_check.check_dependency_analysis_status(
                scan_code,
                wait=True,
                wait_retry_count=params.scan_number_of_tries,
                wait_retry_interval=3,
            )
            print("✓ Dependency analysis imported")
            return True
        except (ProcessTimeoutError, ProcessError):
            raise
        except Exception as e:
            raise WorkbenchAgentError(
                f"Error during dependency analysis import: {e}",
                details={"error": str(e)},
            ) from e


def _run_dependency_analysis(
    params: argparse.Namespace,
    toolbox_wrapper: ToolboxWrapper,
    eco: Optional[AnalyzeEcosystem],
    *,
    resolver_mode: bool,
    emit_sources: bool,
    project_settings_path: Optional[str],
) -> DaPipelineResult:
    """Run the Toolbox mode that fits the build tool and the Toolbox version."""
    fossid_conf_path = getattr(params, "fossid_conf_path", None)
    timeout = int(getattr(params, "da_timeout", 3600))
    if eco is None:
        return toolbox_wrapper.run_da_manifest_scan(
            input_path=params.path,
            ecosystem=(getattr(params, "ecosystem", None) or "").strip() or None,
            pin_resolver=resolver_mode,
            fossid_conf_path=fossid_conf_path,
            project_settings_path=project_settings_path,
            timeout=timeout,
        )
    options = eco.pipeline_kwargs(params)
    if resolver_mode and eco.resolver_mode:
        others = other_builds(params)
        for other in others:
            options = {**other.pipeline_kwargs(params), **options}
        return toolbox_wrapper.run_da_resolver(
            input_path=params.path,
            build_tool=eco.name,
            other_build_tools=[other.name for other in others],
            only_build_tool=not getattr(params, "_ecosystem_detected", False),
            install=bool(options.get("force_pipeline_build")),
            options=options,
            fossid_conf_path=fossid_conf_path,
            project_settings_path=project_settings_path,
            timeout=timeout,
        )
    return toolbox_wrapper.run_da_pipeline(
        input_path=params.path,
        emit_source_files=emit_sources,
        fossid_conf_path=fossid_conf_path,
        project_settings_path=project_settings_path,
        timeout=timeout,
        **options,
    )


def _drop_unshipped(
    params: argparse.Namespace,
    eco: Optional[AnalyzeEcosystem],
    report_path: str,
    project_settings_path: Optional[str],
) -> int:
    """Apply FDA's own test and build settings to a Gradle report, which Toolbox does not do."""
    if eco is None or "gradle" not in (eco.name, *(o.name for o in other_builds(params))):
        return 0
    scopes = enabled_java_scopes(
        getattr(params, "fossid_conf_path", None),
        project_settings_path,
        find_da_settings_file(params.path),
    )
    return drop_unshipped_gradle_packages(
        report_path,
        keep_tests="test" in scopes,
        keep_processors="build" in scopes,
    )


def _falls_back(params: argparse.Namespace, eco: Optional[AnalyzeEcosystem]) -> bool:
    """Whether the manifests may stand in for a failed build of ``eco``."""
    return (
        eco is not None and eco.buildless_fallback and getattr(params, "buildless_fallback", True)
    )


def _check_dependency_report(
    params: argparse.Namespace, report: DependencyReport, eco: Optional[AnalyzeEcosystem]
) -> None:
    """
    Stop before Workbench is changed when the build tool did not give a usable report.

    A failed Maven or Gradle build is no reason to stop, unless the user asked for that:
    the report then has what its manifests say.
    """
    if eco is None:
        return
    for issue in report.issues_of(BUILD_FAILED):
        builds = (eco, *other_builds(params))
        failed = next((build for build in builds if issue.message.startswith(build.label)), eco)
        hint = f" {failed.failure_hint}" if failed.failure_hint else ""
        problem = f"{failed.label} could not resolve the project: {failure_cause(issue)}{hint}"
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


def _reads_npm(
    params: argparse.Namespace, eco: Optional[AnalyzeEcosystem], resolver_mode: bool
) -> bool:
    """Whether this run reads the npm manifests of the project."""
    if eco is not None:
        detected = getattr(params, "_ecosystem_detected", False)
        return bool(detected and resolver_mode and eco.resolver_mode)
    return (getattr(params, "ecosystem", None) or "npm").strip().lower() == "npm"


def _run_import_search(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    toolbox_wrapper: ToolboxWrapper,
    report: DependencyReport,
    source_root: str,
    scan_code: str,
    *,
    kb_performed: bool,
    gaps: List[Gap],
) -> None:
    """Report imported libraries that nothing accounts for. Never fails the command."""
    try:
        imports = collect_imports(source_root, getattr(params, "exclude", None))
        if not imports:
            return
        print_section("Imported Libraries")
        if getattr(params, "no_wait", False):
            print("Import search was skipped: --no-wait leaves no results to compare with.")
            return
        conf_path = getattr(params, "fossid_conf_path", None)
        timeout = int(getattr(params, "da_timeout", 3600))
        name_packages(imports, toolbox_wrapper, fossid_conf_path=conf_path, timeout=timeout)
        matches = client.scans.get_results(scan_code) if kb_performed else []
        answers = compare_imports(imports, report.packages, matches)
        print_import_search(
            answers,
            signature_scan=kb_performed,
            incomplete_dependencies=bool(gaps),
        )
    except Exception as e:
        logger.warning("Import search failed, continuing without it: %s", e)


@handler_error_wrapper
def handle_analyze(client: "WorkbenchClient", params: argparse.Namespace) -> bool:
    """
    Handler for the ``analyze`` command.

    Workflow:
    1. Run FossID Toolbox DA for managed dependencies, with the target
       project's Workbench DA settings when it has any. The build tool
       resolves its own build and the Knowledge Base the other manifests.
       ``--buildless`` runs a manifest scan instead, which also stands in
       for a failed Maven or Gradle build. Other failed builds, and all of
       them with ``--no-buildless-fallback``, stop here, before Workbench
       is changed.
    2. KB-scan first-party sources per ecosystem strategy (sidecar list
       or project ``--path``), unless ``--dependency-analysis-only``.
       ``--buildless`` always uses the project tree.
    3. Import the Toolbox ``analyzer-result.json`` into the same scan
    4. Search source imports (``--import-search``) and report the coverage
    """
    print_section(f"Running {params.command.upper()} Command")
    eco = prepare_analyze_run(params)
    if eco is None:
        first_party_strategy = FirstPartyStrategy.PATH
        print("Resolving dependencies from manifests, without a build tool.")
    else:
        first_party_strategy = eco.first_party

    path = params.path
    blind_scan = bool(getattr(params, "blind_scan", False))
    da_only = bool(getattr(params, "dependency_analysis_only", False))
    if getattr(params, "run_dependency_analysis", False):
        logger.debug(
            "--run-dependency-analysis is ignored on analyze; "
            "Toolbox DA results are always imported."
        )

    toolbox_wrapper = ToolboxWrapper(
        toolbox_path=resolve_fossid_toolbox_path(getattr(params, "fossid_toolbox_path", None)),
        timeout=str(getattr(params, "fossid_toolbox_timeout", 300)),
    )
    version = toolbox_wrapper.get_version()
    toolbox_wrapper.validate_toolbox_version(version)
    if eco is not None and eco.minimum_toolbox:
        if not toolbox_at_least(version, eco.minimum_toolbox):
            raise ProcessError(
                f"analyze -e {eco.name} needs FossID Toolbox {eco.minimum_toolbox} or later "
                f"(found: {version})."
            )
    resolver_mode = toolbox_at_least(version, RESOLVER_TOOLBOX_VERSION)
    detected = bool(getattr(params, "_ecosystem_detected", False))
    # -e asks for one build only. Otherwise the whole project is analyzed.
    unchecked_manifests: List[str] = []
    if eco is not None and detected and not (resolver_mode and eco.resolver_mode):
        unchecked_manifests = find_other_manifests(path, eco, getattr(params, "exclude", None))

    pipeline_result = None
    staging_dir = None
    staging_owned = False
    project_settings: Optional[ProjectDaSettings] = None

    # Sidecar ecosystems need --emit-source-files; path strategy does not.
    emit_sources = (not da_only) and (first_party_strategy is FirstPartyStrategy.SIDECAR)

    try:
        # --- 1. Managed deps via Toolbox DA ---
        project_settings = _project_da_settings(client, params, toolbox_wrapper)
        if _reads_npm(params, eco, resolver_mode):
            orphans = find_orphan_node_modules(path, getattr(params, "exclude", None))
            if orphans and toolbox_wrapper.supports_project_settings():
                project_settings = read_node_modules(project_settings)
                print(
                    f"No package.json next to {orphans[0]}: reading the installed packages instead."
                )
        project_settings_path = project_settings.path if project_settings else None
        build_error: Optional[ProcessError] = None
        try:
            pipeline_result = _run_dependency_analysis(
                params,
                toolbox_wrapper,
                eco,
                resolver_mode=resolver_mode,
                emit_sources=emit_sources,
                project_settings_path=project_settings_path,
            )
        except ProcessError as e:
            # A later Toolbox falls back itself, and says so in its report.
            timed_out = isinstance(e, ProcessTimeoutError)
            if resolver_mode or timed_out or not _falls_back(params, eco):
                raise
            build_error = e
            pipeline_result = toolbox_wrapper.run_da_manifest_scan(
                input_path=path,
                ecosystem=None if detected else params.ecosystem,
                fossid_conf_path=getattr(params, "fossid_conf_path", None),
                project_settings_path=project_settings_path,
                timeout=int(getattr(params, "da_timeout", 3600)),
            )
            unchecked_manifests = []
        left_out = _drop_unshipped(params, eco, pipeline_result.report_path, project_settings_path)
        report = load_dependency_report(pipeline_result.report_path)
        if build_error and eco:
            report = with_failed_build(report, eco.label, str(build_error))
        _check_dependency_report(params, report, eco)
        build_failed = bool(report.issues_of(BUILD_FAILED))
        print_dependency_result(report, eco)
        if left_out:
            print(
                f"Left out {left_out} {'package' if left_out == 1 else 'packages'} used only by "
                "tests or annotation processors, as the dependency scope settings say."
            )
        # A sidecar run scans the sources of one target, not the project tree.
        unread_manifests = (
            find_unread_manifests(
                path, None if build_failed else eco, getattr(params, "exclude", None)
            )
            if first_party_strategy is FirstPartyStrategy.PATH
            else {}
        )
        gaps = find_gaps(
            report,
            eco,
            unread_manifests=unread_manifests,
            unchecked_manifests=unchecked_manifests,
            unchecked_builds=[
                name
                for name in getattr(params, "_other_build_tools", [])
                if name == "bazel"
                or not (build_error or (resolver_mode and eco and eco.resolver_mode))
            ],
        )

        # --- 2. First-party KB scan (upload or blind) ---
        print_section("Project and Scan Checks")
        _, scan_code, scan_is_new = find_or_create_project_and_scan(client, params)

        if not scan_is_new:
            print_section("Pre-Flight Checks")
            scan_pre_flight_check(client, scan_code, params)
        else:
            logger.debug("Skipping idle checks - new scan is guaranteed to be idle")

        durations = {
            "kb_scan": 0.0,
            "dependency_analysis": 0.0,
            "extraction_duration": 0.0,
        }
        kb_performed = False
        skip_kb_message = None
        skipped_folders: List[SkippedFolder] = []

        if da_only:
            skip_kb_message = (
                "--dependency-analysis-only: skipping first-party " "source discovery and KB scan."
            )
        else:
            resolved = resolve_first_party(
                strategy=first_party_strategy,
                project_path=path,
                sources_sidecar=pipeline_result.sources_path,
                user_excludes=getattr(params, "exclude", None),
                blind_scan=blind_scan,
            )
            # The upload adds to this list while it builds the archive.
            skipped_folders = resolved.skipped
            note = eco.source_scan_note(params) if eco and eco.source_scan_note else None
            if note:
                print(note)
            if resolved.scan_root is None:
                if eco is None:
                    scope_label = (getattr(params, "ecosystem", None) or "").strip() or "manifests"
                else:
                    scope_label = eco.scope_label(params)
                skip_kb_message = (
                    "No first-party source files found for "
                    f"{scope_label}; skipping KB scan and "
                    "importing the dependency graph only."
                )
            else:
                staging_dir = resolved.scan_root
                staging_owned = resolved.owned
                logger.info(
                    "First-party KB via %s strategy for %s",
                    first_party_strategy.value,
                    eco.name if eco is not None else "buildless",
                )
                if blind_scan:
                    kb_ok = _run_blind_scan_sources(
                        client, params, scan_code, scan_is_new, staging_dir, durations
                    )
                else:
                    kb_ok = _run_upload_sources(
                        client,
                        params,
                        scan_code,
                        scan_is_new,
                        resolved,
                        durations,
                    )
                if not kb_ok:
                    return False
                kb_performed = True

        if skip_kb_message:
            print_section("Running Scans")
            print(skip_kb_message)

        # --- 3. Import Toolbox DA report into the same scan ---
        import_ok = _import_da_report(
            client,
            params,
            scan_code,
            pipeline_result.report_path,
        )
        if not import_ok:
            return False

        print_analysis_summary(
            client,
            params,
            scan_code,
            durations,
            kb_performed=kb_performed,
            da_imported=not getattr(params, "no_wait", False),
        )
        import_search = getattr(params, "import_search", None)
        if import_search if import_search is not None else not da_only:
            _run_import_search(
                client,
                params,
                toolbox_wrapper,
                report,
                staging_dir or path,
                scan_code,
                kb_performed=kb_performed,
                gaps=gaps,
            )
        gaps += find_uncovered_packages(path, skipped_folders, report)
        print_coverage(path, report, gaps, skipped_folders)
        return True
    finally:
        if staging_dir and staging_owned:
            shutil.rmtree(staging_dir, ignore_errors=True)
        if pipeline_result:
            shutil.rmtree(pipeline_result.output_dir, ignore_errors=True)
        if project_settings:
            shutil.rmtree(project_settings.directory, ignore_errors=True)
