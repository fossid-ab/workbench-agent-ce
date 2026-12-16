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
from typing import TYPE_CHECKING, Optional

from workbench_agent.api.exceptions import ProcessError, ProcessTimeoutError
from workbench_agent.exceptions import WorkbenchAgentError
from workbench_agent.utilities.analyze.ecosystem import (
    da_pipeline_kwargs,
    ecosystem_first_party_strategy,
    ecosystem_scope_label,
    prepare_analyze_run,
)
from workbench_agent.utilities.analyze.first_party import (
    FirstPartyStrategy,
    resolve_first_party,
)
from workbench_agent.utilities.analyze.project_da_settings import (
    ProjectDaSettings,
    prepare_project_da_settings,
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
    ToolboxWrapper,
    resolve_fossid_toolbox_path,
    validate_fossid_file,
)
from workbench_agent.utilities.upload_data_prep import (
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
        validate_fossid_file(hash_file_path)
        print("Hash validation successful.")

        if not scan_is_new:
            print("\nClearing existing scan content...")
            try:
                client.scan_content.remove_uploaded_content(scan_code, "")
                print("Successfully cleared existing scan content.")
            except Exception as e:
                logger.warning("Failed to clear existing scan content: %s", e)
                print("Continuing with hash upload...")

        print("\nUploading hashes to Workbench...")
        client.scan_content.upload_scan_target(scan_code, hash_file_path)
        print("Hashes uploaded successfully!")

        _force_kb_only(params)
        print_section("Running Scans")
        return execute_scan_workflow(client, params, scan_code, durations, emit_summary=False)
    finally:
        cleanup_temp_path(hash_file_path)


def _run_upload_sources(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    scan_code: str,
    scan_is_new: bool,
    staging_dir: str,
    durations: dict,
    archive_exclusions=None,
) -> bool:
    """Upload staged sources and run the KB scan."""
    if not scan_is_new:
        print("\nClearing existing scan content...")
        try:
            client.scan_content.remove_uploaded_content(scan_code, "")
            print("Successfully cleared existing scan content.")
        except Exception as e:
            logger.warning("Failed to clear existing scan content: %s", e)
            print("Continuing with upload...")

    print_section("Preparing Scan Target")
    with prepare_scan_target(staging_dir, exclusions=archive_exclusions) as upload_path:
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


@handler_error_wrapper
def handle_analyze(client: "WorkbenchClient", params: argparse.Namespace) -> bool:
    """
    Handler for the ``analyze`` command.

    Workflow:
    1. Run FossID Toolbox DA for managed dependencies, with the target
       project's Workbench DA settings when it has any. The default is
       ``da --pipeline``. ``--buildless`` runs a manifest scan instead
       (every ecosystem Toolbox DA supports).
    2. KB-scan first-party sources per ecosystem strategy (sidecar list
       or project ``--path``), unless ``--dependency-analysis-only``.
       ``--buildless`` always uses the project tree.
    3. Import the Toolbox ``analyzer-result.json`` into the same scan
    """
    print_section(f"Running {params.command.upper()} Command")
    buildless = bool(getattr(params, "buildless", False))
    eco = prepare_analyze_run(params)
    if buildless:
        first_party_strategy = FirstPartyStrategy.PATH
        print(
            "Buildless mode: resolving dependencies from manifests "
            "with Toolbox DA (not the build tool)."
        )
    else:
        first_party_strategy = ecosystem_first_party_strategy(params)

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

    pipeline_result = None
    staging_dir = None
    staging_owned = False
    project_settings: Optional[ProjectDaSettings] = None

    # Sidecar ecosystems need --emit-source-files; path strategy does not.
    emit_sources = (not da_only) and (first_party_strategy is FirstPartyStrategy.SIDECAR)

    try:
        # --- 1. Managed deps via Toolbox DA ---
        project_settings = _project_da_settings(client, params, toolbox_wrapper)
        project_settings_path = project_settings.path if project_settings else None
        if buildless:
            ecosystem = (getattr(params, "ecosystem", None) or "").strip() or None
            pipeline_result = toolbox_wrapper.run_da_manifest_scan(
                input_path=path,
                ecosystem=ecosystem,
                fossid_conf_path=getattr(params, "fossid_conf_path", None),
                project_settings_path=project_settings_path,
                timeout=int(getattr(params, "da_timeout", 3600)),
            )
        else:
            pipeline_result = toolbox_wrapper.run_da_pipeline(
                input_path=path,
                emit_source_files=emit_sources,
                fossid_conf_path=getattr(params, "fossid_conf_path", None),
                project_settings_path=project_settings_path,
                timeout=int(getattr(params, "da_timeout", 3600)),
                **da_pipeline_kwargs(params),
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
            if resolved.scan_root is None:
                if buildless:
                    scope_label = (getattr(params, "ecosystem", None) or "").strip() or "manifests"
                else:
                    scope_label = ecosystem_scope_label(params)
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
                        staging_dir,
                        durations,
                        archive_exclusions=resolved.archive_exclusions,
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
        return True
    finally:
        if staging_dir and staging_owned:
            shutil.rmtree(staging_dir, ignore_errors=True)
        if pipeline_result:
            shutil.rmtree(pipeline_result.output_dir, ignore_errors=True)
        if project_settings:
            shutil.rmtree(project_settings.directory, ignore_errors=True)
