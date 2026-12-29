"""Scans the first-party sources of a project into a Workbench scan, for ``analyze``."""

from __future__ import annotations

import argparse
import logging
import shutil
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Iterator, List, Optional

from workbench_agent.api.exceptions import ProcessError
from workbench_agent.utilities.analyze.first_party import (
    ResolvedFirstParty,
    resolve_first_party,
)
from workbench_agent.utilities.analyze.registry import (
    AnalyzeEcosystem,
    first_party_strategy,
)
from workbench_agent.utilities.scan_workflows import execute_scan_workflow
from workbench_agent.utilities.section import print_section
from workbench_agent.utilities.toolbox_wrapper import (
    ToolboxWrapper,
    make_hash_paths_relative,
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


@dataclass(frozen=True)
class SourceScan:
    """The outcome of the source scan."""

    #: Folder that was scanned. ``None`` when there was nothing to scan.
    root: Optional[str] = None
    succeeded: bool = True
    skipped: List[SkippedFolder] = field(default_factory=list)

    @property
    def performed(self) -> bool:
        return self.root is not None


@contextmanager
def scan_sources(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    toolbox: ToolboxWrapper,
    ecosystem: Optional[AnalyzeEcosystem],
    sources_path: Optional[str],
    scan_code: str,
    scan_is_new: bool,
    durations: dict,
) -> Iterator[SourceScan]:
    """Scan the sources by upload or by hash. A staged copy exists until the end of the block."""
    if getattr(params, "dependency_analysis_only", False):
        print_section("Running Scans")
        print("--dependency-analysis-only: skipping first-party source discovery and KB scan.")
        yield SourceScan()
        return
    strategy = first_party_strategy(ecosystem)
    blind_scan = bool(getattr(params, "blind_scan", False))
    sources = resolve_first_party(
        strategy=strategy,
        project_path=params.path,
        sources_sidecar=sources_path,
        user_excludes=getattr(params, "exclude", None),
        blind_scan=blind_scan,
    )
    try:
        note = ecosystem.source_scan_note if ecosystem else None
        message = note(params) if note else None
        if message:
            print(message)
        if sources.scan_root is None:
            print_section("Running Scans")
            print(
                f"No first-party source files found for {_scope_label(params, ecosystem)}; "
                "skipping KB scan and importing the dependency graph only."
            )
            yield SourceScan(skipped=sources.skipped)
            return
        logger.info(
            "First-party KB via %s strategy for %s",
            strategy.value,
            ecosystem.name if ecosystem else "buildless",
        )
        if blind_scan:
            succeeded = blind_scan_sources(
                client, params, toolbox, scan_code, scan_is_new, sources.scan_root, durations
            )
        else:
            succeeded = upload_sources(client, params, scan_code, scan_is_new, sources, durations)
        # The upload adds to the skipped folders while it builds the archive.
        yield SourceScan(sources.scan_root, succeeded, sources.skipped)
    finally:
        if sources.scan_root and sources.owned:
            shutil.rmtree(sources.scan_root, ignore_errors=True)


def _scope_label(params: argparse.Namespace, ecosystem: Optional[AnalyzeEcosystem]) -> str:
    if ecosystem is not None:
        return ecosystem.scope_label(params)
    return (getattr(params, "ecosystem", None) or "").strip() or "manifests"


def _force_kb_only(params: argparse.Namespace) -> None:
    """Managed deps come from Toolbox DA import, not Workbench DA."""
    params.run_dependency_analysis = False
    params.dependency_analysis_only = False


def blind_scan_sources(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    toolbox: ToolboxWrapper,
    scan_code: str,
    scan_is_new: bool,
    staging_dir: str,
    durations: dict,
) -> bool:
    """Hash staged sources, upload, and run the KB scan (no Workbench DA)."""
    print_section("Blind-scanning first-party sources")
    enable_lac = not getattr(params, "skip_lac_extraction", False)
    print("Hashing staged sources with Toolbox...")
    hash_file_path = toolbox.generate_hashes(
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


def upload_sources(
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
