"""Scans the first-party sources of a project into a Workbench scan, for ``analyze``."""

from __future__ import annotations

import argparse
import logging
import shutil
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Dict, Iterator, List, Optional

from workbench_agent.utilities.analyze.first_party import (
    ResolvedFirstParty,
    resolve_first_party,
)
from workbench_agent.utilities.analyze.registry import (
    AnalyzeEcosystem,
    first_party_strategy,
)
from workbench_agent.utilities.prepare_scan import TargetScan
from workbench_agent.utilities.scan_content import extract_archives, upload_content
from workbench_agent.utilities.scan_workflows import execute_scan_workflow
from workbench_agent.utilities.section import print_section
from workbench_agent.utilities.source_hashes import hashed_sources
from workbench_agent.utilities.toolbox_wrapper import ToolboxWrapper
from workbench_agent.utilities.upload_data_prep import SkippedFolder, prepare_scan_target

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
    scan: TargetScan,
    durations: Dict[str, float],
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
                client, params, toolbox, scan, sources.scan_root, durations
            )
        else:
            succeeded = upload_sources(client, params, scan, sources, durations)
        # The upload adds to the skipped folders while it builds the archive.
        yield SourceScan(sources.scan_root, succeeded, sources.skipped)
    finally:
        if sources.scan_root and sources.owned:
            shutil.rmtree(sources.scan_root, ignore_errors=True)


def _scope_label(params: argparse.Namespace, ecosystem: Optional[AnalyzeEcosystem]) -> str:
    if ecosystem is not None:
        return ecosystem.scope_label(params)
    return (getattr(params, "ecosystem", None) or "").strip() or "manifests"


def blind_scan_sources(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    toolbox: ToolboxWrapper,
    scan: TargetScan,
    folder: str,
    durations: Dict[str, float],
) -> bool:
    """Upload the hashes of the sources and scan them."""
    print_section("Preparing Scan Target")
    with hashed_sources(toolbox, params, folder, manifests=False) as hashes:
        upload_content(client, scan, hashes, name="hashes")
    return _scan(client, params, scan, durations)


def upload_sources(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    scan: TargetScan,
    sources: ResolvedFirstParty,
    durations: Dict[str, float],
) -> bool:
    """Upload the sources and scan them."""
    assert sources.scan_root is not None
    print_section("Preparing Scan Target")
    with prepare_scan_target(
        sources.scan_root,
        exclusions=sources.archive_exclusions,
        folder_rules=sources.folder_rules,
        skipped=sources.skipped,
        require_files=True,
        skip_broken_archives=params.recursively_extract_archives,
    ) as archive:
        upload_content(client, scan, archive)
    extract_archives(
        client,
        params,
        scan.scan_code,
        hint=" An archive in the source can be damaged. Leave it out with --exclude, or "
        "use --disable-recursive-extraction.",
    )
    return _scan(client, params, scan, durations)


def _scan(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    scan: TargetScan,
    durations: Dict[str, float],
) -> bool:
    # The dependencies come from the Toolbox report, not from Workbench.
    params.run_dependency_analysis = False
    params.dependency_analysis_only = False
    print_section("Running Scans")
    return execute_scan_workflow(
        client,
        params,
        scan.scan_code,
        durations,
        target_project_code=scan.project_code,
        emit_summary=False,
    )
