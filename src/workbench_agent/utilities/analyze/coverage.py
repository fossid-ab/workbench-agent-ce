"""What an ``analyze`` run did not cover, and why."""

from __future__ import annotations

import os
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import PurePath
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from workbench_agent.utilities.analyze.first_party import path_exclusion_names
from workbench_agent.utilities.analyze.languages import JAVA, LANGUAGES, all_folder_rules
from workbench_agent.utilities.analyze.registry import AnalyzeEcosystem
from workbench_agent.utilities.analyze.report import (
    BUILD_FAILED,
    DependencyReport,
    ReportIssue,
    failure_cause,
)
from workbench_agent.utilities.section import print_section
from workbench_agent.utilities.toolbox_wrapper import RESOLVER_TOOLBOX_VERSION
from workbench_agent.utilities.upload_data_prep import SkippedFolder, walk_source_tree

_KB_FAILURE = "kb_request_failure"
_UNRESOLVED = "unresolved_dependency"
_LEFT_OUT = "manifests_skipped_by_config"
_SHOWN = 5

# Toolbox never reads manifests below a folder with one of these names, and does
# not say so.
_UNREAD_FOLDERS = frozenset({"target", "dist", "build", "__pycache__", ".venv", "venv", "vendor"})

# Left out of every scan and never of interest to the user.
_QUIET_FOLDERS = frozenset({".git", ".svn", ".hg", ".idea", ".vscode", "__pycache__"})


@dataclass(frozen=True)
class Gap:
    """Something the results do not cover."""

    title: str
    details: Tuple[str, ...] = ()


def find_unread_manifests(
    project_path: str,
    ecosystem: Optional[AnalyzeEcosystem],
    user_excludes: Optional[object] = None,
) -> Dict[str, int]:
    """
    Count manifests in scanned folders that Toolbox does not look into.

    Maven and Gradle read the manifests of their own modules themselves, so
    those are not counted when one of them ran.
    """
    found: Counter[str] = Counter()
    for path in _manifests(project_path, ecosystem, user_excludes):
        for depth, part in enumerate(path.parts[:-1], start=1):
            if part in _UNREAD_FOLDERS:
                found[str(PurePath(*path.parts[:depth]))] += 1
                break
    return dict(found)


def find_other_manifests(
    project_path: str,
    ecosystem: AnalyzeEcosystem,
    user_excludes: Optional[object] = None,
) -> List[str]:
    """List manifests in the source tree that do not belong to the build of ``ecosystem``."""
    return sorted(str(path) for path in _manifests(project_path, ecosystem, user_excludes))


def _manifests(
    project_path: str, ecosystem: Optional[AnalyzeEcosystem], user_excludes: Optional[object]
) -> Iterator[PurePath]:
    covered = JAVA.manifests if ecosystem and ecosystem.name in ("maven", "gradle") else ()
    names = [name for language in LANGUAGES for name in language.manifests if name not in covered]
    tree = walk_source_tree(project_path, path_exclusion_names(user_excludes), all_folder_rules())
    for relative_file, included in tree:
        path = PurePath(relative_file)
        if included and any(fnmatchcase(path.name, name) for name in names):
            yield path


def find_gaps(
    report: DependencyReport,
    ecosystem: Optional[AnalyzeEcosystem],
    *,
    unread_manifests: Optional[Dict[str, int]] = None,
    unchecked_manifests: Sequence[str] = (),
    unchecked_builds: Sequence[str] = (),
) -> List[Gap]:
    """
    List what the dependency report does not cover.

    ``unchecked_manifests`` are those left out because Toolbox could only read
    the build of ``ecosystem``, although the user did not ask for that.
    ``unchecked_builds`` are the other build tools whose files Toolbox did not read.
    """
    gaps: List[Gap] = []
    by_kind: Dict[str, List[ReportIssue]] = defaultdict(list)
    for issue in report.issues or ():
        by_kind[issue.kind].append(issue)

    kb_failures = by_kind.pop(_KB_FAILURE, [])
    if kb_failures:
        gaps.append(_kb_gap(kb_failures))

    unresolved = by_kind.pop(_UNRESOLVED, [])
    if unresolved:
        title = f"{_count(len(unresolved), 'dependency', 'dependencies')} not found"
        title += " in the Knowledge Base. Indirect dependencies can be missing"
        if kb_failures:
            title += " (likely caused by the failed requests)"
        gaps.append(Gap(title, _details([issue.message for issue in unresolved])))

    if any(issue.message.startswith("Maven ") for issue in by_kind.get(BUILD_FAILED, [])):
        # The cause names the module, and its manifest was read after all.
        by_kind.pop("maven_module_failed", None)
    for issue in by_kind.pop(BUILD_FAILED, []):
        title = f"The {issue.message.split(' ', 1)[0]} build failed, so its manifests were read"
        title += " instead. Versions can be less exact"
        gaps.append(Gap(title, _details([failure_cause(issue)])))

    gap_kinds = ecosystem.gap_kinds if ecosystem else ()
    for kind, issues in by_kind.items():
        if kind in gap_kinds or any(issue.severity == "ERROR" for issue in issues):
            title = f"{_count(len(issues), 'problem', 'problems')} reported by Toolbox"
            gaps.append(Gap(f"{title} ({kind})", _details([issue.message for issue in issues])))

    for folder, count in sorted((unread_manifests or {}).items()):
        gaps.append(
            Gap(
                f"{folder}: {_count(count, 'manifest', 'manifests')} not analyzed, because "
                f"Toolbox does not look into folders named {PurePath(folder).name!r}"
            )
        )
    if unchecked_manifests and ecosystem:
        title = f"{_count(len(unchecked_manifests), 'manifest', 'manifests')} outside the "
        title += f"{ecosystem.label} build not analyzed. "
        title += (
            f"This needs FossID Toolbox {RESOLVER_TOOLBOX_VERSION} or later"
            if ecosystem.resolver_mode
            else "Analyze them with --buildless in another scan"
        )
        gaps.append(Gap(title, _details(unchecked_manifests)))
    for build in unchecked_builds:
        gaps.append(Gap(f"The {build} build was not analyzed. Use -e {build} in another scan"))
    if report.issues is None:
        gaps.append(Gap("Toolbox did not report issues, so problems it found are not listed here"))
    return gaps


def find_uncovered_packages(
    project_path: str, skipped: Sequence[SkippedFolder], report: DependencyReport
) -> List[Gap]:
    """``node_modules`` is never scanned, so nothing may report what it holds."""
    manifests = {os.path.realpath(manifest) for manifest in report.manifests if manifest}
    gaps = []
    for folder in skipped:
        parent, name = os.path.split(folder.path)
        if name != "node_modules" or os.path.isfile(
            os.path.join(project_path, parent, "package.json")
        ):
            continue
        inside = os.path.realpath(os.path.join(project_path, folder.path)) + os.sep
        if not any(manifest.startswith(inside) for manifest in manifests):
            gaps.append(
                Gap(f"{folder.path} is not scanned, and there is no package.json next to it")
            )
    return gaps


def print_dependency_result(
    report: DependencyReport, ecosystem: Optional[AnalyzeEcosystem]
) -> None:
    """Say what Toolbox found and who resolved it."""
    print(f"Found {_count(len(report.packages), 'package', 'packages')}.")
    for manager, scopes in sorted(report.graphs.items()):
        by_build_tool = ecosystem is not None and manager not in report.kb_managers
        resolver = "the Knowledge Base"
        if by_build_tool and ecosystem:
            # Maven and Gradle can run together. Other tools name packages of any manager.
            resolver = manager if manager in ("Maven", "Gradle") else ecosystem.label
        counts = ", ".join(f"{scope} {count}" for scope, count in sorted(scopes.items()))
        print(f"  - {manager}, resolved by {resolver}: {counts or 'no direct packages'}")


def print_coverage(
    project_path: str,
    report: DependencyReport,
    gaps: Sequence[Gap],
    skipped: Sequence[SkippedFolder],
) -> None:
    """Print the section that ends every ``analyze`` run."""
    print_section("Coverage")
    by_reason: Dict[str, List[str]] = defaultdict(list)
    for folder in skipped:
        if os.path.basename(folder.path) not in _QUIET_FOLDERS:
            by_reason[folder.reason].append(folder.path)
    if by_reason:
        print("Not in the source scan:")
        for reason, paths in sorted(by_reason.items()):
            print(f"  - {reason}: {_shorten(sorted(paths))}")
    for issue in report.issues_of(_LEFT_OUT):
        print(f"Left out by your options: {_left_out(project_path, issue.message)}")
    if not gaps:
        print("No known gaps.")
        return
    print("Not covered:")
    for gap in gaps:
        print(f"  - {gap.title}{':' if gap.details else '.'}")
        for detail in gap.details:
            print(f"      {detail}")


def _left_out(project_path: str, message: str) -> str:
    """Shorten "-e maven limits ... so 2 other manifest(s) were not analyzed: a, b"."""
    for root in (os.path.abspath(project_path), os.path.realpath(project_path)):
        message = message.replace(root + os.sep, "")
    match = re.match(r"(-e \S+) limits .*?: (.+)$", message, re.DOTALL)
    if not match:
        return message
    paths = match.group(2).split(", ")
    return f"{match.group(1)} covers one build, so these were not analyzed: {_shorten(paths)}"


def _kb_gap(failures: List[ReportIssue]) -> Gap:
    statuses = [re.search(r"failed with (HTTP \d{3})", issue.message) for issue in failures]
    known = Counter(match.group(1) for match in statuses if match)
    cause = known.most_common(1)[0][0] if known else failures[0].message[:200]
    title = f"{_count(len(failures), 'request', 'requests')} to the Knowledge Base failed ({cause})"
    title += ". Licenses, vulnerabilities and indirect dependencies can be missing"
    if cause in ("HTTP 401", "HTTP 403"):
        title += ". Check that the login Toolbox uses has access to dependency data"
    if cause == "HTTP 401":
        title += (
            ". A login saved with 'fossid-toolbox auth login' is used before the token in "
            "fossid.conf, also when it has expired: see 'fossid-toolbox auth status'"
        )
    return Gap(title)


def _details(messages: Sequence[str]) -> Tuple[str, ...]:
    unique = list(dict.fromkeys(" ".join(message.split()) for message in messages))
    shown = [message[:300] for message in unique[:_SHOWN]]
    if len(unique) > _SHOWN:
        shown.append(f"and {len(unique) - _SHOWN} more (see the log with --log DEBUG)")
    return tuple(shown)


def _shorten(paths: Sequence[str]) -> str:
    more = f" and {len(paths) - _SHOWN} more" if len(paths) > _SHOWN else ""
    return ", ".join(paths[:_SHOWN]) + more


def _count(number: int, one: str, many: str) -> str:
    return f"{number} {one if number == 1 else many}"
