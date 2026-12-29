"""Finds the manifests and installed packages in a project, before and after the analysis."""

from __future__ import annotations

import os
from collections import Counter
from fnmatch import fnmatchcase
from pathlib import PurePath
from typing import Dict, Iterator, List, Optional, Sequence

from workbench_agent.utilities.analyze.first_party import parse_exclude_names, path_exclusion_names
from workbench_agent.utilities.analyze.languages import LANGUAGES, all_folder_rules
from workbench_agent.utilities.analyze.languages.language import InstalledPackages
from workbench_agent.utilities.analyze.registry import AnalyzeEcosystem
from workbench_agent.utilities.upload_data_prep import walk_source_tree

# Toolbox never reads manifests below a folder with one of these names, and does
# not say so.
_UNREAD_FOLDERS = frozenset({"target", "dist", "build", "__pycache__", ".venv", "venv", "vendor"})


def find_unread_manifests(
    project_path: str,
    builds: Sequence[AnalyzeEcosystem],
    user_excludes: Optional[object] = None,
) -> Dict[str, int]:
    """
    Count manifests in scanned folders that Toolbox does not look into.

    ``builds`` are the build tools that ran and did not fail. They read the
    manifests of their own modules themselves, so those are not counted.
    """
    found: Counter[str] = Counter()
    for path in _manifests(project_path, builds, user_excludes):
        for depth, part in enumerate(path.parts[:-1], start=1):
            if part in _UNREAD_FOLDERS:
                found[str(PurePath(*path.parts[:depth]))] += 1
                break
    return dict(found)


def find_other_manifests(
    project_path: str,
    builds: Sequence[AnalyzeEcosystem],
    user_excludes: Optional[object] = None,
) -> List[str]:
    """List manifests in the source tree that none of ``builds`` reads."""
    return sorted(str(path) for path in _manifests(project_path, builds, user_excludes))


def _manifests(
    project_path: str, builds: Sequence[AnalyzeEcosystem], user_excludes: Optional[object]
) -> Iterator[PurePath]:
    covered = {name for build in builds for name in build.reads_manifests}
    names = [name for language in LANGUAGES for name in language.manifests if name not in covered]
    tree = walk_source_tree(project_path, path_exclusion_names(user_excludes), all_folder_rules())
    for relative_file, included in tree:
        path = PurePath(relative_file)
        if included and any(fnmatchcase(path.name, name) for name in names):
            yield path


def find_orphan_packages(
    project_path: str, installed: InstalledPackages, user_excludes: Optional[object] = None
) -> List[str]:
    """
    Folders of installed packages to read, because no manifest names what they hold.

    Empty as soon as one of them has its manifest next to it. The FDA setting
    covers the whole project, and there it only makes the analysis much slower.
    """
    excluded = parse_exclude_names(user_excludes)
    found: List[str] = []
    for root, dirs, files in os.walk(project_path):
        if installed.folder in dirs and installed.folder not in excluded:
            if installed.manifest in files:
                return []
            found.append(os.path.relpath(os.path.join(root, installed.folder), project_path))
        dirs[:] = [
            name for name in dirs if name not in (".git", installed.folder) and name not in excluded
        ]
    return sorted(found)
