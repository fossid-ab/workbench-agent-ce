"""Finds libraries that the source code imports and nothing else accounts for.

The agent reads the imports from the files of the source scan. Toolbox names the
package that provides each one (``yaml`` is ``PyYAML``).

The findings are printed only. The report that Workbench imports is Toolbox's own.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import shutil
import tempfile
from collections import defaultdict
from enum import Enum
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import unquote

from workbench_agent.utilities.analyze.first_party import path_exclusion_names
from workbench_agent.utilities.analyze.languages import (
    all_folder_rules,
    import_search_languages,
)
from workbench_agent.utilities.analyze.languages.language import SourceImport
from workbench_agent.utilities.analyze.report import DependencyReport
from workbench_agent.utilities.section import print_section
from workbench_agent.utilities.toolbox_wrapper import ToolboxWrapper
from workbench_agent.utilities.upload_data_prep import walk_source_tree

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")

_SHOWN_LIBRARIES = 10
_SHOWN_FILES = 2


class Answer(str, Enum):
    """What accounts for an imported library."""

    MANAGED = "managed"
    COPIED = "copied in source"
    UNEXPLAINED = "unexplained"


def run_import_search(
    client: "WorkbenchClient",
    params: argparse.Namespace,
    toolbox: ToolboxWrapper,
    report: DependencyReport,
    source_root: str,
    scan_code: str,
    *,
    signature_scan: bool,
    incomplete_dependencies: bool,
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
        name_packages(imports, toolbox, fossid_conf_path=conf_path, timeout=timeout)
        matches = client.scans.get_results(scan_code) if signature_scan else []
        print_import_search(
            compare_imports(imports, report.packages, matches),
            signature_scan=signature_scan,
            incomplete_dependencies=incomplete_dependencies,
        )
    except Exception as e:
        logger.warning("Import search failed, continuing without it: %s", e)


def collect_imports(root: str, user_excludes: Optional[object] = None) -> List[SourceImport]:
    """Read the third-party imports of all files that the source scan includes."""
    tree = walk_source_tree(root, path_exclusion_names(user_excludes), all_folder_rules())
    paths = [path.replace(os.sep, "/") for path, included in tree if included]
    found: List[SourceImport] = []
    for language in import_search_languages():
        if language.imports:
            found.extend(language.imports.read(root, paths))
    return found


# --- Naming packages ---


def name_packages(
    imports: Sequence[SourceImport],
    toolbox: ToolboxWrapper,
    *,
    fossid_conf_path: Optional[str] = None,
    timeout: Optional[int] = None,
) -> None:
    """Ask Toolbox which package provides each import. Sets ``packages``."""
    if not imports:
        return
    probes = {
        f"i{number}{rules.suffix}": rules.statement(entry.name)
        for number, entry in enumerate(imports)
        if (rules := entry.language.imports)
    }
    document = _search_imports(probes, toolbox, fossid_conf_path, timeout)
    for number, packages in _packages_by_probe(document).items():
        if number < len(imports):
            imports[number].packages = packages


def _search_imports(
    files: Dict[str, str],
    toolbox: ToolboxWrapper,
    fossid_conf_path: Optional[str],
    timeout: Optional[int],
) -> Dict[str, Any]:
    """Run Toolbox's import search on ``files`` only, and return its report."""
    work_dir = tempfile.mkdtemp(prefix="workbench_agent_imports_")
    result = None
    try:
        input_path = os.path.join(work_dir, "imports")
        os.mkdir(input_path)
        for name, content in files.items():
            with open(os.path.join(input_path, name), "w", encoding="utf-8") as stream:
                stream.write(content)
        settings_path = os.path.join(work_dir, "settings.toml")
        with open(settings_path, "w", encoding="utf-8") as settings:
            settings.write("[dependency-analysis]\nda_only_unmanaged = 1\n")
            for language in import_search_languages():
                if language.imports:
                    settings.write(f"{language.imports.setting} = 1\n")
        result = toolbox.run_da_import_search(
            input_path=input_path,
            settings_path=settings_path,
            fossid_conf_path=fossid_conf_path,
            timeout=timeout,
        )
        with open(result.report_path, encoding="utf-8") as stream:
            document: Dict[str, Any] = json.load(stream)
        return document
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
        if result is not None:
            shutil.rmtree(result.output_dir, ignore_errors=True)


def _packages_by_probe(document: Dict[str, Any]) -> Dict[int, Tuple[str, ...]]:
    """Read package names per probe file. A scope is ``<project id>:<scope name>``."""
    graphs = document["analyzer"]["result"].get("dependency_graphs") or {}
    found: Dict[int, Tuple[str, ...]] = {}
    for graph in graphs.values():
        ids = graph.get("packages") or []
        for scope, roots in (graph.get("scopes") or {}).items():
            match = re.search(r"\bi(\d+)\.\w+:", scope)
            if match:
                # An id is ``<manager>:<namespace>:<name>:<version>``.
                names = {ids[root["root"]].split(":", 2)[2].rsplit(":", 1)[0] for root in roots}
                found[int(match.group(1))] = tuple(sorted(names))
    return found


# --- Comparing ---


def _managed_names(purls: Iterable[str]) -> Dict[str, Set[str]]:
    names: Dict[str, Set[str]] = defaultdict(set)
    for purl in purls:
        match = re.match(r"pkg:([^/]+)/([^@?#]+)", purl)
        if match:
            names[match.group(1)].add(unquote(match.group(2)))
    return names


def _is_copied(entry: SourceImport, matches: Sequence[Dict[str, Any]]) -> bool:
    """Whether the signature scan matched project files to a component with this name."""
    rules = entry.language.imports
    return rules is not None and any(
        match.get("match_type") in ("full", "partial")
        and bool(match.get("artifact"))
        and rules.is_copied(entry, match)
        for match in matches
    )


def compare_imports(
    imports: Sequence[SourceImport],
    managed_purls: Iterable[str],
    matches: Sequence[Dict[str, Any]],
) -> Dict[Answer, Dict[str, Set[str]]]:
    """
    Give each imported library one answer, with the files that import it.

    A name that resolves to the project's own code is only reported when the
    signature scan says that code is a copied library.
    """
    managed = _managed_names(managed_purls)
    answers: Dict[str, Answer] = {}
    files: Dict[str, Set[str]] = defaultdict(set)
    order = list(Answer)
    for entry in imports:
        if not entry.packages:
            continue
        copied = _is_copied(entry, matches)
        if entry.own_module and not copied:
            continue
        packages = managed.get(entry.language.purl_type or "", set())
        rules = entry.language.imports
        if not entry.own_module and rules and rules.is_managed(entry, packages):
            answer = Answer.MANAGED
        else:
            answer = Answer.COPIED if copied else Answer.UNEXPLAINED
        library = " or ".join(entry.packages[:3])
        files[library].update(entry.files)
        if library not in answers or order.index(answer) < order.index(answers[library]):
            answers[library] = answer
    result: Dict[Answer, Dict[str, Set[str]]] = {answer: {} for answer in Answer}
    for library, answer in answers.items():
        result[answer][library] = files[library]
    return result


def print_import_search(
    answers: Dict[Answer, Dict[str, Set[str]]],
    *,
    signature_scan: bool,
    incomplete_dependencies: bool,
) -> None:
    """Print the counts, and the libraries that nothing accounts for."""
    languages = " and ".join(language.label for language in import_search_languages())
    if not any(answers.values()):
        print(f"No third-party imports found in {languages} files.")
        return
    unexplained = answers[Answer.UNEXPLAINED]
    print(f"{languages} imports:")
    print(f"  - In the dependency list: {len(answers[Answer.MANAGED])}")
    if signature_scan:
        print(f"  - Copied in the source: {len(answers[Answer.COPIED])}")
        for library in sorted(answers[Answer.COPIED])[:_SHOWN_LIBRARIES]:
            print(f"      {library}")
        print(f"  - Not explained: {len(unexplained)}")
    else:
        print(f"  - Not in the dependency list: {len(unexplained)}")
    for library in sorted(unexplained)[:_SHOWN_LIBRARIES]:
        paths = sorted(unexplained[library])
        more = f" and {len(paths) - _SHOWN_FILES} more" if len(paths) > _SHOWN_FILES else ""
        print(f"      {library}, imported by {', '.join(paths[:_SHOWN_FILES])}{more}")
    if len(unexplained) > _SHOWN_LIBRARIES:
        print(f"      and {len(unexplained) - _SHOWN_LIBRARIES} more")
    if unexplained and incomplete_dependencies:
        print("The dependency list is incomplete (see Coverage), so some of these may be in it.")
