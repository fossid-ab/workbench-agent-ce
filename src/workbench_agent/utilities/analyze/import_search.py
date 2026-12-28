"""Finds libraries that the source code imports and nothing else accounts for.

The agent reads the imports from the files of the source scan. Toolbox names the
package that provides each one (``yaml`` is ``PyYAML``).

The findings are printed only. The report that Workbench imports is Toolbox's own.
"""

from __future__ import annotations

import ast
import json
import logging
import os
import re
import shutil
import sys
import tempfile
import warnings
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import PurePosixPath
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import unquote

from workbench_agent.utilities.analyze.first_party import path_exclusion_names
from workbench_agent.utilities.analyze.languages import (
    GO,
    PYTHON,
    Language,
    all_folder_rules,
    import_search_languages,
)
from workbench_agent.utilities.toolbox_wrapper import ToolboxWrapper
from workbench_agent.utilities.upload_data_prep import walk_source_tree

logger = logging.getLogger("workbench-agent")

_MAX_SOURCE_SIZE = 4 * 1024 * 1024
_SHOWN_LIBRARIES = 10
_SHOWN_FILES = 2


class Answer(str, Enum):
    """What accounts for an imported library."""

    MANAGED = "managed"
    COPIED = "copied in source"
    UNEXPLAINED = "unexplained"


@dataclass
class SourceImport:
    """One imported name, the files that import it and the package it belongs to."""

    language: Language
    name: str
    files: Set[str] = field(default_factory=set)
    #: Path of the module in the project that this name resolves to.
    own_module: Optional[str] = None
    #: Packages that provide the name. More than one when it is ambiguous.
    packages: Tuple[str, ...] = ()


# --- Reading imports ---


def collect_imports(root: str, user_excludes: Optional[object] = None) -> List[SourceImport]:
    """Read the third-party imports of all files that the source scan includes."""
    sources: Dict[str, List[str]] = defaultdict(list)
    go_modules: List[str] = []
    tree = walk_source_tree(root, path_exclusion_names(user_excludes), all_folder_rules())
    for relative_file, included in tree:
        if not included:
            continue
        path = relative_file.replace(os.sep, "/")
        if PurePosixPath(path).name == "go.mod":
            match = re.search(r"^module\s+\"?([^\s\"]+)", _read(root, path), re.MULTILINE)
            if match:
                go_modules.append(match.group(1))
        for language in import_search_languages():
            if path.endswith(language.import_suffixes):
                sources[language.name].append(path)

    found = _python_imports(root, sources[PYTHON.name])
    found.extend(_go_imports(root, sources[GO.name], go_modules))
    return found


def _read(root: str, path: str) -> str:
    full_path = os.path.join(root, path)
    try:
        if os.path.getsize(full_path) > _MAX_SOURCE_SIZE:
            return ""
        with open(full_path, encoding="utf-8", errors="replace") as stream:
            return stream.read()
    except OSError as e:
        logger.debug("Could not read %s for import search: %s", path, e)
        return ""


# sys.stdlib_module_names knows only the running version. Libraries that support
# older ones still import modules that were removed or renamed since.
_PYTHON_STDLIB = sys.stdlib_module_names | set("""
    __future__ __builtin__ _dummy_thread _dummy_threading _winreg aifc asynchat asyncore
    audioop BaseHTTPServer binhex cgi cgitb chunk ConfigParser Cookie cookielib copy_reg
    cPickle crypt cStringIO distutils dummy_thread dummy_threading formatter
    htmlentitydefs HTMLParser httplib imghdr imp lib2to3 macpath mailcap msilib nis
    nntplib ossaudiodev parser pipes Queue SimpleHTTPServer smtpd sndhdr SocketServer
    spwd StringIO sunau symbol telnetlib thread Tkinter urllib2 urlparse UserDict
    UserList UserString uu xdrlib xmlrpclib
    """.split())


def _python_imports(root: str, paths: Sequence[str]) -> List[SourceImport]:
    modules = _PythonModules(paths)
    found: Dict[Tuple[str, Optional[str]], SourceImport] = {}
    for path in paths:
        for name in _python_names(_read(root, path)):
            top_level = name.split(".")[0]
            if top_level in _PYTHON_STDLIB:
                continue
            own_module = modules.resolve(path, top_level)
            # A module of the project is looked up by its own name only.
            key = (top_level if own_module else name, own_module)
            entry = found.setdefault(key, SourceImport(PYTHON, key[0], own_module=own_module))
            entry.files.add(path)
    return list(found.values())


def _python_names(source: str) -> Set[str]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return _python_names_by_line(source)
    names: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module)
    return names


def _python_names_by_line(source: str) -> Set[str]:
    """For files the running Python cannot parse, such as Python 2 code."""
    names = set(re.findall(r"^[ \t]*from[ \t]+(\w[\w.]*)[ \t]+import\b", source, re.MULTILINE))
    for line in re.findall(r"^[ \t]*import[ \t]+(\w[^#;\n]*)", source, re.MULTILINE):
        for part in line.split(","):
            match = re.fullmatch(r"(\w[\w.]*)(?:[ \t]+as[ \t]+\w+)?", part.strip())
            if match:
                names.add(match.group(1))
    return names


class _PythonModules:
    """Finds the module in the project that an import resolves to."""

    def __init__(self, paths: Iterable[str]):
        self.files = set(paths)
        self.folders: Set[str] = set()
        self.packages: Dict[str, str] = {}
        for path in self.files:
            parent = PurePosixPath(path).parent
            while str(parent) != "." and str(parent) not in self.folders:
                self.folders.add(str(parent))
                parent = parent.parent
        for folder in sorted(self.folders):
            pure = PurePosixPath(folder)
            if self._is_package(folder) and not self._is_package(str(pure.parent)):
                self.packages.setdefault(pure.name, folder)

    def _is_package(self, folder: str) -> bool:
        return str(PurePosixPath(folder) / "__init__.py") in self.files

    def resolve(self, importer: str, name: str) -> Optional[str]:
        """Look next to the importer, in each folder above it, then for a top-level package."""
        for folder in PurePosixPath(importer).parents:
            for base in (folder, folder / "src", folder / "lib"):
                module = str(base / f"{name}.py")
                if module in self.files and module != importer:
                    return module
                if str(base / name) in self.folders:
                    return str(base / name)
        return self.packages.get(name)


def _go_imports(root: str, paths: Sequence[str], own_modules: Sequence[str]) -> List[SourceImport]:
    found: Dict[str, SourceImport] = {}
    for path in paths:
        for name in _go_names(_read(root, path)):
            # Only standard library packages have no dot in the first part.
            if "." not in name.split("/")[0]:
                continue
            if any(name == own or name.startswith(own + "/") for own in own_modules):
                continue
            found.setdefault(name, SourceImport(GO, name)).files.add(path)
    return list(found.values())


def _go_names(source: str) -> Set[str]:
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    source = re.sub(r"^[ \t]*//.*$", "", source, flags=re.MULTILINE)
    names: Set[str] = set()
    # Imports come before any other declaration.
    header = re.split(r"^(?:func|type|var|const)\b", source, maxsplit=1, flags=re.MULTILINE)[0]
    for block in re.findall(r"^import\s*\((.*?)\)", header, re.DOTALL | re.MULTILINE):
        names.update(re.findall(r"[\"`]([^\"`\s]+)[\"`]", block))
    names.update(re.findall(r"^import\s+(?:[\w.]+\s+)?[\"`]([^\"`\s]+)[\"`]", header, re.MULTILINE))
    return names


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
        f"i{number}{entry.language.import_suffixes[0]}": _import_lines(entry.language, [entry.name])
        for number, entry in enumerate(imports)
    }
    document = _search_imports(probes, toolbox, fossid_conf_path, timeout)
    for number, packages in _packages_by_probe(document).items():
        if number < len(imports):
            imports[number].packages = packages


def _import_lines(language: Language, names: Sequence[str]) -> str:
    if language is GO:
        return "package p\n\n" + "".join(f'import "{name}"\n' for name in names)
    return "".join(f"import {name}\n" for name in names)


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
                settings.write(f"{language.import_setting} = 1\n")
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


def normalize_name(name: str) -> str:
    """Compare names without case and with ``-``, ``_`` and ``.`` alike."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _managed_names(purls: Iterable[str]) -> Dict[str, Set[str]]:
    names: Dict[str, Set[str]] = defaultdict(set)
    for purl in purls:
        match = re.match(r"pkg:([^/]+)/([^@?#]+)", purl)
        if match:
            names[match.group(1)].add(unquote(match.group(2)))
    return names


def _is_managed(entry: SourceImport, managed: Set[str]) -> bool:
    if entry.language is GO:
        # A module provides every package below its path.
        return any(entry.name == path or entry.name.startswith(path + "/") for path in managed)
    known = {normalize_name(name) for name in managed}
    return any(normalize_name(name) in known for name in entry.packages)


def _is_copied(entry: SourceImport, matches: Sequence[Dict[str, Any]]) -> bool:
    """Whether the signature scan matched project files to a component with this name."""
    for match in matches:
        if match.get("match_type") not in ("full", "partial") or not match.get("artifact"):
            continue
        artifact = str(match["artifact"])
        if entry.language is GO:
            author = str(match.get("author") or "")
            if any(
                name.lower().endswith(f"/{author}/{artifact}".lower()) for name in entry.packages
            ):
                return True
            continue
        if normalize_name(artifact) not in {normalize_name(name) for name in entry.packages}:
            continue
        path = str(match.get("local_path") or "")
        own = entry.own_module
        if own is None or path == own or path.startswith(own + "/") or path.endswith("/" + own):
            return True
    return False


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
        if not entry.own_module and _is_managed(
            entry, managed.get(entry.language.purl_type or "", set())
        ):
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
