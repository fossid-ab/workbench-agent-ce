# workbench_agent/services/gates/manifests.py

"""
Where a dependency is declared: the manifest that brings it in, and the line.

Workbench's dependency rows say this in one of three ways:

- ``manifest_path`` has the file and its lines (Maven, direct dependencies).
- The project is named after its manifest, as ``PyPI::docs/requirements.txt:N/A:``.
- The project has a name, as ``NPM::my-app:1.0.0:``. Its manifest is then the one
  in the checkout that declares that name.

A transitive dependency is not in the manifest itself, so its place is that of
the direct dependency that brings it in. When none of the three gives a file,
there is no place: a wrong one is worse than none.
"""

import json
import logging
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple
from urllib.parse import unquote

from workbench_agent.services.gate_results.model import Location
from workbench_agent.services.gates.base import row_text
from workbench_agent.services.gates.common import component_label
from workbench_agent.services.gates.paths import repository_path

logger = logging.getLogger("workbench-agent")

#: The manifests that give a project its name, by Workbench's package manager.
NAMED_MANIFESTS: Dict[str, Tuple[str, ...]] = {
    "npm": ("package.json",),
    "pnpm": ("package.json",),
    "yarn": ("package.json",),
    "yarn2": ("package.json",),
    "composer": ("composer.json",),
    "pypi": ("pyproject.toml", "setup.cfg", "setup.py"),
    "poetry": ("pyproject.toml",),
    "cargo": ("Cargo.toml",),
    "gomod": ("go.mod",),
}
#: Folders whose manifests are not the project's own.
SKIPPED_FOLDERS = {"node_modules", "vendor", "venv", "site-packages", "build", "dist", "target"}
#: Manifests larger than this are not read.
MAX_BYTES = 2_000_000
#: Folders visited to find the manifests, so a huge checkout cannot stall the run.
MAX_FOLDERS = 20_000
#: Files that name packages before their dependencies: scripts, keywords, tools.
_AFTER_DEPENDENCIES = ("package.json", "composer.json", "pyproject.toml", "Cargo.toml")


@dataclass(frozen=True)
class Declaration:
    """Where a dependency comes into the repository."""

    location: Location
    #: The direct dependency that brings it in; empty when it is one itself.
    brought_in_by: str = ""


def _package(package_id: str) -> Tuple[str, str, str]:
    """``(manager, name, version)`` of ``NPM:@types:node:20.1.0``."""
    manager, namespace, name, version = (package_id.split(":") + [""] * 4)[:4]
    if namespace and manager.lower() != "maven":
        name = f"{namespace}/{name}"
    return manager.lower(), unquote(name), version


def _chains(row: Dict[str, Any]) -> List[Tuple[str, List[str]]]:
    """Each project that has the dependency, with the packages from its direct one down."""
    try:
        info = json.loads(row_text(row, "detailed_dependency_info") or "{}")
    except ValueError:
        return []
    chains = []
    for entry in info.values() if isinstance(info, dict) else []:
        if isinstance(entry, dict):
            steps = sorted((k for k in entry if k.isdigit()), key=int)
            chains.append((str(entry.get("project_id") or ""), [str(entry[k]) for k in steps]))
    return sorted(chains, key=lambda chain: len(chain[1]))


def _given_place(row: Dict[str, Any]) -> Optional[Tuple[str, int, Optional[int]]]:
    """``manifest_path``: ``[{"path": "pom.xml", "lines": [32, 33, 34]}]``."""
    try:
        places = json.loads(row_text(row, "manifest_path") or "[]")
        place = places[0]
        lines = [int(n) for n in place.get("lines") or [] if int(n) > 0]
        path = str(place["path"])
    except (ValueError, TypeError, KeyError, IndexError, AttributeError):
        return None
    return (path, min(lines), max(lines)) if lines else (path, 1, None)


class Manifests:
    """The declarations of one scan's dependencies, from its rows and the checkout."""

    def __init__(self, rows: Iterable[Dict[str, Any]], source_root: Optional[str] = None):
        self._root = os.path.realpath(source_root or os.getcwd())
        self._rows = [row for row in rows if isinstance(row, dict)]
        self._by_package = {row_text(row, "package_id"): row for row in self._rows}
        self._by_component = {row_text(row, "component_id"): row for row in self._rows}
        self._by_name = {(row_text(r, "name"), row_text(r, "version")): r for r in self._rows}
        self._texts: Dict[str, Optional[str]] = {}
        self._projects: Dict[str, Optional[str]] = {}
        self._found: Optional[Dict[str, List[str]]] = None

    def declaration(self, name: str, version: str, component_id: str = "") -> Optional[Declaration]:
        """Where a component is declared; ``None`` when it is no dependency or that is unknown."""
        row = self._by_component.get(component_id) if component_id else None
        row = row or self._by_name.get((name, version))
        if not row:
            return None
        own = row_text(row, "package_id")
        for project, chain in _chains(row) or [("", [own])]:
            direct = chain[0] if chain else own
            location = self._location(project, direct)
            if location:
                _, label, label_version = _package(direct)
                by = "" if direct == own else component_label(label, label_version)
                return Declaration(location, by)
        return None

    def _location(self, project: str, direct: str) -> Optional[Location]:
        given = _given_place(self._by_package.get(direct, {}))
        if given:
            path = self._inside(given[0])
            if path:
                return Location(path, given[1], given[2])
        if project not in self._projects:
            self._projects[project] = self._manifest(project)
        path = self._projects[project]
        if not path:
            return None
        return Location(path, self._line(path, *_package(direct)[:2]))

    def _inside(self, path: str) -> Optional[str]:
        """``path`` in the repository; ``None`` when it points outside."""
        relative = repository_path(path, self._root)
        if os.path.isabs(relative) or ".." in relative.split("/"):
            return None
        return relative

    def _manifest(self, project: str) -> Optional[str]:
        """The manifest of a project id such as ``NPM::my-app:1.0.0:``."""
        manager, name, version = _package(project)
        if not name:
            return None
        base = os.path.basename(name)
        if version.upper() == "N/A" and ("." in base or base == "Pipfile"):
            path = self._inside(name)
            # Without a checkout there is nothing to compare the path with.
            if path and (os.path.isfile(os.path.join(self._root, path)) or not self._checkout()):
                return path
        for path in self._candidates(manager):
            if _declares(os.path.basename(path), self._text(path) or "", name):
                return path
        return None

    def _checkout(self) -> bool:
        """Whether there is any manifest under the root."""
        return any(self._manifests().values())

    def _candidates(self, manager: str) -> Iterator[str]:
        """The checkout's manifests of a package manager, the nearest to the root first."""
        for file_name in NAMED_MANIFESTS.get(manager, ()):
            paths = self._manifests().get(file_name, [])
            yield from sorted(paths, key=lambda path: (path.count("/"), path))

    def _manifests(self) -> Dict[str, List[str]]:
        """Every named manifest in the checkout, by file name; read once."""
        if self._found is None:
            wanted = {name for names in NAMED_MANIFESTS.values() for name in names}
            self._found = {name: [] for name in wanted}
            for n, (folder, folders, files) in enumerate(os.walk(self._root)):
                if n >= MAX_FOLDERS:
                    logger.debug("Stopped looking for manifests after %s folders", MAX_FOLDERS)
                    break
                folders[:] = sorted(
                    f for f in folders if not f.startswith(".") and f not in SKIPPED_FOLDERS
                )
                for name in wanted.intersection(files):
                    path = os.path.relpath(os.path.join(folder, name), self._root)
                    self._found[name].append(path.replace(os.sep, "/"))
        return self._found

    def _text(self, path: str) -> Optional[str]:
        """A manifest's text; ``None`` when it is missing, too large or outside the checkout."""
        if path not in self._texts:
            self._texts[path] = None
            full = os.path.realpath(os.path.join(self._root, path))
            try:
                if full.startswith(self._root + os.sep) and os.path.getsize(full) <= MAX_BYTES:
                    with open(full, encoding="utf-8", errors="replace") as handle:
                        self._texts[path] = handle.read()
            except OSError as e:
                logger.debug("Could not read manifest '%s': %s", path, e)
        return self._texts[path]

    def _line(self, path: str, manager: str, package: str) -> int:
        """The line that names ``package`` in a manifest; the first when none does."""
        lines = (self._text(path) or "").splitlines()
        start = 0
        if os.path.basename(path) in _AFTER_DEPENDENCIES:
            start = next((i for i, li in enumerate(lines) if "dependencies" in li.lower()), 0)
        name = re.escape(package)
        if manager in ("pypi", "poetry", "pipenv"):
            name = re.sub(r"(\\?[-_.])+", "[-_.]+", name)  # my_lib, my-lib and My.Lib are one
        named = re.compile(rf"(?<![\w.@/-]){name}(?![\w./-])", re.IGNORECASE)
        for i, line in enumerate(lines[start:], start + 1):
            if not line.lstrip().startswith(("#", "//")) and named.search(line):
                return i
        return 1


def _declares(file_name: str, text: str, project: str) -> bool:
    """Whether a manifest is that of the project called ``project``."""
    if file_name.endswith(".json"):
        try:
            data = json.loads(text)
        except ValueError:
            return False
        return isinstance(data, dict) and data.get("name") == project
    if file_name == "go.mod":
        return bool(re.search(rf"^module\s+\"?{re.escape(project)}\"?\s*$", text, re.MULTILINE))
    name = rf"^[^#\n]*\bname\s*=\s*[\"']?{re.escape(project)}[\"']?\s*(,|#|$)"
    return bool(re.search(name, text, re.MULTILINE))


__all__ = ["Declaration", "Manifests"]
