"""Python."""

from __future__ import annotations

import ast
import re
import sys
import warnings
from pathlib import PurePosixPath
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from workbench_agent.utilities.analyze.languages.language import (
    ImportRules,
    Language,
    SourceImport,
    normalize_name,
    read_source,
)
from workbench_agent.utilities.upload_data_prep import FolderRule

_PYTHON_PROJECTS = ("pyproject.toml", "setup.py", "setup.cfg")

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


class _PythonImports(ImportRules):
    suffix = ".py"
    setting = "da_py_import_search"

    def read(self, root: str, paths: Sequence[str]) -> List[SourceImport]:
        sources = [path for path in paths if path.endswith(self.suffix)]
        modules = _PythonModules(sources)
        found: Dict[Tuple[str, Optional[str]], SourceImport] = {}
        for path in sources:
            for name in _python_names(read_source(root, path)):
                top_level = name.split(".")[0]
                if top_level in _PYTHON_STDLIB:
                    continue
                own_module = modules.resolve(path, top_level)
                # A module of the project is looked up by its own name only.
                key = (top_level if own_module else name, own_module)
                entry = found.setdefault(key, SourceImport(PYTHON, key[0], own_module=own_module))
                entry.files.add(path)
        return list(found.values())

    def statement(self, name: str) -> str:
        return f"import {name}\n"

    def is_managed(self, entry: SourceImport, managed: Set[str]) -> bool:
        known = {normalize_name(name) for name in managed}
        return any(normalize_name(name) in known for name in entry.packages)

    def is_copied(self, entry: SourceImport, match: Mapping[str, Any]) -> bool:
        artifact = normalize_name(str(match["artifact"]))
        if artifact not in {normalize_name(name) for name in entry.packages}:
            return False
        path = str(match.get("local_path") or "")
        own = entry.own_module
        return own is None or path == own or path.startswith(own + "/") or path.endswith("/" + own)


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


PYTHON = Language(
    name="python",
    label="Python",
    manifests=(
        "pyproject.toml",
        "requirements.txt",
        "setup.py",
        "setup.cfg",
        "Pipfile",
        "Pipfile.lock",
        "poetry.lock",
        "uv.lock",
    ),
    folder_rules=(
        FolderRule("*", (), "installed packages", containing=("pyvenv.cfg", "conda-meta")),
        FolderRule("dist", _PYTHON_PROJECTS, "Python output", containing=("*.whl", "*.tar.gz")),
        # setuptools output. A package can also be named "build".
        FolderRule("build", _PYTHON_PROJECTS, "Python output", containing=("lib", "bdist.*")),
        FolderRule("*.egg-info", (), "Python output", containing=("PKG-INFO",)),
        FolderRule(".eggs", (), "installed packages"),
        FolderRule(".tox", (), "installed packages"),
        FolderRule(".nox", (), "installed packages"),
        FolderRule(".mypy_cache", (), "Python cache"),
        FolderRule(".pytest_cache", (), "Python cache"),
        FolderRule(".ruff_cache", (), "Python cache"),
    ),
    imports=_PythonImports(),
    purl_type="pypi",
)
