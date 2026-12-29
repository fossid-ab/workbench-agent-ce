"""What a language module provides."""

from __future__ import annotations

import logging
import os
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, List, Mapping, Optional, Sequence, Set, Tuple

from workbench_agent.utilities.upload_data_prep import FolderRule

logger = logging.getLogger("workbench-agent")

_MAX_SOURCE_SIZE = 4 * 1024 * 1024


@dataclass(frozen=True)
class InstalledPackages:
    """A folder of installed packages that Toolbox can read when no manifest names them."""

    folder: str
    #: The manifest that is normally beside the folder.
    manifest: str
    #: Toolbox's name for the packages, as in ``--ecosystem``.
    ecosystem: str
    #: FDA setting that reads the folder.
    setting: str


@dataclass(frozen=True)
class Language:
    """What ``analyze`` knows about the source tree of one language."""

    name: str
    label: str
    #: Dependency manifests and lock files. ``*`` patterns are accepted.
    manifests: Tuple[str, ...] = ()
    #: Folders that are build output or installed packages.
    folder_rules: Tuple[FolderRule, ...] = ()
    #: Files that are not part of the application, as a name or ``*.ext``.
    file_patterns: Tuple[str, ...] = ()
    #: How the imports of its source files are searched. ``None``: not supported.
    imports: Optional[ImportRules] = None
    installed_packages: Optional[InstalledPackages] = None
    #: purl type of this language's packages, e.g. ``pypi``.
    purl_type: Optional[str] = None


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


class ImportRules(ABC):
    """How the imports of one language are read and compared."""

    #: Source files to read.
    suffix: str
    #: FDA setting that turns on import search for this language.
    setting: str

    @abstractmethod
    def read(self, root: str, paths: Sequence[str]) -> List[SourceImport]:
        """The third-party imports in ``paths``, which are all files of the source scan."""

    @abstractmethod
    def statement(self, name: str) -> str:
        """A source file that imports ``name`` only."""

    @abstractmethod
    def is_managed(self, entry: SourceImport, managed: Set[str]) -> bool:
        """Whether one of the ``managed`` packages provides the import."""

    @abstractmethod
    def is_copied(self, entry: SourceImport, match: Mapping[str, Any]) -> bool:
        """Whether a signature match says that the project has a copy of the library."""


def read_source(root: str, path: str) -> str:
    """The text of a source file. Empty when it is very large or cannot be read."""
    full_path = os.path.join(root, path)
    try:
        if os.path.getsize(full_path) > _MAX_SOURCE_SIZE:
            return ""
        with open(full_path, encoding="utf-8", errors="replace") as stream:
            return stream.read()
    except OSError as e:
        logger.debug("Could not read %s for import search: %s", path, e)
        return ""


def normalize_name(name: str) -> str:
    """Compare names without case and with ``-``, ``_`` and ``.`` alike."""
    return re.sub(r"[-_.]+", "-", name).lower()
