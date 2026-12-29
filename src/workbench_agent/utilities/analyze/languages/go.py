"""Go."""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Any, Dict, List, Mapping, Sequence, Set

from workbench_agent.utilities.analyze.languages.language import (
    ImportRules,
    Language,
    SourceImport,
    read_source,
)
from workbench_agent.utilities.upload_data_prep import FolderRule


class _GoImports(ImportRules):
    suffix = ".go"
    setting = "da_go_import_search"

    def read(self, root: str, paths: Sequence[str]) -> List[SourceImport]:
        own_modules = _own_modules(root, paths)
        found: Dict[str, SourceImport] = {}
        for path in paths:
            if not path.endswith(self.suffix):
                continue
            for name in _go_names(read_source(root, path)):
                # Only standard library packages have no dot in the first part.
                if "." not in name.split("/")[0]:
                    continue
                if any(name == own or name.startswith(own + "/") for own in own_modules):
                    continue
                found.setdefault(name, SourceImport(GO, name)).files.add(path)
        return list(found.values())

    def statement(self, name: str) -> str:
        return f'package p\n\nimport "{name}"\n'

    def is_managed(self, entry: SourceImport, managed: Set[str]) -> bool:
        # A module provides every package below its path.
        return any(entry.name == path or entry.name.startswith(path + "/") for path in managed)

    def is_copied(self, entry: SourceImport, match: Mapping[str, Any]) -> bool:
        library = f"/{match.get('author') or ''}/{match['artifact']}".lower()
        return any(name.lower().endswith(library) for name in entry.packages)


def _own_modules(root: str, paths: Sequence[str]) -> List[str]:
    modules = []
    for path in paths:
        if PurePosixPath(path).name == "go.mod":
            source = read_source(root, path)
            match = re.search(r"^module\s+\"?([^\s\"]+)", source, re.MULTILINE)
            if match:
                modules.append(match.group(1))
    return modules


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


GO = Language(
    name="go",
    label="Go",
    manifests=("go.mod", "go.sum"),
    folder_rules=(
        # Written by "go mod vendor". A vendor folder without it is hand-made.
        FolderRule("vendor", ("go.mod",), "installed packages", containing=("modules.txt",)),
    ),
    imports=_GoImports(),
    purl_type="golang",
)
