"""Hashes source files with Toolbox, for scans that do not upload the source."""

from __future__ import annotations

import argparse
import os
from contextlib import contextmanager
from typing import Iterator

from workbench_agent.utilities.toolbox_wrapper import (
    ToolboxWrapper,
    make_hash_paths_relative,
    validate_fossid_file,
)
from workbench_agent.utilities.upload_data_prep import cleanup_temp_path


@contextmanager
def hashed_sources(
    toolbox: ToolboxWrapper, params: argparse.Namespace, path: str, *, manifests: bool
) -> Iterator[str]:
    """
    Hash the folder at ``path`` into a file that exists until the end of the block.

    As in an upload, the paths in it are relative to the folder: they do not depend
    on the machine, on how ``path`` is written or on the name of a staging folder.
    ``manifests`` adds the package manifests, for the dependency analysis in Workbench.
    """
    folder = os.path.abspath(path)
    print("Hashing Target Path with Toolbox...")
    hashes = toolbox.generate_hashes(
        path=folder,
        run_dependency_analysis=manifests,
        enable_lac_extraction=not getattr(params, "skip_lac_extraction", False),
    )
    try:
        make_hash_paths_relative(hashes, folder)
        validate_fossid_file(hashes)
        print("Hash validation successful.")
        yield hashes
    finally:
        cleanup_temp_path(hashes)
