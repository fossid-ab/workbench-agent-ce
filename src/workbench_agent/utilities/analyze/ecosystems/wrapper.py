"""Project wrapper scripts (``mvnw``, ``gradlew``)."""

from __future__ import annotations

import logging
import os
from argparse import Namespace
from typing import Sequence

logger = logging.getLogger("workbench-agent")


def use_project_wrapper(params: Namespace, attr: str, flag: str, names: Sequence[str]) -> None:
    """
    Set ``attr`` to the first of ``names`` found in the project directory.

    An executable the user passed is kept.
    """
    if getattr(params, attr, None):
        return
    project = getattr(params, "path", None) or "."
    for name in names:
        candidate = os.path.join(project, name)
        if os.path.isfile(candidate):
            # ``./`` makes FDA resolve the wrapper against --input on every OS.
            # A bare name would be a PATH lookup.
            setattr(params, attr, f"./{name}")
            logger.info("Using the wrapper at %s (pass %s to override)", candidate, flag)
            return
