# workbench_agent/services/gate_results/paths.py

"""
Turn the paths Workbench stores into paths relative to the scanned checkout.

A regular scan stores paths relative to the uploaded folder. A blind scan
stores them as they were given to ``fossid-toolbox hash``, less a leading
``/`` or ``../``: ``--path .`` gives ``./src/a.c``, an absolute ``--path``
gives ``home/runner/work/repo/repo/src/a.c`` and ``--path ../repo`` gives
``repo/src/a.c``. Annotators need ``src/a.c``.
"""

import os
from typing import Optional


def _relative_to_root(absolute: str, root: str) -> Optional[str]:
    """``absolute`` relative to ``root`` when an ancestor of it is ``root``.

    Compared with ``samefile``, so case-insensitive file systems and symlinks
    resolve as the OS does.
    """
    ancestor = os.path.dirname(absolute)
    while True:
        if os.path.isdir(ancestor):
            try:
                if os.path.samefile(ancestor, root):
                    return os.path.relpath(absolute, ancestor).replace(os.sep, "/")
            except OSError:
                return None
        parent = os.path.dirname(ancestor)
        if parent == ancestor:
            return None
        ancestor = parent


def repository_path(path: str, source_root: Optional[str] = None) -> str:
    """
    ``path`` relative to ``source_root`` (default: the working directory).

    Tried in order: drop a leading ``./``; keep a path that exists under the
    root; read the path as absolute and make it relative to the root when it
    lies inside it; drop a first folder named like the root when the rest exists
    there. Anything else is returned unchanged.
    """
    if not path:
        return path
    root = os.path.realpath(source_root or os.getcwd())
    relative = path
    while relative.startswith("./"):
        relative = relative[2:]
    if relative != path:
        return relative

    if os.path.exists(os.path.join(root, path)):
        return path
    from_root = _relative_to_root(os.sep + path.lstrip("/"), root)
    if from_root:
        return from_root

    first, _, rest = path.partition("/")
    if rest and first.lower() == os.path.basename(root).lower():
        if os.path.exists(os.path.join(root, rest)):
            return rest
    return path
