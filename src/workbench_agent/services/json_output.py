# workbench_agent/services/json_output.py

"""Write JSON files for CI: the gate results and the annotators' reports."""

import json
import os
from typing import Any


def write_json(path: str, data: Any) -> None:
    """
    Write ``data`` to ``path``, indented, creating its directory. Raises ``OSError``.

    UTF-8 without a byte-order mark: GitLab does not parse a report that starts with one.
    """
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
