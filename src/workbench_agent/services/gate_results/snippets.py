# workbench_agent/services/gate_results/snippets.py

"""
Where a partial (snippet) match lies in the scanned file, as line ranges.

Two sources, in order:

1. The match row's ``highlighting`` JSON: ``local_highlight.blocks`` give byte
   ranges in the scanned file. They become lines by reading that file from the
   working directory, which in CI is the checkout that was scanned. No extra
   Workbench call.
2. ``files_and_folders.get_matched_lines``: its ``local_file`` map lists the
   matched lines of the scanned file. ``mirror_file`` holds lines of the
   *matched* (remote) file, so it is never used here.

Both can be unavailable; the finding then stays at line 1.
"""

import json
import logging
import os
from typing import Any, Iterable, List, Mapping, Optional, Tuple

logger = logging.getLogger("workbench-agent")

LineRange = Tuple[int, int]

#: Where the ranges came from, recorded on the finding.
SOURCE_HIGHLIGHTING = "highlighting"
SOURCE_MATCHED_LINES = "matched_lines"
SOURCE_UNAVAILABLE = "unavailable"


def merge_ranges(ranges: Iterable[LineRange]) -> List[LineRange]:
    """Sort inclusive ranges and merge those that overlap or touch."""
    merged: List[LineRange] = []
    for begin, end in sorted(ranges):
        if merged and begin <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((begin, end))
    return merged


def _local_blocks(match: Mapping[str, Any]) -> List[Tuple[int, int]]:
    """``(begin, end)`` byte offsets of the match's blocks in the scanned file."""
    raw = match.get("highlighting")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return []
    if not isinstance(raw, Mapping):
        return []
    local = raw.get("local_highlight")
    blocks = local.get("blocks") if isinstance(local, Mapping) else None
    offsets = []
    for block in blocks if isinstance(blocks, list) else []:
        byte_range = block.get("byte_range") if isinstance(block, Mapping) else None
        if not isinstance(byte_range, Mapping):
            continue
        try:
            begin, end = int(byte_range["begin"]), int(byte_range["end"])
        except (KeyError, TypeError, ValueError):
            continue
        if 0 <= begin < end:
            offsets.append((begin, end))
    return offsets


def _read_scanned_file(source_root: str, path: str) -> Optional[bytes]:
    """The file's bytes under ``source_root``; ``None`` when missing or outside it."""
    root = os.path.realpath(source_root)
    full = os.path.realpath(os.path.join(root, path))
    if not full.startswith(root + os.sep):
        return None
    try:
        with open(full, "rb") as handle:
            return handle.read()
    except OSError:
        return None


def ranges_from_highlighting(
    match: Mapping[str, Any], source_root: str, path: str
) -> List[LineRange]:
    """
    Line ranges of the match's local highlight blocks, read against the file
    in ``source_root``. Empty when there are no blocks, the file cannot be
    read, or a block runs past its end (the file is not the one scanned).
    """
    blocks = _local_blocks(match)
    if not blocks:
        return []
    data = _read_scanned_file(source_root, path)
    if data is None:
        return []
    ranges = []
    for begin, end in blocks:
        if end > len(data):
            logger.debug("Highlight of '%s' runs past the file's end; not using it", path)
            return []
        first = data.count(b"\n", 0, begin) + 1
        last = data.count(b"\n", 0, end - 1) + 1
        ranges.append((first, last))
    return merge_ranges(ranges)


def ranges_from_matched_lines(matched_lines: Any) -> List[LineRange]:
    """Contiguous runs of the ``local_file`` line numbers of ``get_matched_lines`` data."""
    if not isinstance(matched_lines, Mapping):
        return []
    local = matched_lines.get("local_file")
    if isinstance(local, Mapping):
        candidates: Iterable[Any] = local.keys()
    elif isinstance(local, list):
        candidates = local
    else:
        return []
    lines = []
    for value in candidates:
        try:
            lines.append(int(value))
        except (TypeError, ValueError):
            continue
    return merge_ranges((n, n) for n in lines if n > 0)
