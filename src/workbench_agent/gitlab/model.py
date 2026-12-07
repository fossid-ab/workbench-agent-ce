# workbench_agent/gitlab/model.py

"""
The input of the GitLab component.

``ScanFindings`` holds everything the GitLab outputs need from a scan, and
nothing about how it was fetched. Today ``collector`` fills it from Workbench;
a JSON output of the agent can later fill the same fields. ``to_dict`` gives
the JSON shape of those fields.
"""

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Link:
    """A page in Workbench, with the action it is for."""

    url: str
    message: str = ""


@dataclass
class TopMatch:
    """
    The best knowledge base match of a pending file, as Workbench ranks it.

    Licenses are SPDX identifiers or Workbench license names; categories are
    Workbench license categories such as ``STRONG_COPYLEFT``,
    ``WEAK_COPYLEFT`` or ``PERMISSIVE``. Empty strings mean unknown.
    """

    component: str = ""
    version: str = ""
    author: str = ""
    # "file" (whole-file) or "partial" (snippet).
    match_type: str = ""
    # How much of the file matched, as Workbench reports it (e.g. "131 lines").
    hits: str = ""
    # Path of the matched file inside the component.
    matched_file: str = ""
    # Where the component comes from, e.g. its repository.
    source_url: str = ""
    # License found in the matched file.
    file_license: str = ""
    file_license_category: str = ""
    # License of the component as a whole.
    component_license: str = ""
    component_license_category: str = ""


@dataclass
class PendingFile:
    """A file still awaiting identification."""

    # Path relative to the scanned root, as in the repository.
    path: str
    # Opens this file in Workbench; falls back to ``ScanFindings.pending_link``.
    link: Optional[Link] = None
    # Set only when top matches were looked up and the file has one.
    top_match: Optional[TopMatch] = None


@dataclass
class PolicySummary:
    """The scan's license policy warnings, as one total."""

    warnings: int = 0
    # Where the warnings are reviewed in Workbench.
    link: Optional[Link] = None


@dataclass
class ScanFindings:
    """What the GitLab outputs report for one scan."""

    project: str
    scan: str
    pending_files: List[PendingFile] = field(default_factory=list)
    # The scan's pending list in Workbench, for files without their own link.
    pending_link: Optional[Link] = None
    policy: PolicySummary = field(default_factory=PolicySummary)
    # True when each pending file's top match was looked up, so a pending file
    # without ``top_match`` has no match (or its lookup failed) rather than
    # not having been checked.
    top_matches_looked_up: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """The fields as JSON-compatible data."""
        return asdict(self)
