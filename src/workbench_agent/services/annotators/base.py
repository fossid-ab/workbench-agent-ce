# workbench_agent/services/annotators/base.py

"""
The interface every SCM annotator implements.

An annotator renders ``GateResults`` for one SCM's review UI: a report file the
CI uploads, commands printed to the job log, or API calls. It never calls
Workbench, and it never decides whether the job passes.

Each SCM's module stands alone, so a change in its platform's API or report
format is a change to that module only. It may import this module, ``notes``, a
format such as ``sarif``, the gate results ``model`` and ``json_output``, never
another SCM's module, the builder or the handler
(``tests/unit/services/annotators/test_boundaries.py`` checks this).

What each field means, and how risk and blocking map to an SCM's levels, is in
``services/gate_results/schema.md``.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Dict, Mapping, Optional, Tuple

from workbench_agent.services.gate_results.model import GateResults

#: One annotation per gate with findings, from the gates' own reads.
MODE_SUMMARY = "summary"
#: Every finding, with its file, lines and top match, for SCMs that can show them.
MODE_DETAILED = "detailed"
#: The ``--annotation-mode`` values; the first is the default.
MODES = (MODE_SUMMARY, MODE_DETAILED)


@dataclass
class AnnotationOutcome:
    """What an annotator did, for the command's console output."""

    #: Annotations made: commands printed, entries written or comments posted.
    annotated: int
    #: The file written, when the annotator writes one.
    path: Optional[str] = None
    #: A one-line note for the console, e.g. how many findings were not shown.
    note: str = ""


class Annotator(ABC):
    """One SCM's way of showing findings in a merge or pull request."""

    #: The ``--annotate`` value that selects this annotator.
    name: str = ""
    #: The ``MODES`` it supports; the first is used for any other.
    modes: Tuple[str, ...] = (MODE_SUMMARY,)
    #: The file it writes in a mode when ``--annotation-file-path`` is not given.
    default_paths: Dict[str, str] = {}

    @classmethod
    @abstractmethod
    def detect(cls, env: Mapping[str, str]) -> bool:
        """Whether the job runs in this annotator's CI, from its environment."""

    @abstractmethod
    def write(
        self,
        results: GateResults,
        path: Optional[str],
        env: Mapping[str, str],
        mode: str = MODE_SUMMARY,
    ) -> AnnotationOutcome:
        """
        Render ``results`` in ``mode``, one of ``modes``. ``path`` is the output
        file, for annotators that write one in that mode.
        """
