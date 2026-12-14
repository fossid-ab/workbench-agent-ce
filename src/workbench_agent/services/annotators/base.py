# workbench_agent/services/annotators/base.py

"""
The interface every SCM annotator implements.

An annotator renders ``GateResults`` for one SCM's review UI: a report file the
CI uploads, commands printed to the job log, or API calls. It never calls
Workbench, and it never decides whether the job passes.

What each field means, and how risk and blocking map to an SCM's levels, is in
``services/gate_results/schema.md``.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Mapping, Optional

from workbench_agent.services.gate_results.model import GateResults


@dataclass
class AnnotationOutcome:
    """What an annotator did, for the command's console output."""

    #: Findings annotated.
    annotated: int
    #: The file written, when the annotator writes one.
    path: Optional[str] = None
    #: A one-line note for the console, e.g. how many findings were not shown.
    note: str = ""


class Annotator(ABC):
    """One SCM's way of showing findings in a merge or pull request."""

    #: The ``--annotate`` value that selects this annotator.
    name: str = ""
    #: The file it writes when ``--annotate-path`` is not given; ``None`` if it writes none.
    default_path: Optional[str] = None

    @classmethod
    @abstractmethod
    def detect(cls, env: Mapping[str, str]) -> bool:
        """Whether the job runs in this annotator's CI, from its environment."""

    @abstractmethod
    def write(
        self, results: GateResults, path: Optional[str], env: Mapping[str, str]
    ) -> AnnotationOutcome:
        """Render ``results``. ``path`` is the output file, for annotators that write one."""
