"""
SCM annotators for gate results.

``ANNOTATORS`` lists the annotator classes in detection order: ``auto`` picks
the first whose ``detect`` is true. Adding an SCM is a new module here and an
entry in that list. None are registered yet.
"""

from typing import List, Mapping, Optional, Type

from workbench_agent.services.annotators.base import AnnotationOutcome, Annotator

ANNOTATORS: List[Type[Annotator]] = []


def annotator_names() -> List[str]:
    """The ``--annotate`` targets, in detection order."""
    return [annotator.name for annotator in ANNOTATORS]


def get_annotator(name: str) -> Optional[Type[Annotator]]:
    """The annotator class registered as ``name``."""
    return next((a for a in ANNOTATORS if a.name == name), None)


def detect_annotator(env: Mapping[str, str]) -> Optional[Type[Annotator]]:
    """The first registered annotator whose CI is detected in ``env``."""
    return next((a for a in ANNOTATORS if a.detect(env)), None)


__all__ = [
    "ANNOTATORS",
    "AnnotationOutcome",
    "Annotator",
    "annotator_names",
    "detect_annotator",
    "get_annotator",
]
