"""
SCM annotators for gate results.

``ANNOTATORS`` lists the annotator classes in detection order: ``auto`` picks
the first whose ``detect`` is true, never a file target (``files``: ``json`` and
``sarif``), which is only run by name. Adding an SCM is a new module here and an
entry in that list. ``notes`` is what ``summary`` mode shows, shared by every
annotator. ``resolve_annotator`` and ``run_annotator`` are what
``evaluate-gates --annotate`` calls: no CI detected, or an annotator error, only
warns, so annotating never changes the command's result.
"""

import logging
from typing import List, Mapping, Optional, Tuple, Type

from workbench_agent.services.annotators.base import (
    MODE_DETAILED,
    MODE_SUMMARY,
    MODES,
    AnnotationOutcome,
    Annotator,
)
from workbench_agent.services.annotators.files import JsonAnnotator, SarifAnnotator
from workbench_agent.services.annotators.github import GitHubAnnotator
from workbench_agent.services.annotators.gitlab import GitLabAnnotator
from workbench_agent.services.gate_results.model import GateResults

logger = logging.getLogger("workbench-agent")

ANNOTATORS: List[Type[Annotator]] = [
    GitHubAnnotator,
    GitLabAnnotator,
    JsonAnnotator,
    SarifAnnotator,
]


def annotator_names() -> List[str]:
    """The ``--annotate`` targets, in detection order."""
    return [annotator.name for annotator in ANNOTATORS]


def get_annotator(name: str) -> Optional[Type[Annotator]]:
    """The annotator class registered as ``name``."""
    return next((a for a in ANNOTATORS if a.name == name), None)


def detect_annotator(env: Mapping[str, str]) -> Optional[Type[Annotator]]:
    """The first registered annotator whose CI is detected in ``env``."""
    return next((a for a in ANNOTATORS if a.detect(env)), None)


def resolve_annotator(
    target: str, requested: Optional[str], env: Mapping[str, str]
) -> Tuple[Optional[Type[Annotator]], str]:
    """
    The ``--annotate`` target's annotator (``auto`` detects the CI; ``None``,
    with a warning, when none is) and the mode it runs in: the one asked for,
    else ``summary``. An annotator without that mode uses its first, with a
    warning only when the mode was asked for. Call it before building the gate
    results: the mode decides the lookups.
    """
    mode = requested or MODE_SUMMARY
    annotator = detect_annotator(env) if target == "auto" else get_annotator(target)
    if annotator is None:
        print(
            "\n⚠️ Warning: No annotations: no supported CI detected. "
            "Name one with --annotate <target>."
        )
    elif mode not in annotator.modes:
        if requested:
            print(
                f"\n⚠️ Warning: {annotator.name} has no {mode} annotation mode; "
                f"using {annotator.modes[0]}."
            )
        mode = annotator.modes[0]
    return annotator, mode


def run_annotator(
    results: GateResults,
    annotator: Type[Annotator],
    mode: str,
    path: Optional[str],
    env: Mapping[str, str],
) -> Optional[AnnotationOutcome]:
    """Run ``annotator`` in ``mode`` and print what it did; an error only warns."""
    try:
        outcome = annotator().write(results, path or annotator.default_paths.get(mode), env, mode)
    except Exception as e:  # annotation must never change the gate result
        print(f"\n⚠️ Warning: {annotator.name} annotations failed: {e}")
        logger.debug("Annotator '%s' failed", annotator.name, exc_info=True)
        return None
    count = outcome.annotated
    line = f"\nAnnotations ({annotator.name}): {count} annotation{'' if count == 1 else 's'}"
    if outcome.path:
        line += f", written to {outcome.path}"
    print(line + (f"; {outcome.note}" if outcome.note else ""))
    return outcome


__all__ = [
    "ANNOTATORS",
    "MODES",
    "MODE_DETAILED",
    "MODE_SUMMARY",
    "AnnotationOutcome",
    "Annotator",
    "GitHubAnnotator",
    "GitLabAnnotator",
    "JsonAnnotator",
    "SarifAnnotator",
    "annotator_names",
    "detect_annotator",
    "get_annotator",
    "resolve_annotator",
    "run_annotator",
]
