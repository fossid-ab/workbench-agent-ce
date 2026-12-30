# workbench_agent/services/annotators/files.py

"""
File targets: the results in a format other tools read, for no SCM in particular.

- ``json``: the gate results JSON (``gate_results/schema.md``). ``detailed``
  adds what fails the job, with each pending file's top match.
- ``sarif``: every finding with a file (see ``sarif``), so ``detailed`` only.

Neither is ever detected: ``auto`` picks a CI, these are asked for by name.
"""

from typing import Mapping, Optional

from workbench_agent.services.annotators import sarif
from workbench_agent.services.annotators.base import (
    MODE_DETAILED,
    MODE_SUMMARY,
    AnnotationOutcome,
    Annotator,
)
from workbench_agent.services.annotators.notes import gate_notes
from workbench_agent.services.gate_results.model import GateResults
from workbench_agent.services.json_output import write_json

JSON_PATH = "fossid-gate-results.json"


class JsonAnnotator(Annotator):
    """The gate results JSON, whose gates make a note each; findings only in ``detailed`` mode."""

    name = "json"
    modes = (MODE_SUMMARY, MODE_DETAILED)
    default_paths = {MODE_SUMMARY: JSON_PATH, MODE_DETAILED: JSON_PATH}

    @classmethod
    def detect(cls, env: Mapping[str, str]) -> bool:
        return False

    def write(
        self,
        results: GateResults,
        path: Optional[str],
        env: Mapping[str, str],
        mode: str = MODE_SUMMARY,
    ) -> AnnotationOutcome:
        target = path or JSON_PATH
        write_json(target, results.to_dict())
        annotated = len(gate_notes(results)) + len(results.findings)
        return AnnotationOutcome(annotated=annotated, path=target)


class SarifAnnotator(Annotator):
    """A SARIF file of every finding with a file."""

    name = "sarif"
    modes = (MODE_DETAILED,)
    default_paths = {MODE_DETAILED: sarif.DEFAULT_PATH}

    @classmethod
    def detect(cls, env: Mapping[str, str]) -> bool:
        return False

    def write(
        self,
        results: GateResults,
        path: Optional[str],
        env: Mapping[str, str],
        mode: str = MODE_DETAILED,
    ) -> AnnotationOutcome:
        withheld = sarif.withheld_note(results)
        if withheld:
            return AnnotationOutcome(annotated=0, path=None, note=withheld)
        target = path or sarif.DEFAULT_PATH
        write_json(target, sarif.to_sarif(results))
        no_file = sum(1 for f in results.findings if not f.location)
        notes = [
            f"{no_file} without a file left out" if no_file else "",
            sarif.left_out_note(results),
        ]
        return AnnotationOutcome(
            annotated=len(sarif.located(results)), path=target, note="; ".join(filter(None, notes))
        )


__all__ = ["JsonAnnotator", "SarifAnnotator"]
