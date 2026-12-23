"""
Gate results: what ``evaluate-gates`` found, in a form no SCM depends on.

- ``model``: ``GateResults`` and its parts; ``to_dict`` is the JSON shape,
  specified by ``gate-results.schema.json`` (``load_schema``) and described
  field by field in ``schema.md``.
- ``rules``: risk, blocking, fingerprints, order and the rule catalogue.
- ``text``: how a summary, action and links read as plain text or markdown.

The gates (``workbench_agent.services.gates``) build ``GateResults``; annotators
(``workbench_agent.services.annotators``) render them. Nothing here calls Workbench.
"""

from workbench_agent.services.gate_results.model import (
    SCHEMA_FILE,
    SCHEMA_VERSION,
    GateResults,
    load_schema,
)

__all__ = ["SCHEMA_FILE", "SCHEMA_VERSION", "GateResults", "load_schema"]
