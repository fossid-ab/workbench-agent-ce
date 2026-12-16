"""
Gate results: an SCM-neutral model of what ``evaluate-gates`` found.

- ``model``: ``GateResults`` and its parts; ``to_dict`` is the JSON shape,
  specified by ``gate-results.schema.json`` (``load_schema``) and described
  field by field in ``schema.md``.
- ``rules``: risk, blocking, fingerprints and order.
- ``inputs``: what the handler hands over: each gate's read and the options.
- ``gates``: one module per gate, with its findings and its words.
- ``builder``: builds ``GateResults`` from the gates' reads, with ``gates``.
- ``lookups``: the top KB match lookups, the only extra Workbench calls; the
  handler makes them, the builder only takes their result.

Annotators (``workbench_agent.services.annotators``) render ``GateResults``
for an SCM's review UI.
"""

from workbench_agent.services.gate_results.builder import build_gate_results
from workbench_agent.services.gate_results.inputs import GateOptions, GateRead
from workbench_agent.services.gate_results.lookups import TopMatches, look_up_top_matches
from workbench_agent.services.gate_results.model import (
    SCHEMA_FILE,
    SCHEMA_VERSION,
    GateResults,
    load_schema,
)

__all__ = [
    "SCHEMA_FILE",
    "SCHEMA_VERSION",
    "GateOptions",
    "GateRead",
    "GateResults",
    "TopMatches",
    "build_gate_results",
    "load_schema",
    "look_up_top_matches",
]
