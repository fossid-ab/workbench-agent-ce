"""
Gate results: an SCM-neutral model of what ``evaluate-gates`` found.

- ``model``: ``GateResults`` and its parts; ``to_dict`` is the JSON shape,
  specified by ``gate-results.schema.json`` (``load_schema``) and described
  field by field in ``schema.md``.
- ``rules``: risk, blocking, fingerprints and order.
- ``inputs``: what the handler hands over: each gate's read and the options.
- ``gates``: one module per gate, with its findings and its words.
- ``builder``: ``build_summary`` describes every gate from its read, and
  ``add_details`` adds the findings that fail the job.
- ``lookups``: top KB matches and what has policy warnings, the only extra
  Workbench calls; the handler makes them, the builder only takes their results.

Annotators (``workbench_agent.services.annotators``) render ``GateResults``
for an SCM's review UI.
"""

from workbench_agent.services.gate_results.builder import add_details, build_summary
from workbench_agent.services.gate_results.inputs import GateOptions, GateRead
from workbench_agent.services.gate_results.lookups import (
    PolicyLists,
    TopMatches,
    look_up_policy_lists,
    look_up_top_matches,
)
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
    "PolicyLists",
    "TopMatches",
    "add_details",
    "build_summary",
    "load_schema",
    "look_up_policy_lists",
    "look_up_top_matches",
]
