"""
Gate results: an SCM-neutral model of what ``evaluate-gates`` found.

- ``model``: ``GateResults`` and its parts; ``to_dict`` is the JSON shape,
  specified by ``gate-results.schema.json`` (``load_schema``) and described
  field by field in ``schema.md``.
- ``rules``: risk, blocking, fingerprints and order.
- ``builder``: builds ``GateResults`` from the gates' reads and writes the JSON.
- ``lookups``: the top KB match lookups, the only extra Workbench calls.

Annotators (``workbench_agent.services.annotators``) render ``GateResults``
for an SCM's review UI.
"""

from workbench_agent.services.gate_results.builder import (
    GateOptions,
    GateRead,
    build_gate_results,
    write_gate_results,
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
    "build_gate_results",
    "load_schema",
    "write_gate_results",
]
