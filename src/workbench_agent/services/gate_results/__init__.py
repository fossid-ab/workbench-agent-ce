"""
Gate results: an SCM-neutral model of what ``evaluate-gates`` found.

- ``model``: ``GateResults`` and its parts; ``to_dict`` is the JSON shape.
- ``rules``: risk, blocking, fingerprints and order.
- ``builder``: builds ``GateResults`` from the gates' reads and writes the JSON.

Annotators (``workbench_agent.services.annotators``) render ``GateResults``
for an SCM's review UI.
"""

from workbench_agent.services.gate_results.builder import (
    GateOptions,
    GateRead,
    build_gate_results,
    write_gate_results,
)
from workbench_agent.services.gate_results.model import GateResults

__all__ = ["GateOptions", "GateRead", "GateResults", "build_gate_results", "write_gate_results"]
