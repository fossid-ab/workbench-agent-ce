"""
The ``evaluate-gates`` gates, one module each.

Every gate module stands alone: it reads its gate from Workbench, looks up
what its findings need, and words what it found. A change to one gate is a
change to its module only. Each has the same functions, in the order a run
calls them:

- ``read(run)``: the gate's own Workbench calls, and whether it passes. A read
  error is a failed read, never an exception.
- ``summarize(read, links)``: what it found, in words and numbers.
- ``look_up(run, read)``: what its findings need beyond the read, only in
  ``detailed`` mode and only when the gate fails; ``None`` when nothing is.
- ``build_findings(read, details, options, links, source_root)``: what fails
  the job, one finding at a time.

``read`` and ``look_up`` call Workbench; ``summarize`` and ``build_findings``
only turn data into words, so they can be tested without one.

``base`` holds what a run reads with, ``common`` the wording the gates share,
``results`` puts the gates together into ``GateResults``, and ``paths`` and
``snippets`` place findings in the checkout. No gate module imports another's
(``tests/unit/services/gates/test_boundaries.py`` checks this).
"""

from workbench_agent.services.gates.base import GateOptions, GateRead, GateRun
from workbench_agent.services.gates.pending import (
    MatchLookup,
    TopMatches,
    look_up_top_matches,
)
from workbench_agent.services.gates.policy import (
    PolicyDependency,
    PolicyFile,
    PolicyLists,
    look_up_policy_lists,
)
from workbench_agent.services.gates.results import GATE_MODULES, add_details, build_summary

__all__ = [
    "GATE_MODULES",
    "GateOptions",
    "GateRead",
    "GateRun",
    "MatchLookup",
    "PolicyDependency",
    "PolicyFile",
    "PolicyLists",
    "TopMatches",
    "add_details",
    "build_summary",
    "look_up_policy_lists",
    "look_up_top_matches",
]
