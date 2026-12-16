# workbench_agent/services/gate_results/inputs.py

"""
What ``evaluate-gates`` hands to the builder: each gate's read and the options in effect.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence


@dataclass
class GateRead:
    """What one gate read, as the handler hands it over."""

    #: ``ok``, ``failed`` or ``not_supported``.
    status: str
    #: Whether its ``--fail-on-*`` option was given.
    enabled: bool
    passed: bool
    count: int
    #: Pending: paths. Vulnerabilities: counted rows. Approvals: component rows.
    items: List[Any] = field(default_factory=list)
    #: Vulnerabilities only: rows VEX took out of the gate.
    suppressed: List[Dict[str, Any]] = field(default_factory=list)
    #: Policy only: warnings in identified ``files`` and in ``dependencies``, when known.
    by_source: Dict[str, int] = field(default_factory=dict)
    #: The gate's message when its read failed.
    error: str = ""


@dataclass
class GateOptions:
    """The ``--fail-on-*`` options in effect."""

    fail_on_pending: bool = False
    fail_on_policy: bool = False
    vuln_threshold: Optional[str] = None
    approval_fail_on: Sequence[str] = ()

    @property
    def can_fail(self) -> bool:
        """Whether any gate can fail the job, so whether there can be findings at all."""
        return bool(
            self.fail_on_pending
            or self.fail_on_policy
            or self.vuln_threshold
            or self.approval_fail_on
        )


__all__ = ["GateOptions", "GateRead"]
