# workbench_agent/services/gates/base.py

"""
What every gate works with: the run it reads in, the options in effect, what it
read, and the helpers its Workbench calls share.
"""

import logging
import threading
from dataclasses import dataclass, field
from queue import Empty, SimpleQueue
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Iterator,
    List,
    Optional,
    Sequence,
    Tuple,
    TypeVar,
)

from workbench_agent.api.exceptions import ApiError, NetworkError
from workbench_agent.services.gate_results.model import STATUS_FAILED

if TYPE_CHECKING:
    import argparse

    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")

T = TypeVar("T")

#: Lookups in flight at once. Below the requests session's pool of 10 per host.
LOOKUP_WORKERS = 8


def row_text(row: Dict[str, Any], *keys: str) -> str:
    """The first of ``keys`` with a value in ``row``, as text; empty when none has one."""
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return str(value).strip()
    return ""


@dataclass
class GateRead:
    """What one gate read: whether it passes, and what the rest of the run needs."""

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
    #: Why its read failed, in a few words for annotations; the log has the full error.
    error: str = ""


@dataclass
class GateOptions:
    """The options in effect for the gates."""

    fail_on_pending: bool = False
    fail_on_policy: bool = False
    vuln_threshold: Optional[str] = None
    approval_fail_on: Sequence[str] = ()
    #: Count vulnerabilities whatever their VEX state.
    ignore_vex: bool = False
    #: Request approval for components without a request before reading approvals.
    request_approvals: bool = False

    @classmethod
    def from_params(cls, params: "argparse.Namespace") -> "GateOptions":
        return cls(
            fail_on_pending=bool(getattr(params, "fail_on_pending", False)),
            fail_on_policy=bool(getattr(params, "fail_on_policy", False)),
            vuln_threshold=getattr(params, "fail_on_vuln_severity", None) or None,
            approval_fail_on=tuple(getattr(params, "fail_on_approval_status", None) or ()),
            ignore_vex=bool(getattr(params, "ignore_vex", False)),
            request_approvals=bool(getattr(params, "request_approvals", False)),
        )

    @property
    def can_fail(self) -> bool:
        """Whether any gate can fail the job, so whether there can be findings at all."""
        return bool(
            self.fail_on_pending
            or self.fail_on_policy
            or self.vuln_threshold
            or self.approval_fail_on
        )


@dataclass
class GateRun:
    """What the gates read with, in one ``evaluate-gates`` run."""

    client: "WorkbenchClient"
    project_code: str
    scan_code: str
    options: GateOptions = field(default_factory=GateOptions)
    #: The checkout that was scanned; default: the working directory.
    source_root: Optional[str] = None


def read_error(error: Exception) -> str:
    """Why a read failed, for annotations: the job log has the full error."""
    if isinstance(error, NetworkError):
        return "the connection to Workbench failed"
    return "Workbench returned an error"


def failed_read(what: str, error: Exception, enabled: bool) -> GateRead:
    """
    A read that Workbench answered with an error: it fails the job only when its
    gate can, and never counts as nothing found.
    """
    print(f"\n⚠️ Warning: Failed to check {what}: {error}")
    logger.debug("Failed to check %s", what, exc_info=True)
    return GateRead(
        status=STATUS_FAILED, enabled=enabled, passed=not enabled, count=0, error=read_error(error)
    )


#: What a gate's read catches: Workbench's answers and the network. Anything
#: else is a bug, and stops the run.
READ_ERRORS = (ApiError, NetworkError)


def in_threads(
    work: Callable[[str], Optional[T]], keys: List[str]
) -> Iterator[Tuple[str, Optional[T], Optional[Exception]]]:
    """
    Run ``work`` for each key, ``LOOKUP_WORKERS`` at a time, and yield
    ``(key, result, error)`` as they finish.

    Daemon threads, not ``ThreadPoolExecutor``: the executor waits for requests
    in flight, so a slow Workbench would keep an interrupted agent running.
    """
    todo: "SimpleQueue[str]" = SimpleQueue()
    done: "SimpleQueue[Tuple[str, Optional[T], Optional[Exception]]]" = SimpleQueue()
    stopped = threading.Event()
    for key in keys:
        todo.put(key)

    def worker() -> None:
        while not stopped.is_set():
            try:
                key = todo.get_nowait()
            except Empty:
                return
            try:
                done.put((key, work(key), None))
            except Exception as e:  # handed to the caller, which decides
                done.put((key, None, e))

    for _ in range(min(LOOKUP_WORKERS, len(keys))):
        threading.Thread(target=worker, daemon=True).start()
    try:
        for _ in keys:
            yield done.get()
    finally:
        stopped.set()


__all__ = [
    "LOOKUP_WORKERS",
    "READ_ERRORS",
    "GateOptions",
    "GateRead",
    "GateRun",
    "failed_read",
    "in_threads",
    "read_error",
    "row_text",
]
