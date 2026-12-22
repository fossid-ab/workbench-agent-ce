# workbench_agent/services/gates/base.py

"""
What ``evaluate-gates`` hands to the builder: each gate's read and the options in effect.
"""

import logging
import threading
from dataclasses import dataclass, field
from queue import Empty, SimpleQueue
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, TypeVar

logger = logging.getLogger("workbench-agent")

T = TypeVar("T")

#: Lookups in flight at once. Below the requests session's pool of 10 per host.
LOOKUP_WORKERS = 8


def row_text(row: Dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return str(value).strip()
    return ""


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


def in_threads(
    lookup: Callable[[str], Optional[T]], paths: List[str]
) -> Iterator[Tuple[str, Optional[T], Optional[Exception]]]:
    """
    Run ``lookup`` for each path, ``LOOKUP_WORKERS`` at a time, and yield
    ``(path, result, error)`` as they finish.

    Daemon threads, not ``ThreadPoolExecutor``: the executor waits for requests
    in flight, so a slow Workbench would keep an interrupted agent running.
    """
    todo: "SimpleQueue[str]" = SimpleQueue()
    done: "SimpleQueue[Tuple[str, Optional[T], Optional[Exception]]]" = SimpleQueue()
    stopped = threading.Event()
    for path in paths:
        todo.put(path)

    def work() -> None:
        while not stopped.is_set():
            try:
                path = todo.get_nowait()
            except Empty:
                return
            try:
                done.put((path, lookup(path), None))
            except Exception as e:  # handed to the caller, which decides
                done.put((path, None, e))

    for _ in range(min(LOOKUP_WORKERS, len(paths))):
        threading.Thread(target=work, daemon=True).start()
    try:
        for _ in paths:
            yield done.get()
    finally:
        stopped.set()


__all__ = ["LOOKUP_WORKERS", "GateOptions", "GateRead", "in_threads", "row_text"]
