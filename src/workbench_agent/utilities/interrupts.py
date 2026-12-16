# workbench_agent/utilities/interrupts.py

"""
Stop cleanly on SIGINT (Ctrl-C) and SIGTERM (a cancelled CI job, ``docker stop``).

The first signal raises ``Interrupted`` in the main thread, so ``finally``
blocks and context managers remove temporary files on the way out. A second
signal exits at once.

``cancel_on_interrupt`` goes around the code that starts an operation in
Workbench and waits for it, so stopping the agent stops that operation too.

Handling SIGTERM also matters in the container, where the agent is process 1:
Linux ignores a signal that process 1 has no handler for.
"""

import logging
import os
import signal
import threading
from contextlib import contextmanager
from types import FrameType
from typing import TYPE_CHECKING, Iterator, Optional

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")

HANDLED_SIGNALS = (signal.SIGINT, signal.SIGTERM)

#: CI systems kill the process a few seconds after the first signal.
CANCEL_TIMEOUT_SEC = 5

#: Operations ``cancel_on_interrupt`` can stop, and what to call them.
CANCELLABLE = {
    "SCAN": "scan",
    "DEPENDENCY_ANALYSIS": "dependency analysis",
    "REPORT_IMPORT": "SBOM import",
}


class Interrupted(KeyboardInterrupt):
    """
    A signal asked the agent to stop.

    A ``KeyboardInterrupt``, not an ``Exception``: "log it and continue"
    handlers around optional steps must not swallow it.
    """

    def __init__(self, signum: int):
        self.signal_name = signal.Signals(signum).name
        #: The shell convention for "ended by a signal": 130 SIGINT, 143 SIGTERM.
        self.exit_code = 128 + signum
        #: What became of the Workbench operation that was running, if any.
        self.outcome: Optional[str] = None
        super().__init__(f"Interrupted by {self.signal_name}")


def _exit_now(signum: int, frame: Optional[FrameType]) -> None:
    os._exit(128 + signum)


def _interrupt(signum: int, frame: Optional[FrameType]) -> None:
    for handled in HANDLED_SIGNALS:
        signal.signal(handled, _exit_now)
    raise Interrupted(signum)


@contextmanager
def interrupt_on_signals() -> Iterator[None]:
    """
    Raise ``Interrupted`` on the first handled signal while the block runs.

    Previous handlers come back afterwards, except after an interrupt: the
    process is ending, and a second signal must still be able to end it at once.
    A signal the parent process chose to ignore (``nohup``, a background job)
    stays ignored.
    """
    if threading.current_thread() is not threading.main_thread():
        yield  # Python only allows signal handlers in the main thread.
        return

    previous = {}
    for signum in HANDLED_SIGNALS:
        current = signal.getsignal(signum)
        if current is not signal.SIG_IGN:
            previous[signum] = current
            signal.signal(signum, _interrupt)
    try:
        yield
    except Interrupted:
        raise
    except BaseException:
        _restore(previous)
        raise
    else:
        _restore(previous)


def _restore(previous: dict) -> None:
    for signum, handler in previous.items():
        signal.signal(signum, handler)


@contextmanager
def cancel_on_interrupt(
    client: "WorkbenchClient",
    scan_code: str,
    process_type: str = "SCAN",
    *,
    enabled: bool = True,
) -> Iterator[None]:
    """
    Cancel the Workbench operation the block starts if a signal interrupts it.

    Put it around the start request and the wait, nothing more: an operation
    someone else started must not be cancelled. ``enabled=False`` (``--no-wait``)
    leaves the operation running. One quick attempt; a failure is reported, and
    the agent still stops.
    """
    try:
        yield
    except Interrupted as interrupt:
        if enabled:
            label = CANCELLABLE[process_type]
            print(f"\n\n{interrupt}. Cancelling the {label} in Workbench...", flush=True)
            try:
                client.scan_operations.cancel(scan_code, process_type, timeout=CANCEL_TIMEOUT_SEC)
                interrupt.outcome = f"Workbench was asked to cancel the {label}."
            except Exception as e:
                logger.debug("Could not cancel %s for '%s'", process_type, scan_code, exc_info=True)
                interrupt.outcome = (
                    f"Could not cancel the {label}, which may still be running in Workbench: {e}"
                )
        raise


__all__ = ["Interrupted", "cancel_on_interrupt", "interrupt_on_signals"]
