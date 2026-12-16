# workbench_agent/services/gate_results/text.py

"""
How a gate's or finding's ``summary`` and ``action`` are put together with its
Workbench link, in plain text and in markdown. The words themselves come from
``gates``.
"""

from typing import Sequence

from workbench_agent.services.gate_results.model import Link


def _join(*parts: str) -> str:
    return " ".join(part for part in parts if part)


def plain_text(summary: str, action: str, links: Sequence[Link] = ()) -> str:
    """What was found, what to do, and the page's URL."""
    return _join(summary, action, *(link.url for link in links[:1]))


def markdown_text(summary: str, action: str, links: Sequence[Link] = ()) -> str:
    """The same for markdown: an action in Workbench is the link, any other is followed by one."""
    if not links:
        return _join(summary, action)
    url = links[0].url
    if action.rstrip(".").endswith("in Workbench"):
        return f"{summary} [{action.rstrip('.')}]({url})."
    return f"{_join(summary, action)} [View in Workbench]({url})"


__all__ = ["markdown_text", "plain_text"]
