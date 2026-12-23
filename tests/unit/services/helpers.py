"""Shared by the gate results and annotator tests."""

from workbench_agent.services.gate_results.model import (
    GATE_PENDING,
    GATE_POLICY,
    GATE_VULNERABILITIES,
)
from workbench_agent.services.gates import add_details, build_summary


def build_gate_results(
    *,
    reads,
    options,
    top_matches=None,
    policy_lists=None,
    dependency_rows=None,
    workbench_links=None,
    source_root=None,
    **summary,
):
    """The summary and the details, as ``detailed`` mode builds them."""
    return add_details(
        build_summary(reads=reads, workbench_links=workbench_links, **summary),
        reads=reads,
        options=options,
        details={
            GATE_PENDING: top_matches,
            GATE_POLICY: policy_lists,
            GATE_VULNERABILITIES: dependency_rows,
        },
        workbench_links=workbench_links,
        source_root=source_root,
    )
