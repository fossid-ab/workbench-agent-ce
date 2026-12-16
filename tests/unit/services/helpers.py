"""Shared by the gate results and annotator tests."""

from workbench_agent.services.gate_results import add_details, build_summary


def build_gate_results(
    *,
    reads,
    options,
    top_matches=None,
    policy_lists=None,
    workbench_links=None,
    source_root=None,
    **summary,
):
    """The summary and the details, as ``detailed`` mode builds them."""
    return add_details(
        build_summary(reads=reads, workbench_links=workbench_links, **summary),
        reads=reads,
        options=options,
        top_matches=top_matches,
        policy_lists=policy_lists,
        workbench_links=workbench_links,
        source_root=source_root,
    )
