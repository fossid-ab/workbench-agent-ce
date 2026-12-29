"""Backward-compatible facade for the analyze ecosystem registry.

Prefer importing from ``registry`` and ``builds`` in this package.
Importing this module also loads ecosystem plugins.
"""

from __future__ import annotations

# Importing the plugins registers them.
from workbench_agent.utilities.analyze.builds import (
    da_pipeline_kwargs,
    ecosystem_first_party_strategy,
    ecosystem_scope_label,
    prepare_analyze_run,
    resolve_analyze_ecosystem,
    validate_analyze_ecosystem,
)
from workbench_agent.utilities.analyze.ecosystems import BAZEL, GRADLE, MAKE, MAVEN
from workbench_agent.utilities.analyze.registry import (
    ECOSYSTEMS,
    AnalyzeEcosystem,
    all_config_display_keys,
    register_ecosystem_cli_arguments,
    supported_ecosystems,
)

__all__ = [
    "BAZEL",
    "ECOSYSTEMS",
    "GRADLE",
    "MAKE",
    "MAVEN",
    "AnalyzeEcosystem",
    "all_config_display_keys",
    "da_pipeline_kwargs",
    "ecosystem_first_party_strategy",
    "ecosystem_scope_label",
    "prepare_analyze_run",
    "register_ecosystem_cli_arguments",
    "resolve_analyze_ecosystem",
    "supported_ecosystems",
    "validate_analyze_ecosystem",
]
