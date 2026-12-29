"""Maven ecosystem plugin for ``analyze``."""

from __future__ import annotations

import os
from argparse import Namespace, _ArgumentGroup

from workbench_agent.utilities.analyze.ecosystems.wrapper import use_project_wrapper
from workbench_agent.utilities.analyze.first_party import FirstPartyStrategy
from workbench_agent.utilities.analyze.registry import AnalyzeEcosystem, register_ecosystem


def _wrapper_names() -> tuple[str, ...]:
    """Native wrapper first, then the other platform's script if that is all the repo ships."""
    if os.name == "nt":
        return ("mvnw.cmd", "mvnw")
    return ("mvnw", "mvnw.cmd")


def _prepare_maven(params: Namespace) -> None:
    """Prefer the project Maven wrapper when ``--maven-path`` is unset."""
    use_project_wrapper(params, "maven_path", "--maven-path", _wrapper_names())


def _add_maven_arguments(group: _ArgumentGroup) -> None:
    group.add_argument(
        "--maven-path",
        dest="maven_path",
        help=(
            "Path to mvn or the project wrapper (e.g. ./mvnw or ./mvnw.cmd). "
            "Default: the wrapper under --path when present, else mvn on PATH"
        ),
        required=False,
        metavar="PATH",
    )


MAVEN = register_ecosystem(
    AnalyzeEcosystem(
        name="maven",
        label="Maven",
        manifests=("pom.xml",),
        reads_manifests=("pom.xml",),
        first_party=FirstPartyStrategy.PATH,
        required_flags=(),
        pipeline_attrs=("maven_path", "force_pipeline_build"),
        build_flags=(("maven_path", "--maven-path"),),
        detection_order=10,
        resolver_mode=True,
        # The failed build names the module, and its manifest was read after all.
        build_only_issues=("maven_module_failed",),
        buildless_fallback=True,
        failure_hint="Check that the build works on this machine and that JAVA_HOME is set.",
        prepare=_prepare_maven,
        add_arguments=_add_maven_arguments,
        config_display_keys=("maven_path", "force_pipeline_build"),
    )
)
