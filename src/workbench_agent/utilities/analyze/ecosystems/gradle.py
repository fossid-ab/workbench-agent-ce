"""Gradle ecosystem plugin for ``analyze``."""

from __future__ import annotations

import os
from argparse import Namespace, _ArgumentGroup
from typing import Optional

from workbench_agent.utilities.analyze.ecosystems.wrapper import use_project_wrapper
from workbench_agent.utilities.analyze.first_party import FirstPartyStrategy
from workbench_agent.utilities.analyze.registry import AnalyzeEcosystem, register_ecosystem


def _wrapper_names() -> tuple[str, ...]:
    """Native wrapper first, then the other platform's script if that is all the repo ships."""
    if os.name == "nt":
        return ("gradlew.bat", "gradlew")
    return ("gradlew", "gradlew.bat")


def _prepare_gradle(params: Namespace) -> None:
    use_project_wrapper(params, "gradle_path", "--gradle-path", _wrapper_names())


def _source_scan_note(params: Namespace) -> Optional[str]:
    if not getattr(params, "gradle_project", None):
        return None
    return (
        "--gradle-project limits the dependency analysis only. "
        "The source scan covers all of --path."
    )


def _add_gradle_arguments(group: _ArgumentGroup) -> None:
    group.add_argument(
        "--gradle-path",
        dest="gradle_path",
        help=(
            "Path to gradle or the project wrapper (e.g. ./gradlew). "
            "Default: the wrapper under --path when present, else gradle on PATH"
        ),
        required=False,
        metavar="PATH",
    )
    group.add_argument(
        "--gradle-project",
        dest="gradle_project",
        help=(
            "Comma-separated subprojects whose dependencies are analyzed, "
            "e.g. :app,:lib (default: all). The source scan is not limited"
        ),
        required=False,
        metavar="PROJECTS",
    )


GRADLE = register_ecosystem(
    AnalyzeEcosystem(
        name="gradle",
        label="Gradle",
        manifests=(
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle",
            "settings.gradle.kts",
        ),
        reads_manifests=("build.gradle", "build.gradle.kts", "gradle.lockfile"),
        first_party=FirstPartyStrategy.PATH,
        pipeline_attrs=("gradle_path", "gradle_project", "force_pipeline_build"),
        build_flags=(
            ("gradle_path", "--gradle-path"),
            ("gradle_project", "--gradle-project"),
        ),
        detection_order=20,
        resolver_mode=True,
        buildless_fallback=True,
        prepare=_prepare_gradle,
        source_scan_note=_source_scan_note,
        add_arguments=_add_gradle_arguments,
        config_display_keys=("gradle_path", "gradle_project", "force_pipeline_build"),
        failure_hint="Check that the build works on this machine and that JAVA_HOME is set.",
    )
)
