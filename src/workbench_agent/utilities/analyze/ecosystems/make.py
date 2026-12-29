"""Make (C/C++) ecosystem plugin for ``analyze``."""

from __future__ import annotations

import os
import sys
from argparse import Namespace, _ArgumentGroup
from typing import Optional

from workbench_agent.exceptions import ValidationError
from workbench_agent.utilities.analyze.first_party import FirstPartyStrategy
from workbench_agent.utilities.analyze.languages import all_folder_rules
from workbench_agent.utilities.analyze.registry import AnalyzeEcosystem, register_ecosystem
from workbench_agent.utilities.analyze.report import DependencyReport
from workbench_agent.utilities.upload_data_prep import walk_source_tree

_MAKEFILES = ("GNUmakefile", "makefile", "Makefile")
_C_SUFFIXES = (".c", ".cc", ".cpp", ".cxx", ".c++")
_LOG_CONFLICTS = (
    ("make_path", "--make-path"),
    ("make_target", "--make-target"),
    ("force_pipeline_build", "--install"),
)


def _has_c_sources(project_dir: str) -> bool:
    """Many projects in other languages have a Makefile that only runs commands."""
    tree = walk_source_tree(project_dir, folder_rules=all_folder_rules())
    return any(included and path.lower().endswith(_C_SUFFIXES) for path, included in tree)


def _configure_hint(project_dir: str) -> Optional[str]:
    scripts = ("configure", "configure.ac", "configure.in")
    if not any(os.path.isfile(os.path.join(project_dir, name)) for name in scripts):
        return None
    return (
        "This project has a configure script but no Makefile: run ./configure first to analyze it "
        "with make."
    )


def _prepare_make(params: Namespace) -> None:
    problems = []
    log = getattr(params, "make_log", None)
    if log:
        for attr, flag in _LOG_CONFLICTS:
            if getattr(params, attr, None):
                problems.append(
                    f"--make-log cannot be used with {flag}: the log replaces the build"
                )
        if not os.path.isfile(log) or not os.access(log, os.R_OK):
            problems.append(f"--make-log is not a readable file: {log}")
        # Toolbox would read a relative path against --path.
        params.make_log = os.path.abspath(log)
    else:
        project = getattr(params, "path", None) or "."
        if not any(os.path.isfile(os.path.join(project, name)) for name in _MAKEFILES):
            problems.append(
                f"there is no Makefile in {project}. If the project has a configure script, "
                "run it first"
            )
    if not sys.platform.startswith("linux"):
        problems.append(
            "make projects are analyzed on Linux only, because libraries and their packages are "
            "looked up on the build host. Run analyze on the Linux host or image that builds "
            "the project"
        )
    if problems:
        raise ValidationError("analyze -e make: " + "; ".join(problems) + ".")


def _check_make_report(report: DependencyReport) -> Optional[str]:
    """A report made from an incomplete build would replace a good one in Workbench."""
    incomplete = report.issues_of("make_build_incomplete")
    if incomplete:
        return (
            f"{incomplete[0].message} Run 'make clean' first, or pass the log of a full build "
            "with --make-log."
        )
    if not report.packages:
        unresolved = report.issues_of("make_library_unresolved")
        if unresolved:
            return (
                f"none of the {len(unresolved)} linked libraries were found on this host "
                f"({unresolved[0].message}). Run analyze where the project is built."
            )
        print("Warning: No third-party libraries were found in the make build.")
    return None


def _add_make_arguments(group: _ArgumentGroup) -> None:
    group.add_argument(
        "--make-path",
        dest="make_path",
        help="Path to the make executable, e.g. gmake (default: make on PATH)",
        required=False,
        metavar="PATH",
    )
    group.add_argument(
        "--make-target",
        dest="make_target",
        help="Comma-separated make goals to analyze (default: make's default goal)",
        required=False,
        metavar="GOALS",
    )
    group.add_argument(
        "--make-log",
        dest="make_log",
        help=(
            "Read this verbose log of a full build instead of running make, e.g. from "
            "'make -w V=1'. Selects make; run on the host that built the project"
        ),
        required=False,
        metavar="FILE",
    )


MAKE = register_ecosystem(
    AnalyzeEcosystem(
        name="make",
        label="make",
        manifests=_MAKEFILES,
        first_party=FirstPartyStrategy.PATH,
        pipeline_attrs=("make_path", "make_target", "make_log", "force_pipeline_build"),
        build_flags=(
            ("make_log", "--make-log"),
            ("make_path", "--make-path"),
            ("make_target", "--make-target"),
        ),
        detection_order=40,
        resolver_mode=True,
        minimum_toolbox="1.8.14",
        last_resort=True,
        applies=_has_c_sources,
        selected_by_options=lambda params: bool(getattr(params, "make_log", None)),
        missing_build_hint=_configure_hint,
        buildless_error=(
            "-e make cannot be used with --buildless: a Makefile is not a manifest, so there is "
            "nothing to resolve without make."
        ),
        prepare=_prepare_make,
        add_arguments=_add_make_arguments,
        config_display_keys=("make_path", "make_target", "make_log", "force_pipeline_build"),
        check_report=_check_make_report,
        failure_hint=(
            "Check that the project builds with make on this host, or pass the log of a full "
            "build with --make-log."
        ),
        gap_kinds=("make_library_unresolved", "make_library_unowned"),
    )
)
