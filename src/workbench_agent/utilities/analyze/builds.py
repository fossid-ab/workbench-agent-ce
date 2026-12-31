"""Chooses the build tools of an ``analyze`` run from the options and the project."""

from __future__ import annotations

import logging
import os
from argparse import Namespace
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from workbench_agent.exceptions import ValidationError
from workbench_agent.utilities.analyze.first_party import FirstPartyStrategy
from workbench_agent.utilities.analyze.registry import (
    ECOSYSTEMS,
    AnalyzeEcosystem,
    supported_ecosystems,
)

logger = logging.getLogger("workbench-agent")


def detect_ecosystems(project_dir: str) -> List[str]:
    """Return supported ecosystems whose marker files exist in ``project_dir``."""
    found: List[str] = []
    for name in supported_ecosystems():
        spec = ECOSYSTEMS[name]
        if any(os.path.isfile(os.path.join(project_dir, marker)) for marker in spec.manifests) and (
            spec.applies is None or spec.applies(project_dir)
        ):
            found.append(name)
    first_choice = [name for name in found if not ECOSYSTEMS[name].last_resort]
    return first_choice or found


def resolve_analyze_ecosystem(params: Namespace) -> AnalyzeEcosystem:
    name = (getattr(params, "ecosystem", None) or "").strip().lower()
    if not name:
        name = _selected_by_options(params) or _autodetect_ecosystem(params)
        params.ecosystem = name
    spec = ECOSYSTEMS.get(name)
    if spec is None:
        supported = ", ".join(f"-e {eco}" for eco in supported_ecosystems())
        raise ValidationError(
            f"analyze currently supports {supported} (got {name!r}). "
            "For another package manager, add --buildless."
        )
    return spec


def _selected_by_options(params: Namespace) -> Optional[str]:
    for name in supported_ecosystems():
        selects = ECOSYSTEMS[name].selected_by_options
        if selects is not None and selects(params):
            return name
    return None


def _autodetect_ecosystem(params: Namespace) -> str:
    """Pick the build tool when ``-e`` was omitted. Toolbox reads the other manifests itself."""
    project_dir = getattr(params, "path", None) or "."
    found = detect_ecosystems(project_dir)
    supported = ", ".join(f"-e {eco}" for eco in supported_ecosystems())
    if found:
        chosen = min(
            found,
            key=lambda name: (not _options_of(name, params), ECOSYSTEMS[name].detection_order),
        )
        params._other_build_tools = [name for name in found if name != chosen]
        if params._other_build_tools:
            print(f"Several build tools found in {project_dir}: {', '.join(found)}.")
        print(
            f"Detected {chosen} project in {project_dir}. "
            f"Pass -e to choose a different build tool."
        )
        logger.info("Auto-selected analyze ecosystem %s for %s", chosen, project_dir)
        params._ecosystem_detected = True
        return chosen
    raise ValidationError(
        f"No supported build tool detected in {project_dir}, but build options were given. "
        f"Pass {supported}, or leave the build options out."
    )


def reject_buildless_pipeline_flags(params: Namespace) -> None:
    """``--buildless`` resolves manifests; build tool options do not apply."""
    if not getattr(params, "buildless", False):
        return
    if getattr(params, "force_pipeline_build", False):
        raise ValidationError("--install (--force-pipeline-build) cannot be used with --buildless")
    for name in supported_ecosystems():
        for attr, flag in ECOSYSTEMS[name].build_flags:
            if getattr(params, attr, None):
                raise ValidationError(f"{flag} cannot be used with --buildless")
    spec = ECOSYSTEMS.get((getattr(params, "ecosystem", None) or "").strip().lower())
    if spec is not None and spec.buildless_error:
        raise ValidationError(spec.buildless_error)


def _options_of(name: str, params: Namespace) -> bool:
    return any(getattr(params, attr, None) for attr, _ in ECOSYSTEMS[name].build_flags)


def _build_option_given(params: Namespace) -> bool:
    return bool(getattr(params, "force_pipeline_build", False)) or any(
        _options_of(name, params) for name in ECOSYSTEMS
    )


def _use_manifests_without_build(params: Namespace) -> None:
    """Without a build tool, the manifests are all there is: same as ``--buildless``."""
    if (getattr(params, "ecosystem", None) or "").strip() or _build_option_given(params):
        return
    project_dir = getattr(params, "path", None) or "."
    if detect_ecosystems(project_dir):
        return
    params.buildless = True
    builds = sorted(ECOSYSTEMS.values(), key=lambda build: build.detection_order)
    *first, last = [build.label for build in builds]
    print(f"No {', '.join(first)} or {last} build found in {project_dir}.")
    for build in builds:
        hint = build.missing_build_hint(project_dir) if build.missing_build_hint else None
        if hint:
            print(hint)


def prepare_analyze_run(params: Namespace) -> Optional[AnalyzeEcosystem]:
    """Validate analyze flags.

    Returns the ecosystem plugin for a pipeline run, or ``None`` for
    ``--buildless`` (any Toolbox DA ecosystem, no build tool), which is also
    used when the project has no supported build.
    """
    if not getattr(params, "buildless", False):
        _use_manifests_without_build(params)
    elif not getattr(params, "buildless_fallback", True):
        raise ValidationError("--no-buildless-fallback cannot be used with --buildless")
    if getattr(params, "buildless", False):
        reject_buildless_pipeline_flags(params)
        return None
    return validate_analyze_ecosystem(params)


def other_builds(params: Namespace) -> List[AnalyzeEcosystem]:
    """Build tools found beside the chosen one that Toolbox can run in the same analysis."""
    return [build for build in _builds_beside(params) if build.resolver_mode]


def _builds_beside(params: Namespace) -> List[AnalyzeEcosystem]:
    return [ECOSYSTEMS[name] for name in getattr(params, "_other_build_tools", [])]


@dataclass(frozen=True)
class BuildPlan:
    """Which build tools one Toolbox run covers."""

    #: The chosen build tool. ``None`` when only manifests are read.
    main: Optional[AnalyzeEcosystem]
    #: Found beside ``main``.
    beside: Tuple[AnalyzeEcosystem, ...]
    #: Toolbox has the resolver, which reads builds and manifests in one run.
    resolver: bool
    #: ``main`` was detected. The user did not limit the run to it with ``-e``.
    detected: bool
    #: What ``-e`` named, a package manager when there is no build tool.
    limited_to: Optional[str] = None

    @property
    def uses_resolver(self) -> bool:
        return self.resolver and self.main is not None and self.main.resolver_mode

    @property
    def running(self) -> List[AnalyzeEcosystem]:
        """The build tools that this run starts."""
        if self.main is None:
            return []
        together = [build for build in self.beside if build.resolver_mode and self.uses_resolver]
        return [self.main, *together]

    @property
    def only_main_is_read(self) -> bool:
        """Toolbox leaves out the other manifests, although the user did not ask for that."""
        return self.main is not None and self.detected and not self.uses_resolver

    def not_read(self, *, fell_back: bool) -> List[AnalyzeEcosystem]:
        """Builds whose files Toolbox did not read, neither with the tool nor as manifests."""
        manifests_read = fell_back or self.uses_resolver
        return [build for build in self.beside if not (build.resolver_mode and manifests_read)]

    def reads_manifests_of(self, ecosystem: str) -> bool:
        """Whether the Knowledge Base resolves the manifests of a package manager."""
        if self.main is not None:
            return self.detected and self.uses_resolver
        return self.limited_to in (None, ecosystem)


def plan_builds(
    params: Namespace, ecosystem: Optional[AnalyzeEcosystem], *, resolver: bool
) -> BuildPlan:
    """``resolver`` says whether the installed Toolbox has ``--resolver``."""
    return BuildPlan(
        main=ecosystem,
        beside=tuple(_builds_beside(params)),
        resolver=resolver,
        detected=bool(getattr(params, "_ecosystem_detected", False)),
        limited_to=(getattr(params, "ecosystem", None) or "").strip().lower() or None,
    )


def validate_analyze_ecosystem(params: Namespace) -> AnalyzeEcosystem:
    """Validate ecosystem-specific analyze flags. Mutates params if needed."""
    spec = resolve_analyze_ecosystem(params)
    selected = _selected_by_options(params)
    if selected and selected != spec.name:
        flag = ECOSYSTEMS[selected].build_flags[0][1]
        raise ValidationError(f"{flag} cannot be used with -e {spec.name}")
    try:
        spec.validate(params)
        for other in other_builds(params):
            other.validate(params)
    except ValidationError as e:
        if not getattr(params, "_ecosystem_detected", False) or _build_option_given(params):
            raise
        raise ValidationError(
            f"{str(e).rstrip('.')}. To read the package manifests instead, pass --buildless."
        ) from e
    return spec


def da_pipeline_kwargs(params: Namespace) -> Dict[str, Any]:
    """Keyword args to pass through to ``ToolboxWrapper.run_da_pipeline``."""
    return resolve_analyze_ecosystem(params).pipeline_kwargs(params)


def ecosystem_scope_label(params: Namespace) -> str:
    """User-facing label for the analyzed unit (target, module, …)."""
    return resolve_analyze_ecosystem(params).scope_label(params)


def ecosystem_first_party_strategy(params: Namespace) -> FirstPartyStrategy:
    return resolve_analyze_ecosystem(params).first_party
