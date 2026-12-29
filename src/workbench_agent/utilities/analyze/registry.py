"""Ecosystem registry for the ``analyze`` command.

Each build-tool ecosystem is a small plugin (:class:`AnalyzeEcosystem`).
The handler and CLI validators stay generic: add a module under
``ecosystems/`` and register it in ``ecosystems/__init__.py``.
"""

from __future__ import annotations

import logging
import os
from argparse import ArgumentParser, Namespace, _ArgumentGroup
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Tuple

from workbench_agent.exceptions import ValidationError
from workbench_agent.utilities.analyze.first_party import FirstPartyStrategy

if TYPE_CHECKING:
    from workbench_agent.utilities.analyze.report import DependencyReport

logger = logging.getLogger("workbench-agent")

NormalizeFn = Callable[[Namespace], None]
PrepareFn = Callable[[Namespace], None]
AddArgumentsFn = Callable[[_ArgumentGroup], None]
SelectFn = Callable[[Namespace], bool]
#: Returns why a report must not be imported, or ``None``.
CheckReportFn = Callable[["DependencyReport"], Optional[str]]


@dataclass(frozen=True)
class AnalyzeEcosystem:
    """How ``analyze`` validates and talks to Toolbox for one ecosystem."""

    name: str
    #: Project-root filenames that identify this ecosystem. Used when ``-e`` is omitted.
    manifests: Tuple[str, ...] = ()
    #: Manifests that the build tool reads itself, in any folder of its build.
    reads_manifests: Tuple[str, ...] = ()
    first_party: FirstPartyStrategy = FirstPartyStrategy.SIDECAR
    # (namespace attr, CLI flag, optional example value)
    required_flags: Tuple[Tuple[str, str, Optional[str]], ...] = ()
    #: Namespace attrs forwarded to ``run_da_pipeline`` when set.
    pipeline_attrs: Tuple[str, ...] = ()
    scope_attr: Optional[str] = None
    normalize: Optional[NormalizeFn] = None
    prepare: Optional[PrepareFn] = None
    add_arguments: Optional[AddArgumentsFn] = None
    config_display_keys: Tuple[str, ...] = field(default_factory=tuple)
    #: Name shown to the user.
    label: str = ""
    #: (namespace attr, CLI flag) of options that need this build tool.
    build_flags: Tuple[Tuple[str, str], ...] = ()
    #: Runs with ``--resolver manager`` when Toolbox has it. Otherwise ``--pipeline``.
    resolver_mode: bool = False
    #: Lowest Toolbox version, when later than the agent's own minimum.
    minimum_toolbox: Optional[str] = None
    #: Detected only when no other ecosystem is.
    last_resort: bool = False
    #: Extra check for detection, given the project directory.
    applies: Optional[Callable[[str], bool]] = None
    #: Whether the options alone select this ecosystem, without ``-e``.
    selected_by_options: Optional[SelectFn] = None
    #: Why ``--buildless`` cannot be used with this ecosystem.
    buildless_error: Optional[str] = None
    #: Whether the manifests can stand in for a failed build, as with ``--buildless``.
    buildless_fallback: bool = False
    check_report: Optional[CheckReportFn] = None
    #: Issue kinds that are coverage gaps although Toolbox reports a warning.
    gap_kinds: Tuple[str, ...] = ()
    #: Printed before the source scan, e.g. when options limit only the dependencies.
    source_scan_note: Optional[Callable[[Namespace], Optional[str]]] = None
    #: Added to the message when the build tool fails.
    failure_hint: str = ""

    def validate(self, params: Namespace) -> None:
        if self.normalize is not None:
            self.normalize(params)
        for attr, flag, example in self.required_flags:
            value = getattr(params, attr, None)
            if not value or not str(value).strip():
                message = f"analyze with -e {self.name} requires {flag}"
                if example:
                    message += f" (e.g. {flag} {example!r})"
                raise ValidationError(message)
        if self.prepare is not None:
            self.prepare(params)

    def pipeline_kwargs(self, params: Namespace) -> Dict[str, Any]:
        kwargs: Dict[str, Any] = {"ecosystem": self.name}
        for attr in self.pipeline_attrs:
            value = getattr(params, attr, None)
            if isinstance(value, bool):
                if value:
                    kwargs[attr] = value
            elif value is not None and value != "":
                kwargs[attr] = value
        return kwargs

    def scope_label(self, params: Namespace) -> str:
        if self.scope_attr:
            value = getattr(params, self.scope_attr, None)
            if value:
                return str(value)
        return self.name


ECOSYSTEMS: Dict[str, AnalyzeEcosystem] = {}


def register_ecosystem(spec: AnalyzeEcosystem) -> AnalyzeEcosystem:
    """Register an ecosystem plugin. Returns ``spec`` for decorator-style use."""
    ECOSYSTEMS[spec.name] = spec
    return spec


def supported_ecosystems() -> Tuple[str, ...]:
    return tuple(sorted(ECOSYSTEMS))


def all_config_display_keys() -> frozenset[str]:
    keys = {
        "ecosystem",
        "da_timeout",
        "blind_scan",
        "fossid_conf_path",
        "exclude",
        "buildless",
        "buildless_fallback",
        "import_search",
    }
    for spec in ECOSYSTEMS.values():
        keys.update(spec.config_display_keys)
        keys.update(spec.pipeline_attrs)
    return frozenset(keys)


def register_ecosystem_cli_arguments(parser: ArgumentParser) -> None:
    """Add per-ecosystem argument groups to the analyze parser."""
    for name in supported_ecosystems():
        spec = ECOSYSTEMS[name]
        if spec.add_arguments is None:
            continue
        group = parser.add_argument_group(f"{name} options")
        spec.add_arguments(group)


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
        raise ValidationError(f"analyze currently supports {supported} (got {name!r})")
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
            key=lambda name: (not _options_of(name, params), _DETECTION_ORDER.index(name)),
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


#: Which build tool runs when a project has several and no option of one is given.
#: Bazel comes after those that run without options, because it needs a target.
_DETECTION_ORDER = ("maven", "gradle", "bazel", "make")


UNCONFIGURED_HINT = (
    "This project has a configure script but no Makefile: run ./configure first to analyze it "
    "with make."
)


def _is_unconfigured(project_dir: str) -> bool:
    return any(
        os.path.isfile(os.path.join(project_dir, name))
        for name in ("configure", "configure.ac", "configure.in")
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
    print(f"No Maven, Gradle, Bazel or make build found in {project_dir}.")
    if _is_unconfigured(project_dir):
        print(UNCONFIGURED_HINT)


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
    names = getattr(params, "_other_build_tools", [])
    return [ECOSYSTEMS[name] for name in names if ECOSYSTEMS[name].resolver_mode]


def validate_analyze_ecosystem(params: Namespace) -> AnalyzeEcosystem:
    """Validate ecosystem-specific analyze flags. Mutates params if needed."""
    spec = resolve_analyze_ecosystem(params)
    selected = _selected_by_options(params)
    if selected and selected != spec.name:
        flag = ECOSYSTEMS[selected].build_flags[0][1]
        raise ValidationError(f"{flag} cannot be used with -e {spec.name}")
    spec.validate(params)
    for other in other_builds(params):
        other.validate(params)
    return spec


def da_pipeline_kwargs(params: Namespace) -> Dict[str, Any]:
    """Keyword args to pass through to ``ToolboxWrapper.run_da_pipeline``."""
    return resolve_analyze_ecosystem(params).pipeline_kwargs(params)


def ecosystem_scope_label(params: Namespace) -> str:
    """User-facing label for the analyzed unit (target, module, …)."""
    return resolve_analyze_ecosystem(params).scope_label(params)


def ecosystem_first_party_strategy(params: Namespace) -> FirstPartyStrategy:
    return resolve_analyze_ecosystem(params).first_party
