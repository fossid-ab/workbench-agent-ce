"""Ecosystem registry for the ``analyze`` command.

Each build-tool ecosystem is a small plugin (:class:`AnalyzeEcosystem`).
The handler and CLI validators stay generic: add a module under
``ecosystems/`` and register it in ``ecosystems/__init__.py``. ``builds.py``
chooses among them.
"""

from __future__ import annotations

import logging
from argparse import ArgumentParser, Namespace, _ArgumentGroup
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, Optional, Tuple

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
    #: Which build tool runs when a project has several and no option of one is given.
    #: The lowest wins.
    detection_order: int = 100
    #: Detected only when no other ecosystem is.
    last_resort: bool = False
    #: Extra check for detection, given the project directory.
    applies: Optional[Callable[[str], bool]] = None
    #: Whether the options alone select this ecosystem, without ``-e``.
    selected_by_options: Optional[SelectFn] = None
    #: What to do when the project directory has no build of any kind yet.
    missing_build_hint: Optional[Callable[[str], Optional[str]]] = None
    #: Why ``--buildless`` cannot be used with this ecosystem.
    buildless_error: Optional[str] = None
    #: Whether the manifests can stand in for a failed build, as with ``--buildless``.
    buildless_fallback: bool = False
    check_report: Optional[CheckReportFn] = None
    #: Issue kinds that are coverage gaps although Toolbox reports a warning.
    gap_kinds: Tuple[str, ...] = ()
    #: Issue kinds that no longer apply once the manifests were read instead of the build.
    build_only_issues: Tuple[str, ...] = ()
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


def first_party_strategy(ecosystem: Optional[AnalyzeEcosystem]) -> FirstPartyStrategy:
    """Without a build tool, the whole project tree is scanned."""
    return ecosystem.first_party if ecosystem else FirstPartyStrategy.PATH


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
