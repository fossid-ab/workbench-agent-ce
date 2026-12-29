"""Reads the ``analyzer-result.json`` that Toolbox dependency analysis writes."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field, replace
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from workbench_agent.exceptions import WorkbenchAgentError

logger = logging.getLogger("workbench-agent")


#: Issue kind of a build tool that failed, so that its manifests were read instead.
BUILD_FAILED = "manager_resolution_failed"


@dataclass(frozen=True)
class ReportIssue:
    """One problem Toolbox recorded."""

    kind: str
    severity: str
    message: str
    source: str = ""


@dataclass(frozen=True)
class DependencyReport:
    """The parts of a Toolbox report that the agent uses."""

    #: purls of all packages.
    packages: Tuple[str, ...] = ()
    #: Package manager of each graph, with its direct packages per scope.
    graphs: Dict[str, Dict[str, int]] = field(default_factory=dict)
    #: Package managers whose manifests the Knowledge Base resolved although a
    #: build tool ran.
    kb_managers: FrozenSet[str] = frozenset()
    #: ``None`` when Toolbox was told not to report issues.
    issues: Optional[Tuple[ReportIssue, ...]] = None
    #: Paths of the manifests that were read.
    manifests: Tuple[str, ...] = ()

    def issues_of(self, *kinds: str) -> List[ReportIssue]:
        return [issue for issue in self.issues or () if issue.kind in kinds]


def load_dependency_report(path: str) -> DependencyReport:
    """
    Read a Toolbox report.

    Raises:
        WorkbenchAgentError: If the file is not a dependency analysis report.
    """
    try:
        with open(path, encoding="utf-8") as stream:
            result = json.load(stream)["analyzer"]["result"]
        packages = tuple(str(entry["package"]["purl"]) for entry in result.get("packages") or [])
        issues = _issues(result)
        report = DependencyReport(
            packages=packages,
            graphs=_scope_counts(result.get("dependency_graphs") or {}),
            kb_managers=_kb_managers(result.get("projects") or [], issues),
            issues=issues,
            manifests=tuple(
                str(project.get("definition_file_path") or "")
                for project in result.get("projects") or []
            ),
        )
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise WorkbenchAgentError(
            f"Could not read the Toolbox dependency analysis report {path}: {e}"
        ) from e
    for issue in report.issues or ():
        logger.debug("Toolbox DA %s %s: %s", issue.severity, issue.kind, issue.message)
    return report


def failed_build(issue: ReportIssue) -> str:
    """Label of the build tool that a ``BUILD_FAILED`` issue is about."""
    # "Gradle could not resolve the project, so its manifests were resolved against the KB"
    return issue.message.split(" ", 1)[0].rstrip(":")


def failure_cause(issue: ReportIssue) -> str:
    """
    Why a build tool failed.

    Toolbox puts its own summary first, about the manifests it read instead.
    """
    return issue.message.rpartition("pipeline: ")[2].strip()


def with_failed_build(report: DependencyReport, label: str, cause: str) -> DependencyReport:
    """
    ``report`` of a manifest scan that stands in for a failed build.

    Records the failure the way Toolbox does when it falls back itself.
    """
    issue = ReportIssue(BUILD_FAILED, "WARNING", f"{label} could not resolve: pipeline: {cause}")
    return replace(
        report,
        issues=(*(report.issues or ()), issue),
        kb_managers=frozenset(report.graphs),
    )


def _scope_counts(graphs: Dict[str, Any]) -> Dict[str, Dict[str, int]]:
    """Direct packages by scope. A scope name is ``<project id>:<scope>``."""
    counts: Dict[str, Dict[str, int]] = {}
    for manager, graph in graphs.items():
        scopes: Dict[str, int] = {}
        for name, roots in (graph.get("scopes") or {}).items():
            scope = name.rsplit(":", 1)[-1]
            scopes[scope] = scopes.get(scope, 0) + len(roots or [])
        counts[manager] = scopes
    return counts


def _kb_managers(
    projects: List[Dict[str, Any]], issues: Optional[Tuple[ReportIssue, ...]]
) -> FrozenSet[str]:
    """A project id is ``<manager>:<namespace>:<name>:<version>``."""
    sources = {i.source for i in issues or () if i.kind == "manager_resolution_unavailable"}
    managers = {
        str(project["id"]).split(":", 1)[0]
        for project in projects
        if project.get("definition_file_path") in sources
    }
    failed = {failed_build(i) for i in issues or () if i.kind == BUILD_FAILED}
    return frozenset(managers | failed)


def _issues(result: Dict[str, Any]) -> Optional[Tuple[ReportIssue, ...]]:
    raw = result.get("issues")
    if raw is None:
        return None
    if isinstance(raw, dict):
        raw = [issue for issues in raw.values() for issue in issues]
    return tuple(
        ReportIssue(
            kind=str(issue.get("kind") or "unknown"),
            severity=str(issue.get("severity") or "").upper(),
            message=str(issue.get("message") or ""),
            source=str(issue.get("source") or ""),
        )
        for issue in raw
    )
