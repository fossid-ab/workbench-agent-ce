# workbench_agent/services/gates/policy.py

"""
The policy warnings gate: one finding per identified file, and one for the dependencies.
"""

import logging
from dataclasses import dataclass, field
from functools import partial
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Sequence, Tuple, TypeVar

from workbench_agent.api.exceptions import ApiError, NetworkError
from workbench_agent.services.gate_results import rules
from workbench_agent.services.gate_results.model import (
    GATE_POLICY,
    KIND_POLICY,
    STATUS_OK,
    Finding,
    FindingPart,
    GatePart,
    Link,
    Location,
    PolicyRule,
)
from workbench_agent.services.gates.base import (
    READ_ERRORS,
    GateOptions,
    GateRead,
    GateRun,
    failed_read,
    in_threads,
    row_text,
)
from workbench_agent.services.gates.common import (
    GateSummary,
    and_list,
    bullets,
    component_label,
    dependency_part,
    file_link,
    message,
    page_links,
    plural,
    review_action,
    short_list,
    workbench_link,
)
from workbench_agent.services.gates.manifests import Manifests
from workbench_agent.services.gates.paths import repository_path

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")

T = TypeVar("T")

#: Files with policy warnings whose licenses are looked up; the rest name only the rule.
POLICY_LICENSE_LIMIT = 100


def _policy_count(policy_data: Any) -> int:
    """
    The policy warning count in the API response, nested in ``data`` or not.

    Raises ``ApiError`` when there is none: taking that for zero would pass the gate.
    """
    data = policy_data
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        data = data["data"]
    if isinstance(data, dict):
        total = data.get("policy_warnings_total", data.get("total"))
        try:
            return int(total)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            pass
    raise ApiError("Workbench did not return a policy warning count")


def _policy_sources(policy_data: Any) -> Optional[Dict[str, int]]:
    """Warnings in identified files and in dependencies, when the counter has both."""
    if isinstance(policy_data, dict) and isinstance(policy_data.get("data"), dict):
        policy_data = policy_data["data"]
    if not isinstance(policy_data, dict):
        return None
    keys = {"files": "identified_files_with_warnings", "dependencies": "dependencies_with_warnings"}
    if not all(key in policy_data for key in keys.values()):
        return None
    try:
        return {source: int(policy_data[key] or 0) for source, key in keys.items()}
    except (TypeError, ValueError):
        return None


def read(run: GateRun) -> GateRead:
    """How many policy warnings the scan has; any fail the gate with ``--fail-on-policy``."""
    enabled = run.options.fail_on_policy
    try:
        counter = run.client.policy.get_policy_warnings(run.scan_code)
        count = _policy_count(counter)
    except READ_ERRORS as e:
        return failed_read("for policy warnings", e, enabled)
    return GateRead(
        status=STATUS_OK,
        enabled=enabled,
        passed=not (enabled and count),
        count=count,
        by_source=(_policy_sources(counter) or {}) if count else {},
    )


def look_up(run: GateRun, read: GateRead) -> Optional["PolicyLists"]:
    """The files and dependencies with policy warnings, when they fail the job."""
    if read.status != STATUS_OK or read.passed or not read.by_source:
        return None
    lists = look_up_policy_lists(run.client, run.scan_code, read.by_source)
    for source, problem in lists.problems.items():
        print(
            f"⚠️ Warning: The {source} with policy warnings could not be listed ({problem}); "
            "only how many there are is reported."
        )
    return lists


@dataclass
class PolicyFile:
    """An identified file with a policy warning, and the rules it triggers."""

    #: Workbench's path.
    path: str
    rules: List[PolicyRule] = field(default_factory=list)
    #: The licenses that trigger them, its own or its component's; empty unless
    #: there is one for every rule.
    licenses: List[str] = field(default_factory=list)


@dataclass
class PolicyDependency:
    """A dependency with a policy warning, and the rules it triggers."""

    name: str
    version: str
    #: Its license in Workbench; empty when unknown.
    license: str = ""
    rules: List[PolicyRule] = field(default_factory=list)


@dataclass
class PolicyLists:
    """What has policy warnings. A source that could not be listed is ``None``."""

    files: Optional[List[PolicyFile]] = None
    dependencies: Optional[List[PolicyDependency]] = None
    #: Every dependency row of the scan, to tell where they are declared.
    dependency_rows: List[Dict[str, Any]] = field(default_factory=list)
    #: Why a source (``files`` or ``dependencies``) could not be listed.
    problems: Dict[str, str] = field(default_factory=dict)


#: A row of a ``policy_warnings_list``, with what its rule is about.
RuleRow = Tuple[Dict[str, Any], PolicyRule]


def _policy_rules(info: Dict[str, Any]) -> List[RuleRow]:
    """The rows of a ``policy_warnings_list``, each with what its rule is about."""
    found = []
    for row in info.get("policy_warnings_list") or []:
        if row.get("type") == "license":
            license_info = row.get("license_info") or {}
            name = row_text(license_info, "rule_lic_identifier") or row_text(row, "license_id")
            found.append((row, PolicyRule(license=name)))
        else:
            found.append((row, PolicyRule(category=row_text(row, "license_category").upper())))
    return found


def _policy_files(client: "WorkbenchClient", scan_code: str, count: int) -> List[PolicyFile]:
    info = client.policy.get_scan_identification_policy_warnings_info(scan_code)
    rule_rows = _policy_rules(info)
    files: Dict[str, PolicyFile] = {}
    counted = set()
    for row, rule in rule_rows:
        for item in client.policy.get_files_under_policy_rule(scan_code, row["id"]):
            path = row_text(item, "local_path")
            counted.add(item.get("identification_id") or path)
            found = files.setdefault(path, PolicyFile(path)).rules
            if rule not in found:
                found.append(rule)
    _check_count(len(counted), count)
    listed = [files[path] for path in sorted(files)]
    _name_licenses(client, scan_code, listed[:POLICY_LICENSE_LIMIT], rule_rows)
    return listed


def _triggers(license_: Dict[str, Any], row: Dict[str, Any], rule: PolicyRule) -> bool:
    """Whether a license row triggers a rule, the way Workbench matches them."""
    if rule.category:
        return row_text(license_, "license_category").upper() == rule.category
    license_id = row_text(license_, "license_id")
    return bool(license_id) and license_id == row_text(row, "license_id")


def _known(identifier: str) -> str:
    """A license identifier, or nothing for Workbench's ``N/A``."""
    return "" if identifier.upper() == "N/A" else identifier


def _identified_licenses(identification: Any) -> List[Dict[str, Any]]:
    """A file's own license rows, then those of the components it was identified as."""
    found: List[Dict[str, Any]] = []
    if isinstance(identification, dict):
        record = identification.get("component_identification")
        components = record.get("components") if isinstance(record, dict) else None
        for rows in (identification.get("licenses"), components):
            values = rows.values() if isinstance(rows, dict) else rows or []
            found += [row for row in values if isinstance(row, dict)]
    return found


def _name_licenses(
    client: "WorkbenchClient", scan_code: str, files: List[PolicyFile], rule_rows: List[RuleRow]
) -> None:
    """
    Fill in which licenses trigger each file's rules. Workbench does not list
    them with the files, so each file is looked up on its own. Nothing depends on
    them: a file whose license is not found still has its rules.
    """
    by_path = {file.path: file for file in files}

    def lookup(path: str) -> List[str]:
        rows = _identified_licenses(client.identification.get_identification(scan_code, path))
        names: List[str] = []
        for row, rule in rule_rows:
            if rule not in by_path[path].rules:
                continue
            triggering = [
                _known(row_text(r, "license_spdx_identifier", "license_identifier"))
                for r in rows
                if _triggers(r, row, rule)
            ]
            if not any(triggering):
                return []
            names += filter(None, triggering)
        return list(dict.fromkeys(names))

    for path, names, error in in_threads(lookup, list(by_path)):
        if isinstance(error, (ApiError, NetworkError)):
            logger.debug("Error fetching licenses of '%s' in '%s': %s", path, scan_code, error)
        elif error is not None:
            raise error
        else:
            by_path[path].licenses = names or []


def _policy_dependencies(
    client: "WorkbenchClient", scan_code: str, count: int, all_rows: List[Dict[str, Any]]
) -> List[PolicyDependency]:
    """
    Workbench has no call for these, so each dependency's license is matched
    against the rules, the way Workbench counts them. ``all_rows`` gets every row.
    """
    info = client.policy.get_scan_dependency_policy_warnings_info(scan_code)
    rule_rows = _policy_rules(info)
    found: Dict[Any, PolicyDependency] = {}
    all_rows += client.dependencies.list_dependencies(scan_code)
    for row in all_rows:
        triggered_rules = [rule for rule_row, rule in rule_rows if _triggers(row, rule_row, rule)]
        if triggered_rules:
            name, version = row_text(row, "name"), row_text(row, "version")
            found[row.get("component_id") or (name, version)] = PolicyDependency(
                name=name,
                version=version,
                license=_known(row_text(row, "license_identifier")),
                rules=triggered_rules,
            )
    _check_count(len(found), count)
    return sorted(found.values(), key=lambda d: (d.name.lower(), d.version))


class _CountMismatch(Exception):
    """A list does not have as many entries as Workbench counts."""


def _check_count(listed: int, counted: int) -> None:
    if listed != counted:
        raise _CountMismatch(f"found {listed:,}, but Workbench counts {counted:,}")


def look_up_policy_lists(
    client: "WorkbenchClient", scan_code: str, by_source: Dict[str, int]
) -> PolicyLists:
    """
    The identified files and the dependencies with policy warnings, with the rules
    they trigger. ``by_source`` is how many the gate counted of each: a list that
    does not add up, or cannot be read, is left out with the reason in ``problems``.
    """
    lists = PolicyLists()

    def attempt(
        source: str, look_up: Callable[["WorkbenchClient", str, int], List[T]]
    ) -> Optional[List[T]]:
        count = by_source.get(source, 0)
        if count <= 0:
            return None
        try:
            return look_up(client, scan_code, count)
        except (ApiError, NetworkError, _CountMismatch) as e:
            lists.problems[source] = str(e)
            logger.debug("Could not list %s with policy warnings: %s", source, e)
            return None

    lists.files = attempt("files", _policy_files)
    lists.dependencies = attempt(
        "dependencies", partial(_policy_dependencies, all_rows=lists.dependency_rows)
    )
    return lists


#: Policy findings by source: rule id, and the Workbench tab where they are
#: reviewed, with its label.
POLICY_SOURCES = {
    "files": (
        rules.POLICY_FILES_RULE,
        "identified",
        "Review policy warnings in identified files",
    ),
    "dependencies": (
        "policy-warning/dependencies",
        "dependencies",
        "Review policy warnings in dependencies",
    ),
}


def _source_links(read: GateRead, workbench_links: Any) -> Dict[str, Link]:
    """The Identified or Dependencies tab, by source, for the sources with warnings."""
    links = {}
    for source, (_, name, label) in POLICY_SOURCES.items():
        link = workbench_link(workbench_links, name) if read.by_source.get(source) else None
        if link:
            links[source] = Link(url=link.url, label=label)
    return links


def _all_links(read: GateRead, workbench_links: Any) -> List[Link]:
    """The tabs of the sources with warnings; the license review when Workbench gives none."""
    links = list(_source_links(read, workbench_links).values())
    return links or page_links(workbench_links, "policy")


def _scan_total(read: GateRead) -> str:
    return f"This scan has {plural(read.count, 'policy warning', 'policy warnings')}."


def _category(rule: PolicyRule) -> str:
    """``Strong Copyleft``."""
    return rule.category.replace("_", " ").title()


def _rule_labels(policy_rules: List[PolicyRule]) -> str:
    """``GPL-2.0-only and strong copyleft licenses``: what the rules are about."""
    return and_list([r.license or f"{_category(r).lower()} licenses" for r in policy_rules])


def _rules_triggered(policy_rules: List[PolicyRule]) -> str:
    """
    ``the Strong Copyleft policy rule``. A rule about one license is only counted:
    the text already names that license.
    """
    many = len(policy_rules) > 1
    if all(rule.category for rule in policy_rules):
        names = and_list([_category(rule) for rule in policy_rules])
        return f"the {names} policy rule{'s' if many else ''}"
    return f"{len(policy_rules)} policy rules" if many else "a policy rule"


def _carries(subject: str, licenses: List[str], policy_rules: List[PolicyRule]) -> str:
    """``This file carries the MIT license, which triggers a policy rule.``"""
    many = len(licenses) > 1
    return (
        f"{subject} carries the {and_list(licenses)} license{'s' if many else ''}, "
        f"which trigger{'' if many else 's'} {_rules_triggered(policy_rules)}."
    )


def _finding(
    source: str,
    summary: str,
    n: int,
    links: List[Link],
    details: Dict[str, Any],
    extra: Sequence[str] = (),
    **fields: Any,
) -> Finding:
    """A policy finding about ``n`` things; ``fields`` replace what it has by default."""
    rule_id = POLICY_SOURCES[source][0] if source in POLICY_SOURCES else "policy-warning"
    action = review_action(n)
    values: Dict[str, Any] = {
        "id": rules.fingerprint(KIND_POLICY, source),
        "title": rules.rule(rule_id).name,
        **fields,
    }
    return Finding(
        kind=KIND_POLICY,
        gate=GATE_POLICY,
        rule_id=rule_id,
        risk=rules.POLICY_RISK,
        blocking=True,
        summary=summary,
        action=action,
        message=message(summary, action, links, extra),
        links=links,
        details=details,
        **values,
    )


def _file_finding(
    file: PolicyFile,
    identified: Optional[Link],
    workbench_links: Any,
    source_root: Optional[str],
) -> Finding:
    path = repository_path(file.path, source_root)
    link = file_link(workbench_links, file.path)
    pending = workbench_link(workbench_links, "pending")
    if link and pending and link.url == pending.url:
        link = identified  # no page per file, and this one is not pending
    elif link:
        link = Link(url=link.url, label="Review this file in Workbench")
    details: Dict[str, Any] = {"source": "files", "rules": file.rules, "licenses": file.licenses}
    if path != file.path:
        details["workbench_path"] = file.path
    if file.licenses:
        summary = _carries("This file", file.licenses, file.rules)
    else:
        warnings = "a policy warning" if len(file.rules) == 1 else "policy warnings"
        summary = f"This file has {warnings} for {_rule_labels(file.rules)}."
    return _finding(
        "files",
        summary,
        1,
        [link] if link else [],
        details,
        id=rules.fingerprint(KIND_POLICY, "file", path),
        title=f"Policy warning: {path}",
        location=Location(path=path),
    )


def _dependency_label(dependency: PolicyDependency) -> str:
    """``readline 8.2 (GPL-3.0-only)``."""
    license_ = f" ({dependency.license})" if dependency.license else ""
    return component_label(dependency.name, dependency.version) + license_


def _dependency_part(
    dependency: PolicyDependency, manifests: Manifests, links: List[Link]
) -> List[FindingPart]:
    name, version = dependency.name, dependency.version
    label = component_label(name, version)
    if dependency.license:
        summary = _carries(label, [dependency.license], dependency.rules)
    else:
        summary = f"{label} triggers {_rules_triggered(dependency.rules)}."
    declaration = manifests.declaration(name, version)
    return dependency_part(KIND_POLICY, name, version, (summary, ()), declaration, links)


def _dependencies_finding(
    dependencies: List[PolicyDependency], manifests: Manifests, links: List[Link]
) -> Finding:
    """One finding for them all, with a part for each whose manifest is known."""
    n = len(dependencies)
    labels = [_dependency_label(d) for d in dependencies]
    first = dependencies[0]
    if n == 1 and first.license:
        name = component_label(first.name, first.version)
        summary = _carries(name, [first.license], first.rules)
    else:
        verb = plural(n, "dependency triggers", "dependencies trigger")
        summary = f"{verb} policy rules: {short_list(labels)}."
    return _finding(
        "dependencies",
        summary,
        n,
        links,
        {"source": "dependencies", "count": n, "dependencies": dependencies},
        bullets(
            [f"{label}: {_rules_triggered(d.rules)}" for label, d in zip(labels, dependencies)]
        ),
        id=rules.fingerprint(
            KIND_POLICY, "dependencies", *sorted(f"{d.name}@{d.version}" for d in dependencies)
        ),
        parts=[part for d in dependencies for part in _dependency_part(d, manifests, links)],
    )


def build_findings(
    read: GateRead,
    details: Optional[PolicyLists],
    options: GateOptions,
    workbench_links: Any,
    source_root: Optional[str] = None,
) -> List[Finding]:
    """
    One finding per identified file with a policy warning, at that file, and one
    for all dependencies, each with the rules they trigger.

    A source that ``lists`` does not have is one finding with its count, as is
    the total when Workbench does not count the sources apart.
    """
    if not options.fail_on_policy or read.count <= 0:
        return []
    lists = details or PolicyLists()
    links = _source_links(read, workbench_links)
    counts = {s: n for s, n in read.by_source.items() if n > 0 and s in POLICY_SOURCES}
    if not counts:
        total_links = _all_links(read, workbench_links)
        about = {"source": "all", "count": read.count}
        return [_finding("all", _scan_total(read), read.count, total_links, about)]
    findings = []
    for source, count in counts.items():
        source_links = [links[source]] if source in links else []
        if source == "files" and lists.files:
            findings += [
                _file_finding(file, links.get(source), workbench_links, source_root)
                for file in lists.files
            ]
        elif source == "dependencies" and lists.dependencies:
            manifests = Manifests(lists.dependency_rows, source_root)
            findings.append(_dependencies_finding(lists.dependencies, manifests, source_links))
        else:
            summary = _have_warnings({source: count})
            about = {"source": source, "count": count}
            findings.append(_finding(source, summary, count, source_links, about))
    return findings


def summarize(read: GateRead, workbench_links: Any) -> GateSummary:
    """
    ``6 files and 27 dependencies have policy warnings.``, with a part for each
    of the two; without Workbench's split, the total.
    """
    links = _all_links(read, workbench_links)
    if read.count <= 0:
        return GateSummary(links=links)
    counts = {s: read.by_source[s] for s in POLICY_SOURCES if read.by_source.get(s, 0) > 0}
    if not counts:
        return GateSummary(
            summary=_scan_total(read),
            action=review_action(read.count),
            risk=rules.POLICY_RISK,
            links=links,
        )
    source_links = _source_links(read, workbench_links)
    return GateSummary(
        summary=_have_warnings(counts),
        action=review_action(sum(counts.values())),
        risk=rules.POLICY_RISK,
        breakdown=counts,
        links=links,
        parts=[
            GatePart(
                id=rules.fingerprint(KIND_POLICY, source),
                name=source,
                title=rules.rule(POLICY_SOURCES[source][0]).name,
                summary=_have_warnings({source: n}),
                action=review_action(n),
                links=[source_links[source]] if source in source_links else [],
            )
            for source, n in counts.items()
        ],
    )


def _have_warnings(counts: Dict[str, int]) -> str:
    """``6 files and 27 dependencies have policy warnings.``"""
    nouns = {"files": ("file", "files"), "dependencies": ("dependency", "dependencies")}
    parts = [plural(n, *nouns[source]) for source, n in counts.items()]
    verb = "has" if sum(counts.values()) == 1 else "have"
    return f"{' and '.join(parts)} {verb} policy warnings."
