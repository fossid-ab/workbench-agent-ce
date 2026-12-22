# workbench_agent/services/gate_results/lookups.py

"""
The only Workbench calls made for the gate results beyond the gates' own reads:
each pending file's top KB match, and the files and dependencies with policy
warnings. The handler makes them in ``detailed`` mode, for gates that fail the job,
and hands the results to the builder.

Workbench has no call that returns each pending file's best match for a whole
scan, so up to ``TOP_MATCH_LIMIT`` files are looked up one by one, in parallel.
A failed lookup leaves that file without a match: it is counted, never raised.
"""

import logging
import os
import threading
from dataclasses import dataclass, field
from queue import Empty, SimpleQueue
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Optional,
    Tuple,
    TypeVar,
)

from workbench_agent.api.exceptions import ApiError, NetworkError
from workbench_agent.services.gate_results import snippets
from workbench_agent.services.gate_results.model import PolicyRule, TopMatch
from workbench_agent.services.gate_results.paths import repository_path

if TYPE_CHECKING:
    from workbench_agent.api import WorkbenchClient

logger = logging.getLogger("workbench-agent")

T = TypeVar("T")

#: Pending files whose top KB match is looked up; the rest are reported without one.
TOP_MATCH_LIMIT = 100
#: Files with policy warnings whose licenses are looked up; the rest name only the rule.
POLICY_LICENSE_LIMIT = 100
#: Lookups in flight at once. Below the requests session's pool of 10 per host.
LOOKUP_WORKERS = 8


def row_text(row: Dict[str, Any], *keys: str) -> str:
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return str(value).strip()
    return ""


def parse_top_match(match: Dict[str, Any]) -> TopMatch:
    """A ``TopMatch`` from one ``identification.get_matches`` row."""
    return TopMatch(
        component=row_text(match, "artifact"),
        version=row_text(match, "version"),
        author=row_text(match, "author"),
        match_type=row_text(match, "match_type"),
        hits=row_text(match, "hits"),
        matched_file=row_text(match, "file"),
        source_url=row_text(match, "url"),
        file_license=row_text(match, "file_license"),
        file_license_category=row_text(match, "file_license_category").upper(),
        component_license=row_text(match, "artifact_license"),
        component_license_category=row_text(match, "artifact_license_category").upper(),
    )


@dataclass
class MatchLookup:
    """A pending file's top match and, for a snippet, where it lies in the file."""

    top_match: TopMatch
    #: Inclusive line ranges of a partial match, merged and sorted; empty otherwise.
    ranges: List[snippets.LineRange] = field(default_factory=list)
    #: Partial matches only: ``highlighting``, ``matched_lines`` or ``unavailable``.
    line_source: str = ""


@dataclass
class TopMatches:
    """What the lookups of one run returned."""

    #: By Workbench path; files without a match, or whose lookup failed, are left out.
    by_path: Dict[str, MatchLookup] = field(default_factory=dict)
    looked_up: int = 0
    failed: int = 0


def _first_match(results: Any) -> Tuple[str, Optional[Dict[str, Any]]]:
    """The first (best) match row and its id, which is its ``client_result_id``."""
    items = results.items() if isinstance(results, dict) else enumerate(results or [])
    for key, row in items:
        if isinstance(row, dict):
            return str(row.get("id") or key), row
    return "", None


def _snippet_ranges(
    client: "WorkbenchClient",
    scan_code: str,
    path: str,
    match_id: str,
    row: Dict[str, Any],
    source_root: str,
) -> Tuple[List[snippets.LineRange], str]:
    local_path = repository_path(path, source_root)
    ranges = snippets.ranges_from_highlighting(row, source_root, local_path)
    if ranges:
        return ranges, snippets.SOURCE_HIGHLIGHTING
    if match_id:
        try:
            matched = client.identification.get_matched_content(scan_code, path, match_id)
            ranges = snippets.ranges_from_matched_lines(matched)
        except (ApiError, NetworkError) as e:
            logger.debug("Error fetching matched lines for '%s' in '%s': %s", path, scan_code, e)
        if ranges:
            return ranges, snippets.SOURCE_MATCHED_LINES
    return [], snippets.SOURCE_UNAVAILABLE


def _in_threads(
    lookup: Callable[[str], Optional[T]], paths: List[str]
) -> Iterator[Tuple[str, Optional[T], Optional[Exception]]]:
    """
    Run ``lookup`` for each path, ``LOOKUP_WORKERS`` at a time, and yield
    ``(path, result, error)`` as they finish.

    Daemon threads, not ``ThreadPoolExecutor``: the executor waits for requests
    in flight, so a slow Workbench would keep an interrupted agent running.
    """
    todo: "SimpleQueue[str]" = SimpleQueue()
    done: "SimpleQueue[Tuple[str, Optional[T], Optional[Exception]]]" = SimpleQueue()
    stopped = threading.Event()
    for path in paths:
        todo.put(path)

    def work() -> None:
        while not stopped.is_set():
            try:
                path = todo.get_nowait()
            except Empty:
                return
            try:
                done.put((path, lookup(path), None))
            except Exception as e:  # handed to the caller, which decides
                done.put((path, None, e))

    for _ in range(min(LOOKUP_WORKERS, len(paths))):
        threading.Thread(target=work, daemon=True).start()
    try:
        for _ in paths:
            yield done.get()
    finally:
        stopped.set()


def look_up_top_matches(
    client: "WorkbenchClient",
    scan_code: str,
    paths: Iterable[str],
    source_root: Optional[str] = None,
) -> TopMatches:
    """
    Each file's best KB match, which Workbench lists first, and for a partial
    match the lines it covers in the file (see ``snippets``).

    Workbench has no call that returns these for a whole scan, so each file is
    looked up on its own, ``LOOKUP_WORKERS`` at a time, for the first
    ``TOP_MATCH_LIMIT`` paths.
    """
    root = source_root or os.getcwd()

    def lookup(path: str) -> Optional[MatchLookup]:
        match_id, row = _first_match(client.identification.get_matches(scan_code, path))
        if row is None:
            return None
        top = parse_top_match(row)
        if top.match_type != "partial":
            return MatchLookup(top)
        ranges, source = _snippet_ranges(client, scan_code, path, match_id, row, root)
        return MatchLookup(top, ranges, source)

    selected = sorted({p for p in paths if p})[:TOP_MATCH_LIMIT]
    matches = TopMatches(looked_up=len(selected))
    if not selected:
        return matches
    for path, found, error in _in_threads(lookup, selected):
        if isinstance(error, (ApiError, NetworkError)):
            matches.failed += 1
            logger.debug("Error fetching KB matches for '%s' in '%s': %s", path, scan_code, error)
        elif error is not None:
            raise error
        elif found:
            matches.by_path[path] = found
    return matches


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

    for path, names, error in _in_threads(lookup, list(by_path)):
        if isinstance(error, (ApiError, NetworkError)):
            logger.debug("Error fetching licenses of '%s' in '%s': %s", path, scan_code, error)
        elif error is not None:
            raise error
        else:
            by_path[path].licenses = names or []


def _policy_dependencies(
    client: "WorkbenchClient", scan_code: str, count: int
) -> List[PolicyDependency]:
    """
    Workbench has no call for these, so each dependency's license is matched
    against the rules, the way Workbench counts them.
    """
    info = client.policy.get_scan_dependency_policy_warnings_info(scan_code)
    rule_rows = _policy_rules(info)
    found: Dict[Any, PolicyDependency] = {}
    for row in client.dependencies.list_dependencies(scan_code):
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
    lists.dependencies = attempt("dependencies", _policy_dependencies)
    return lists


__all__ = [
    "TOP_MATCH_LIMIT",
    "MatchLookup",
    "PolicyDependency",
    "PolicyFile",
    "PolicyLists",
    "TopMatches",
    "look_up_policy_lists",
    "look_up_top_matches",
    "parse_top_match",
    "row_text",
]
