# workbench_agent/services/gate_results/model.py

"""
The gate results model: what ``evaluate-gates`` found, independent of any SCM.

``GateResults`` is built once per run by ``services.gates.results`` and is
what annotators render. ``to_dict`` gives its JSON shape (``schema_version``
``"1"``), which ``--annotate json`` writes for annotators in later CI
jobs or other tools.

``gate-results.schema.json`` (JSON Schema, draft 2020-12) is the contract for
that shape and ``schema.md`` its field reference; ``load_schema`` reads it.
"""

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

SCHEMA_VERSION = "1"

#: The JSON Schema of ``GateResults.to_dict()`` for ``SCHEMA_VERSION``.
SCHEMA_FILE = Path(__file__).with_name("gate-results.schema.json")


def load_schema() -> Dict[str, Any]:
    """The gate results JSON Schema, for annotators and tests to validate against."""
    with SCHEMA_FILE.open(encoding="utf-8") as handle:
        schema: Dict[str, Any] = json.load(handle)
    return schema


# Finding kinds, in report order within the same blocking and risk.
KIND_PENDING = "pending_identification"
KIND_POLICY = "policy_warning"
KIND_VULNERABILITY = "vulnerability"
KIND_APPROVAL = "component_approval"
KIND_CHECK_ERROR = "check_error"
KINDS = (KIND_PENDING, KIND_POLICY, KIND_VULNERABILITY, KIND_APPROVAL, KIND_CHECK_ERROR)

# Risk levels, highest first.
RISKS = ("critical", "high", "medium", "low", "info")

# Gate read status.
STATUS_OK = "ok"
STATUS_FAILED = "failed"
STATUS_NOT_SUPPORTED = "not_supported"

# Gate names, as keys of ``GateResults.gates``.
GATE_PENDING = "pending_files"
GATE_POLICY = "policy_warnings"
GATE_VULNERABILITIES = "vulnerabilities"
GATE_APPROVALS = "component_approvals"
GATES = (GATE_PENDING, GATE_POLICY, GATE_VULNERABILITIES, GATE_APPROVALS)

#: What a KB scan and a dependency analysis put in a scan for the gates to check.
SOURCE_FILES = "files"
SOURCE_DEPENDENCIES = "dependencies"
#: What each gate covers.
GATE_SOURCES = {
    GATE_PENDING: (SOURCE_FILES,),
    GATE_POLICY: (SOURCE_FILES, SOURCE_DEPENDENCIES),
    GATE_VULNERABILITIES: (SOURCE_FILES, SOURCE_DEPENDENCIES),
    GATE_APPROVALS: (SOURCE_FILES, SOURCE_DEPENDENCIES),
}

#: What each gate is called where people read it.
GATE_LABELS = {
    GATE_PENDING: "Pending files",
    GATE_POLICY: "Policy warnings",
    GATE_VULNERABILITIES: "Vulnerabilities",
    GATE_APPROVALS: "Component approvals",
}


@dataclass
class Link:
    """A page in Workbench, with the action it is for."""

    url: str
    label: str = ""


@dataclass
class Location:
    """Where in the repository a finding is. Lines are 1-based."""

    path: str
    begin_line: int = 1
    end_line: Optional[int] = None


@dataclass
class Component:
    name: str
    version: str = ""


@dataclass
class License:
    """A license identifier and its upper-case Workbench category, empty when unknown."""

    identifier: str = ""
    category: str = ""


@dataclass
class TopMatch:
    """
    The best knowledge base match of a pending file, as Workbench ranks it.

    Licenses are SPDX identifiers or Workbench license names; categories are
    upper-case Workbench license categories such as ``STRONG_COPYLEFT``,
    ``WEAK_COPYLEFT`` or ``PERMISSIVE``. Empty strings mean unknown.
    """

    component: str = ""
    version: str = ""
    author: str = ""
    #: ``file`` (whole-file) or ``partial`` (snippet), as Workbench reports it.
    match_type: str = ""
    #: How much of the file matched, as Workbench reports it.
    hits: str = ""
    #: Path of the matched file inside the component.
    matched_file: str = ""
    #: Where the component comes from, e.g. its repository.
    source_url: str = ""
    file_license: str = ""
    file_license_category: str = ""
    component_license: str = ""
    component_license_category: str = ""


@dataclass
class Rule:
    """What a kind of finding means, for SCMs that list rules (SARIF, SonarQube)."""

    name: str
    #: Plain text.
    description: str
    help_url: str = ""


@dataclass
class FindingPart:
    """
    One dependency of a finding that groups several, at the manifest that brings it
    in. For tools that show a finding at a file, such as code scanning.
    """

    #: Stable across runs, like ``Finding.id``.
    id: str
    component: Component
    #: What was found, what to do, and both in markdown, as in ``Finding``.
    summary: str
    action: str
    message: str
    location: Location


@dataclass
class Finding:
    """One thing a gate found, located in the repository or at the whole scan."""

    #: Stable fingerprint from kind and subject only.
    id: str
    kind: str
    #: The gate it belongs to: one of ``GATES``.
    gate: str
    #: Key of ``GateResults.rules``: the kind, refined, e.g. ``vulnerability/critical``.
    rule_id: str
    #: From content: one of ``RISKS``.
    risk: str
    #: Whether it fails its gate under the options given. Always true: only those are reported.
    blocking: bool
    #: One line, plain text.
    title: str
    #: What was found: one sentence, plain text.
    summary: str
    #: What to do: one sentence, plain text.
    action: str
    #: Markdown: the summary and action, then what does not fit in them.
    message: str
    #: ``None`` when it applies to the whole scan.
    location: Optional[Location] = None
    component: Optional[Component] = None
    license: Optional[License] = None
    links: List[Link] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)
    #: The dependencies it groups whose manifest is known; the finding has them all.
    parts: List[FindingPart] = field(default_factory=list)


@dataclass(frozen=True)
class PolicyRule:
    """What a license policy rule is about: one license, or a category of them."""

    #: Such as ``GPL-2.0-only``; empty for a category rule.
    license: str = ""
    #: Such as ``STRONG_COPYLEFT``; empty for a license rule.
    category: str = ""


@dataclass
class GatePart:
    """A part of a gate that is annotated on its own: a source of policy warnings."""

    #: Stable across runs, like ``Finding.id``.
    id: str
    #: Its key in the gate's ``breakdown``.
    name: str
    #: One line, plain text.
    title: str
    #: What was found and what to do, as in ``GateEntry``.
    summary: str
    action: str
    links: List[Link] = field(default_factory=list)


@dataclass
class GateEntry:
    """How one gate went, from the gate's own reads, never from its findings."""

    #: ``ok``, ``failed`` (read error) or ``not_supported``.
    status: str
    #: Whether its ``--fail-on-*`` option was given.
    enabled: bool
    passed: bool
    count: int
    #: One plain-text sentence on what the gate found; empty when it found nothing.
    summary: str = ""
    #: The next step, one plain-text sentence; empty when there is nothing to do.
    action: str = ""
    #: The highest risk of what it found: one of ``RISKS``.
    risk: str = "info"
    #: What ``summary`` counts, by source, severity or status; only those present.
    breakdown: Dict[str, int] = field(default_factory=dict)
    #: Policy warnings gate only: its sources, when Workbench counts them apart.
    parts: List[GatePart] = field(default_factory=list)
    #: Where the gate's findings are handled in Workbench.
    links: List[Link] = field(default_factory=list)
    #: Pending files gate only: how many files had their top match looked up.
    top_matches_looked_up: Optional[int] = None
    #: Vulnerabilities gate only: how many CVEs VEX took out of ``count``.
    suppressed_by_vex: Optional[int] = None
    #: False when nothing that it covers was ever scanned; ``summary`` says so then.
    checked: bool = True
    #: One plain-text sentence when only part of what it covers was scanned.
    coverage: str = ""


@dataclass
class Target:
    name: str
    code: str
    id: Optional[int] = None
    #: Its page in Workbench; empty when unknown.
    url: str = ""


@dataclass
class GateResults:
    """Everything an annotator needs from one ``evaluate-gates`` run."""

    generator: Dict[str, str]
    generated_at: str
    workbench: Dict[str, str]
    project: Target
    scan: Target
    gates: Dict[str, GateEntry]
    overall_passed: bool
    #: What fails the job; empty without ``add_details``.
    findings: List[Finding] = field(default_factory=list)
    #: The rules the findings use, by ``Finding.rule_id``.
    rules: Dict[str, Rule] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> Dict[str, Any]:
        """The results as JSON-compatible data, ``schema_version`` first."""
        data = asdict(self)
        return {"schema_version": data.pop("schema_version"), **data}
