"""The gate results JSON Schema: valid itself, and matched by everything the builder writes."""

import copy
import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from workbench_agent.services.gate_results import SCHEMA_FILE, SCHEMA_VERSION, load_schema
from workbench_agent.services.gate_results.model import (
    GATE_APPROVALS,
    GATE_PENDING,
    GATE_POLICY,
    GATE_VULNERABILITIES,
    KINDS,
    RISKS,
    PolicyRule,
    Target,
)
from workbench_agent.services.gates import (
    GateOptions,
    GateRead,
    PolicyDependency,
    PolicyFile,
    PolicyLists,
    look_up_top_matches,
)

from ..helpers import build_gate_results

jsonschema = pytest.importorskip("jsonschema")

SNIPPET = b"int a;\nint b;\nint c;\nint d;\n"
SNIPPET_MATCH = {
    "9": {
        "id": "9",
        "artifact": "zlib",
        "version": "1.3",
        "match_type": "partial",
        "file_license": "Zlib",
        "file_license_category": "PERMISSIVE",
        "highlighting": json.dumps(
            {"local_highlight": {"blocks": [{"byte_range": {"begin": 7, "end": 20}}]}}
        ),
    }
}
GPL_MATCH = {
    "7": {
        "artifact": "op6",
        "version": "1.0",
        "match_type": "full",
        "file_license": "GPL-2.0-only",
        "file_license_category": "STRONG_COPYLEFT",
    }
}


def _vuln(cve, severity, component="lib", version="1.0", vex=None):
    row = {"cve": cve, "severity": severity, "component_name": component, "version": version}
    if vex:
        row["vuln_exp_status"] = vex
    return row


def _links():
    links = MagicMock()
    for name in (
        "pending",
        "policy",
        "identified",
        "dependencies",
        "vulnerabilities",
        "project_components",
        "scan",
    ):
        setattr(links, name, {"url": f"https://wb/{name}", "message": f"Open {name}"})
    links.file.side_effect = lambda path: {"url": f"https://wb/file/{path}", "message": "Identify"}
    return links


def _build(reads, options, client=None, source_root=None, policy_lists=None, dependency_rows=None):
    matches = None
    if client:
        matches = look_up_top_matches(client, "SCAN", reads[GATE_PENDING].items, source_root)
    return build_gate_results(
        reads=reads,
        options=options,
        project=Target(name="Proj", code="PROJ"),
        scan=Target(name="Scan", code="SCAN", id=1),
        overall_passed=False,
        top_matches=matches,
        policy_lists=policy_lists,
        dependency_rows=dependency_rows,
        workbench_links=_links(),
        workbench_url="https://wb",
        workbench_version="2026.3.1",
        source_root=source_root,
        now=datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc),
    ).to_dict()


def _every_kind(tmp_path):
    """Results holding every finding kind and every ``details`` variant."""
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "snippet.c").write_bytes(SNIPPET)
    (root / "src" / "gpl.c").write_text("x\n")
    client = MagicMock()
    # Lookups use Workbench's path, which for gpl.c is the blind-scan one.
    client.identification.get_matches.side_effect = lambda scan, path: (
        SNIPPET_MATCH if path == "src/snippet.c" else GPL_MATCH if path.endswith("gpl.c") else {}
    )
    blind_path = str(root.resolve()).lstrip("/") + "/src/gpl.c"
    reads = {
        GATE_PENDING: GateRead(
            "ok", True, False, 3, items=["src/snippet.c", blind_path, "src/none.c"]
        ),
        GATE_POLICY: GateRead("ok", True, False, 3, by_source={"files": 1, "dependencies": 2}),
        GATE_VULNERABILITIES: GateRead(
            "ok",
            True,
            False,
            3,
            items=[
                _vuln("CVE-1", "critical"),
                _vuln("CVE-2", "medium"),
                _vuln("CVE-3", None, component="unscored"),
            ],
            suppressed=[
                _vuln("CVE-4", "critical", component="other", vex="not_affected"),
                _vuln("CVE-5", "low", component="quiet", vex="false_positive"),
            ],
        ),
        GATE_APPROVALS: GateRead(
            "ok",
            True,
            False,
            3,
            items=[
                {"name": "openssl", "version": "1.1.1", "approval_status": "rejected",
                 "approver_username": "jdoe", "approval_comment": "GPL not allowed"},
                {"name": "jq", "version": "1.7", "approval_status": "pending"},
                {"name": "curl", "version": "8.0"},
            ],
        ),  # fmt: skip
    }
    options = GateOptions(
        fail_on_pending=True,
        fail_on_policy=True,
        vuln_threshold="high",
        approval_fail_on=["rejected", "not_requested"],
    )
    weak = PolicyRule(category="WEAK_COPYLEFT")
    lists = PolicyLists(
        files=[
            PolicyFile(
                blind_path, [PolicyRule(license="GPL-2.0-only"), weak], ["GPL-2.0-only", "X"]
            )
        ],
        dependencies=[
            PolicyDependency("a", "1", "", [weak]),
            PolicyDependency("b", "2", "X", [weak]),
        ],
    )
    (root / "requirements.txt").write_text("lib==1.0\n")
    project = "PyPI::requirements.txt:N/A:"
    chain = json.dumps({"x": {"project_id": project, "0": "PyPI::lib:1.0"}})
    rows = [
        {"package_id": f"PyPI::{name}:{version}", "name": name, "version": version,
         "detailed_dependency_info": chain}
        for name, version in (("lib", "1.0"), ("a", "1"))
    ]  # fmt: skip
    lists.dependency_rows = rows
    return _build(
        reads,
        options,
        client=client,
        source_root=str(root),
        policy_lists=lists,
        dependency_rows=rows,
    )


@pytest.fixture(scope="module")
def validator():
    schema = load_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _errors(validator, data):
    return [f"{list(e.absolute_path)}: {e.message}" for e in validator.iter_errors(data)]


def test_schema_file_is_valid_and_versioned():
    schema = load_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    assert SCHEMA_FILE.name == "gate-results.schema.json"
    assert schema["properties"]["schema_version"]["const"] == SCHEMA_VERSION


def test_schema_enums_match_the_model():
    schema = load_schema()
    assert tuple(schema["$defs"]["finding"]["properties"]["kind"]["enum"]) == KINDS
    assert tuple(schema["$defs"]["risk"]["enum"]) == RISKS


def test_every_kind_and_details_variant_matches_the_schema(tmp_path, validator):
    data = _every_kind(tmp_path)
    assert _errors(validator, data) == []

    assert {f["rule_id"] for f in data["findings"] if f["parts"]} == {
        "vulnerability/critical",
        "policy-warning/dependencies",
    }
    kinds = {f["kind"] for f in data["findings"]}
    assert kinds == set(KINDS) - {"check_error"}
    details = [f["details"] for f in data["findings"]]
    assert any(d.get("line_source") == "highlighting" for d in details)
    assert any("workbench_path" in d and "top_match" in d for d in details)
    assert any(d == {} for d in details)  # a pending file without a match
    assert any(d.get("source") == "files" and "workbench_path" in d for d in details)
    assert any(len(d.get("dependencies", [])) == 2 for d in details)
    assert {d["severity"] for d in details if "severity" in d} == {"critical"}
    assert {d["status"] for d in details if "status" in d} == {"rejected", "not_requested"}


def test_read_errors_and_policy_total_match_the_schema(validator):
    client = MagicMock()
    reads = {
        GATE_PENDING: GateRead("failed", True, False, 0, error="Pending files check failed"),
        GATE_POLICY: GateRead("ok", True, False, 3),
        GATE_VULNERABILITIES: GateRead("failed", False, True, 0, error="timeout"),
        GATE_APPROVALS: GateRead("not_supported", False, True, 0),
    }
    data = _build(reads, GateOptions(fail_on_pending=True, fail_on_policy=True), client=client)
    assert _errors(validator, data) == []
    assert {f["kind"] for f in data["findings"]} == {"check_error", "policy_warning"}


def test_policy_warnings_without_lists_match_the_schema(validator):
    reads = {gate: GateRead("ok", False, True, 0) for gate in (GATE_PENDING, GATE_APPROVALS)}
    reads[GATE_VULNERABILITIES] = GateRead("ok", False, True, 0)
    split = {"files": 1, "dependencies": 2}
    reads[GATE_POLICY] = GateRead("ok", True, False, 3, by_source=split)
    data = _build(reads, GateOptions(fail_on_policy=True))
    assert _errors(validator, data) == []
    assert [f["details"]["count"] for f in data["findings"]] == [2, 1]


def test_clean_scan_matches_the_schema(validator):
    reads = {gate: GateRead("ok", False, True, 0) for gate in (GATE_PENDING, GATE_POLICY)}
    reads[GATE_VULNERABILITIES] = GateRead("ok", False, True, 0)
    reads[GATE_APPROVALS] = GateRead("ok", False, True, 0)
    assert _errors(validator, _build(reads, GateOptions())) == []


def test_example_file_matches_the_schema(validator):
    example = SCHEMA_FILE.with_name("gate-results.example.json")
    assert _errors(validator, json.loads(example.read_text(encoding="utf-8"))) == []


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda d: d.update(extra=1), id="undocumented top-level field"),
        pytest.param(lambda d: d["findings"][0].update(severity="x"), id="undocumented field"),
        pytest.param(lambda d: d["findings"][0].update(risk="blocker"), id="unknown risk"),
        pytest.param(
            lambda d: d["findings"][0]["details"].update(line_source="guess"),
            id="unknown line source",
        ),
        pytest.param(lambda d: d["findings"][0].update(location=None), id="pending at no file"),
        pytest.param(lambda d: d["findings"][0].update(blocking=False), id="not blocking"),
        pytest.param(lambda d: d["gates"].pop(GATE_POLICY), id="missing gate"),
    ],
)
def test_schema_catches_drift(tmp_path, validator, mutate):
    """The schema is strict, so a change to the output must update it in the same change."""
    data = copy.deepcopy(_every_kind(tmp_path))
    pending = [f for f in data["findings"] if f["kind"] == "pending_identification"]
    data["findings"] = pending + [f for f in data["findings"] if f not in pending]
    mutate(data)
    assert _errors(validator, data)
