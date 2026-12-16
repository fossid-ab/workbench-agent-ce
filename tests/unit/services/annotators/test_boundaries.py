"""Each SCM's annotator stands alone: what it may import, and what every one must do."""

import ast
import copy
from pathlib import Path

import pytest

import workbench_agent
from workbench_agent.services.annotators import (
    ANNOTATORS,
    AnnotationOutcome,
    SarifAnnotator,
    run_annotator,
)
from workbench_agent.services.gate_results import GateOptions, GateRead
from workbench_agent.services.gate_results.model import (
    GATE_APPROVALS,
    GATE_PENDING,
    GATE_POLICY,
    GATE_VULNERABILITIES,
    Target,
)

from ..helpers import build_gate_results

PACKAGE = "workbench_agent.services"
SERVICES = Path(workbench_agent.__file__).parent / "services"
MODEL = f"{PACKAGE}.gate_results.model"

#: What an SCM's module may import from the agent.
SCM_MAY_IMPORT = {
    f"{PACKAGE}.annotators.base",
    f"{PACKAGE}.annotators.notes",
    f"{PACKAGE}.annotators.sarif",
    f"{PACKAGE}.json_output",
    MODEL,
}
#: What the modules SCMs share may import. ``__init__`` is the registry.
SHARED_MAY_IMPORT = {
    "base": {MODEL},
    "notes": {MODEL, f"{PACKAGE}.gate_results.rules", f"{PACKAGE}.gate_results.text"},
    "sarif": {MODEL, f"{PACKAGE}.gate_results.text"},
}


def _agent_imports(path):
    """The ``workbench_agent`` modules a file imports."""
    modules = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            modules |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{path.name}: relative import"
            for alias in node.names:
                # ``from package import module`` imports the module.
                module = f"{node.module}.{alias.name}"
                is_module = (SERVICES.parent.parent / (module.replace(".", "/") + ".py")).exists()
                modules.add(module if is_module else node.module)
    return {m for m in modules if m.split(".")[0] == "workbench_agent"}


@pytest.mark.parametrize(
    "path",
    [p for p in sorted((SERVICES / "annotators").glob("*.py")) if p.stem != "__init__"],
    ids=lambda p: p.stem,
)
def test_annotator_modules_import_only_the_shared_contract(path):
    allowed = SHARED_MAY_IMPORT.get(path.stem, SCM_MAY_IMPORT)
    assert _agent_imports(path) <= allowed


@pytest.mark.parametrize(
    "path", sorted((SERVICES / "gate_results").rglob("*.py")), ids=lambda p: p.stem
)
def test_gate_results_know_nothing_of_annotators_or_the_cli(path):
    forbidden = ("services.annotators", "handlers", "cli")
    assert not [
        m
        for m in _agent_imports(path)
        if m.startswith(tuple(f"workbench_agent.{f}" for f in forbidden))
    ]


def _results(failed=False):
    """Findings in every gate, or every gate unreadable."""
    if failed:
        reads = {
            gate: GateRead("failed", True, False, 0, error="timeout")
            for gate in (GATE_PENDING, GATE_POLICY, GATE_VULNERABILITIES, GATE_APPROVALS)
        }
    else:
        cve = {"cve": "CVE-1", "severity": "high", "component_name": "zlib", "version": "1.0"}
        component = {"name": "jq", "version": "1.7", "approval_status": "rejected"}
        reads = {
            GATE_PENDING: GateRead("ok", True, False, 1, items=["src/a.c"]),
            GATE_POLICY: GateRead("ok", False, True, 3, by_source={"files": 1, "dependencies": 2}),
            GATE_VULNERABILITIES: GateRead("ok", True, False, 1, items=[cve]),
            GATE_APPROVALS: GateRead("ok", False, True, 1, items=[component]),
        }
    return build_gate_results(
        reads=reads,
        options=GateOptions(
            fail_on_pending=True,
            fail_on_policy=failed,
            vuln_threshold="high",
            approval_fail_on=["rejected"] if failed else [],
        ),
        project=Target(name="P", code="P"),
        scan=Target(name="S", code="S"),
        overall_passed=False,
    )


@pytest.mark.parametrize("failed", [False, True], ids=["findings", "unreadable"])
@pytest.mark.parametrize(
    "annotator, mode",
    [(a, mode) for a in ANNOTATORS for mode in a.modes],
    ids=lambda v: v if isinstance(v, str) else v.name,
)
def test_every_annotator_renders_every_gate_without_changing_the_results(
    annotator, mode, failed, tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    results = _results(failed)
    before = copy.deepcopy(results)

    outcome = run_annotator(results, annotator, mode, None, {})  # None when it raised

    assert isinstance(outcome, AnnotationOutcome)
    if annotator is not SarifAnnotator:  # SARIF holds only findings with a file
        assert outcome.annotated >= 4
    assert results == before
    assert outcome.path is None or (tmp_path / outcome.path).exists()


def test_annotators_have_distinct_names_and_detect_nothing_outside_ci():
    names = [a.name for a in ANNOTATORS]
    assert all(names) and len(set(names)) == len(names)
    assert not [a.name for a in ANNOTATORS if a.detect({})]
