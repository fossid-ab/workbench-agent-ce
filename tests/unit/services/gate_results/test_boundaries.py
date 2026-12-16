"""Each gate's module stands alone, and only ``lookups`` calls Workbench."""

import ast
from pathlib import Path

import pytest

import workbench_agent
from workbench_agent.services.gate_results.builder import GATE_MODULES
from workbench_agent.services.gate_results.model import GATES

PACKAGE = "workbench_agent.services.gate_results"
FOLDER = Path(workbench_agent.__file__).parent / "services" / "gate_results"
GATE_FILES = sorted(p for p in (FOLDER / "gates").glob("*.py") if p.stem != "__init__")
ALL_FILES = sorted(p for p in FOLDER.rglob("*.py") if p.stem != "__init__")

#: API modules with no calls in them, which any module here may use.
PURE_API_IMPORTS = {
    ("workbench_agent.api.services.component_approval_service", "approval_status"),
}


def _imports(path):
    """``(module, name)`` for everything a file imports from the agent."""
    found = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {(alias.name, "") for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{path.name}: relative import"
            found |= {(node.module, alias.name) for alias in node.names}
    return {(module, name) for module, name in found if module.startswith("workbench_agent")}


@pytest.mark.parametrize("path", GATE_FILES, ids=lambda p: p.stem)
def test_gate_modules_do_not_import_each_other(path):
    gates = f"{PACKAGE}.gates"
    others = {p.stem for p in GATE_FILES} - {"common"}
    for module, name in _imports(path):
        assert not (module == gates and name in others), f"imports {name}"
        assert module.removeprefix(f"{gates}.") not in others, f"imports {module}"


@pytest.mark.parametrize(
    "path", [p for p in ALL_FILES if p.stem != "lookups"], ids=lambda p: p.stem
)
def test_only_lookups_can_call_workbench(path):
    api = {(m, n) for m, n in _imports(path) if m.startswith("workbench_agent.api")}
    assert api <= PURE_API_IMPORTS
    arguments = {
        node.arg
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.arg)
    }
    assert not arguments & {"client", "workbench_client"}


def test_every_gate_has_a_module_with_the_same_functions():
    assert set(GATE_MODULES) == set(GATES)
    for module in GATE_MODULES.values():
        for name in ("build_findings", "gate_summary", "gate_links"):
            assert callable(getattr(module, name)), f"{module.__name__}.{name}"
