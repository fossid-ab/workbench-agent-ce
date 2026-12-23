"""
Each gate's module stands alone, and only its ``read`` and ``look_up`` call Workbench:
its words and findings can be built, and tested, from data alone.
"""

import ast
import inspect
from pathlib import Path

import pytest

import workbench_agent
from workbench_agent.services.gate_results.model import GATES
from workbench_agent.services.gates import GATE_MODULES

PACKAGE = "workbench_agent.services.gates"
SERVICES = Path(workbench_agent.__file__).parent / "services"
FOLDER = SERVICES / "gates"
SHARED = {"__init__", "base", "common", "manifests", "paths", "results", "snippets"}
GATE_FILES = sorted(p for p in FOLDER.glob("*.py") if p.stem not in SHARED)

#: Each gate's functions, in the order a run calls them; the first two call Workbench.
CALLS_WORKBENCH = ("read", "look_up")
WORDS_ONLY = ("summarize", "build_findings")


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


def test_every_gate_has_a_module():
    assert set(GATE_MODULES) == set(GATES)
    assert {p.stem for p in GATE_FILES} == {
        m.__name__.rpartition(".")[2] for m in GATE_MODULES.values()
    }


@pytest.mark.parametrize("module", GATE_MODULES.values(), ids=lambda m: m.__name__)
def test_every_gate_module_has_the_same_functions(module):
    for name, first in zip(CALLS_WORKBENCH + WORDS_ONLY, ("run", "run", "read", "read")):
        function = getattr(module, name, None)
        assert callable(function), f"{module.__name__}.{name}"
        assert next(iter(inspect.signature(function).parameters)) == first


@pytest.mark.parametrize("path", GATE_FILES, ids=lambda p: p.stem)
def test_gate_modules_do_not_import_each_other(path):
    others = {p.stem for p in GATE_FILES} - {path.stem}
    for module, name in _imports(path):
        assert not (module == PACKAGE and name in others), f"imports {name}"
        assert module.removeprefix(f"{PACKAGE}.") not in others, f"imports {module}"


@pytest.mark.parametrize("module", GATE_MODULES.values(), ids=lambda m: m.__name__)
def test_only_read_and_look_up_get_the_client(module):
    """The words take data: a client or a run is never among their arguments."""
    for name, function in inspect.getmembers(module, inspect.isfunction):
        if function.__module__ != module.__name__ or name in CALLS_WORKBENCH:
            continue
        arguments = set(inspect.signature(function).parameters)
        if arguments & {"client", "run"}:
            assert name.startswith(("look_up_", "_")), f"{name} takes a client"
    for name in WORDS_ONLY:
        assert not set(inspect.signature(getattr(module, name)).parameters) & {"client", "run"}


@pytest.mark.parametrize("path", sorted(FOLDER.glob("*.py")), ids=lambda p: p.stem)
def test_the_gates_know_nothing_of_annotators_or_the_cli(path):
    forbidden = tuple(f"workbench_agent.{f}" for f in ("services.annotators", "handlers", "cli"))
    assert not [m for m, _ in _imports(path) if m.startswith(forbidden)]


@pytest.mark.parametrize(
    "path", sorted((SERVICES / "gate_results").glob("*.py")), ids=lambda p: p.stem
)
def test_gate_results_are_only_the_contract(path):
    """What the command writes depends on nothing that reads or renders it."""
    forbidden = tuple(
        f"workbench_agent.{f}" for f in ("services.gates", "services.annotators", "handlers", "api")
    )
    assert not [m for m, _ in _imports(path) if m.startswith(forbidden)]
