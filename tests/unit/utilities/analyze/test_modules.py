"""Rules of one build tool or language belong in its own module."""

import ast
import re
from pathlib import Path

import pytest

from workbench_agent.handlers import analyze as handler
from workbench_agent.utilities import analyze
from workbench_agent.utilities.analyze.registry import ECOSYSTEMS

SHARED = [
    Path(handler.__file__),
    *(path for path in Path(analyze.__file__).parent.glob("*.py") if path.name != "ecosystem.py"),
]
TOOLS = re.compile(
    r"maven|gradle|bazel|makefile|npm|node_modules|package\.json|pypi", re.IGNORECASE
)


def _docstrings(tree):
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                yield id(first.value)


@pytest.mark.parametrize("path", SHARED, ids=lambda path: path.name)
def test_shared_code_names_no_build_tool(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    ignored = set(_docstrings(tree))
    texts = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in ignored
    ]
    names = [node.id for node in ast.walk(tree) if isinstance(node, ast.Name)]
    assert [text for text in (*texts, *names) if TOOLS.search(text)] == []


def test_every_build_tool_has_its_own_place_in_the_order():
    orders = [build.detection_order for build in ECOSYSTEMS.values()]
    assert len(set(orders)) == len(orders)
