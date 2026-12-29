"""Tests for import search."""

import json
import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from workbench_agent.utilities.analyze.import_search import (
    Answer,
    SourceImport,
    collect_imports,
    compare_imports,
    name_packages,
    print_import_search,
)
from workbench_agent.utilities.analyze.languages import GO, PYTHON
from workbench_agent.utilities.toolbox_wrapper import DaPipelineResult


def _write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def _names(root, **kwargs):
    return {entry.name: entry for entry in collect_imports(str(root), **kwargs)}


def _entry(language, name, *packages, files=("a.py",), own=None):
    return SourceImport(language, name, set(files), own, packages)


class TestCollectPython:
    def test_reads_imports_and_nothing_else(self, tmp_path):
        _write(
            tmp_path,
            {
                "app.py": '"""Text.\nfrom lib import thing\nimport er\n"""\n'
                "import os, json\nimport yaml as y, requests.auth\n"
                "from google.cloud import (\n    storage,\n)\nfrom . import x\n"
                "def f():\n    import lazy\n"
            },
        )
        assert set(_names(tmp_path)) == {"yaml", "requests.auth", "google.cloud", "lazy"}

    def test_python_2_file(self, tmp_path):
        _write(tmp_path, {"old.py": "import yaml, six as s\nfrom foo.bar import x\nprint 'a'\n"})
        assert set(_names(tmp_path)) == {"yaml", "six", "foo.bar"}

    def test_removed_standard_library_modules(self, tmp_path):
        source = "from _dummy_thread import get_ident\nimport distutils.core, cStringIO, requests\n"
        _write(tmp_path, {"a.py": source})
        assert set(_names(tmp_path)) == {"requests"}

    def test_own_modules_are_marked(self, tmp_path):
        _write(
            tmp_path,
            {
                "src/app/__init__.py": "",
                "src/app/build/render.py": "import six\nimport app.util\nimport shared\n",
                "src/six.py": "",
                "libs/shared/__init__.py": "",
            },
        )
        found = _names(tmp_path)
        assert found["six"].own_module == "src/six.py"
        assert found["app"].own_module == "src/app"
        assert found["shared"].own_module == "libs/shared"

    def test_test_file_with_a_library_name_does_not_hide_the_library(self, tmp_path):
        _write(tmp_path, {"app/main.py": "import yaml\n", "tests/yaml.py": ""})
        assert _names(tmp_path)["yaml"].own_module is None

    def test_excluded_folders(self, tmp_path):
        _write(
            tmp_path,
            {
                "env/pyvenv.cfg": "",
                "env/lib/a.py": "import hidden_env\n",
                "tools/a.py": "import hidden_user\n",
                "a.py": "import seen\n",
            },
        )
        assert set(_names(tmp_path, user_excludes="tools")) == {"seen"}


class TestCollectGo:
    def test_third_party_only(self, tmp_path):
        _write(
            tmp_path,
            {
                "go.mod": "module example.com/demo\n",
                "main.go": 'package main\n\nimport (\n\t"fmt"\n\t// "github.com/old/gone"\n'
                '\tu "github.com/google/uuid"\n\t"example.com/demo/internal/build"\n)\n'
                'import _ "golang.org/x/net/html"\n\nfunc main() { fmt.Println("a.b/c") }\n',
            },
        )
        assert set(_names(tmp_path)) == {"github.com/google/uuid", "golang.org/x/net/html"}


class TestNamePackages:
    def test_asks_toolbox_with_its_own_settings(self, tmp_path):
        seen = {}

        def run(input_path, settings_path, **_):
            seen["files"] = {
                name: Path(input_path, name).read_text(encoding="utf-8")
                for name in os.listdir(input_path)
            }
            seen["settings"] = Path(settings_path).read_text(encoding="utf-8")
            seen["input"] = input_path
            out = tmp_path / "out"
            out.mkdir()
            graph = {
                "packages": ["PyPI::PyYAML:N/A", "GoMod::github.com/a/b:N/A"],
                "scopes": {
                    "::i0.py:N/A:dependencies": [{"root": 0}],
                    "::i1.go:N/A:dependencies": [{"root": 1}],
                },
            }
            report = {"analyzer": {"result": {"dependency_graphs": {"PyPI": graph}}}}
            (out / "analyzer-result.json").write_text(json.dumps(report))
            return DaPipelineResult(str(out / "analyzer-result.json"), str(out))

        toolbox = MagicMock()
        toolbox.run_da_import_search.side_effect = run
        imports = [_entry(PYTHON, "yaml"), _entry(GO, "github.com/a/b/c")]

        name_packages(imports, toolbox)

        assert imports[0].packages == ("PyYAML",)
        assert imports[1].packages == ("github.com/a/b",)
        assert "import yaml" in seen["files"]["i0.py"]
        assert "da_only_unmanaged = 1" in seen["settings"]
        assert "da_py_import_search = 1" in seen["settings"]
        assert not os.path.exists(seen["input"])
        assert not (tmp_path / "out").exists()

    def test_nothing_to_ask(self):
        toolbox = MagicMock()
        name_packages([], toolbox)
        toolbox.run_da_import_search.assert_not_called()


class TestCompare:
    MATCH = {"match_type": "full", "author": "benjaminp", "artifact": "six", "local_path": "x"}

    def _answers(self, *imports, purls=(), matches=()):
        result = compare_imports(imports, purls, matches)
        return {library: answer for answer, found in result.items() for library in found}

    def test_managed_wins_over_a_match(self):
        entry = _entry(PYTHON, "six", "six")
        answers = self._answers(entry, purls=["pkg:pypi/six@1.0"], matches=[self.MATCH])
        assert answers == {"six": Answer.MANAGED}

    def test_copied(self):
        entry = _entry(PYTHON, "six", "six")
        assert self._answers(entry, matches=[self.MATCH]) == {"six": Answer.COPIED}

    def test_names_are_compared_like_pypi_does(self):
        entry = _entry(PYTHON, "zope.interface", "zope.interface")
        assert self._answers(entry, purls=["pkg:pypi/Zope_Interface@1"]) == {
            "zope.interface": Answer.MANAGED
        }

    def test_similar_name_and_other_ecosystem_do_not_count(self):
        entry = _entry(PYTHON, "yaml", "yaml-tools")
        purls = ["pkg:pypi/yaml@1", "pkg:npm/yaml-tools@1"]
        match = {**self.MATCH, "artifact": "yaml"}
        assert self._answers(entry, purls=purls, matches=[match]) == {
            "yaml-tools": Answer.UNEXPLAINED
        }

    @pytest.mark.parametrize("match_type", ["none", "ignored"])
    def test_rows_without_a_match(self, match_type):
        match = {**self.MATCH, "match_type": match_type}
        assert self._answers(_entry(PYTHON, "six", "six"), matches=[match]) == {
            "six": Answer.UNEXPLAINED
        }

    def test_own_code_is_not_reported(self):
        assert self._answers(_entry(PYTHON, "app", "app", own="src/app")) == {}

    def test_own_module_that_is_a_copied_library(self):
        entry = _entry(PYTHON, "six", "six", own="src/six.py")
        elsewhere = {**self.MATCH, "local_path": "docs/six.txt"}
        here = {**self.MATCH, "local_path": "src/six.py"}
        assert self._answers(entry, matches=[elsewhere]) == {}
        assert self._answers(entry, matches=[here]) == {"six": Answer.COPIED}

    def test_go_module_provides_its_packages(self):
        entry = _entry(GO, "golang.org/x/net/html", "golang.org/x/net/html")
        near = _entry(GO, "golang.org/x/network", "golang.org/x/network")
        assert self._answers(entry, near, purls=["pkg:golang/golang.org/x/net@v0.1.0"]) == {
            "golang.org/x/net/html": Answer.MANAGED,
            "golang.org/x/network": Answer.UNEXPLAINED,
        }

    def test_go_match_needs_the_same_author(self):
        entry = _entry(GO, "github.com/pkg/errors", "github.com/pkg/errors")
        other = {**self.MATCH, "author": "someone", "artifact": "errors"}
        same = {**self.MATCH, "author": "pkg", "artifact": "errors"}
        assert self._answers(entry, matches=[other]) == {
            "github.com/pkg/errors": Answer.UNEXPLAINED
        }
        assert self._answers(entry, matches=[same]) == {"github.com/pkg/errors": Answer.COPIED}

    def test_two_imports_of_one_library(self):
        first = _entry(PYTHON, "yaml", "PyYAML", files=("a.py",))
        second = _entry(PYTHON, "yaml.nodes", "PyYAML", files=("b.py",))
        result = compare_imports([first, second], [], [])
        assert result[Answer.UNEXPLAINED] == {"PyYAML": {"a.py", "b.py"}}


class TestPrint:
    def _print(self, capsys, unexplained, **kwargs):
        answers = {Answer.MANAGED: {"a": {"x.py"}}, Answer.COPIED: {}}
        answers[Answer.UNEXPLAINED] = unexplained
        options = {"signature_scan": True, "incomplete_dependencies": False, **kwargs}
        print_import_search(answers, **options)
        return capsys.readouterr().out

    def test_limits(self, capsys):
        found = {f"lib{n:02}": {"a.py", "b.py", "c.py"} for n in range(12)}
        out = self._print(capsys, found)
        assert "lib09, imported by a.py, b.py and 1 more" in out
        assert "lib10" not in out
        assert "and 2 more" in out

    def test_everything_explained(self, capsys):
        out = self._print(capsys, {})
        assert "Not explained: 0" in out
        assert "imported by" not in out

    def test_without_a_signature_scan(self, capsys):
        out = self._print(capsys, {"b": {"x.py"}}, signature_scan=False)
        assert "Not in the dependency list: 1" in out
        assert "Copied" not in out
