"""Where dependencies are declared: from Workbench's rows and the checkout, never a guess."""

import json
from unittest.mock import MagicMock

import pytest

from workbench_agent.api.exceptions import NetworkError
from workbench_agent.services.gate_results.model import Location, PolicyRule
from workbench_agent.services.gates import (
    GateOptions,
    GateRead,
    GateRun,
    PolicyDependency,
    PolicyLists,
)
from workbench_agent.services.gates import manifests as module
from workbench_agent.services.gates import policy, vulnerabilities
from workbench_agent.services.gates.manifests import Manifests

PACKAGE_JSON = """{
  "name": "my-app",
  "scripts": {
    "lint": "lodash lint"
  },
  "dependencies": {
    "lodash-es": "4.0.0",
    "lodash": "4.17.4",
    "@types/node": "20.1.0"
  }
}
"""


def _row(package_id, *chains, name=None, component_id=None, manifest_path=None):
    """A dependency row; each chain is ``(project_id, package, ..., itself)``."""
    parts = package_id.split(":")
    return {
        "package_id": package_id,
        "component_id": component_id,
        "name": name or parts[2],
        "version": parts[3],
        "manifest_path": manifest_path,
        "detailed_dependency_info": json.dumps(
            {
                str(i): {"project_id": chain[0], **{str(n): p for n, p in enumerate(chain[1:])}}
                for i, chain in enumerate(chains)
            }
        ),
    }


def _write(root, path, text):
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text, encoding="utf-8")


APP = "NPM::my-app:1.0.0:"
LODASH = "NPM::lodash:4.17.4"


def test_a_direct_dependency_is_at_its_line(tmp_path):
    _write(tmp_path, "package.json", PACKAGE_JSON)
    found = Manifests([_row(LODASH, (APP, LODASH))], str(tmp_path)).declaration("lodash", "4.17.4")
    assert found.location == Location("package.json", 8)  # not the script, nor lodash-es
    assert found.brought_in_by == ""


def test_a_transitive_dependency_is_at_the_direct_one(tmp_path):
    _write(tmp_path, "package.json", PACKAGE_JSON)
    row = _row("NPM::deep:1.0", (APP, "NPM:@types:node:20.1.0", "NPM::mid:2", "NPM::deep:1.0"))
    found = Manifests([row], str(tmp_path)).declaration("deep", "1.0")
    assert found.location.begin_line == 9
    assert found.brought_in_by == "@types/node 20.1.0"


def test_the_shortest_chain_wins(tmp_path):
    _write(tmp_path, "package.json", PACKAGE_JSON)
    row = _row(LODASH, (APP, "NPM:@types:node:20.1.0", LODASH), (APP, LODASH))
    found = Manifests([row], str(tmp_path)).declaration("lodash", "4.17.4")
    assert found.brought_in_by == ""


def test_the_component_id_comes_before_the_name(tmp_path):
    _write(tmp_path, "package.json", PACKAGE_JSON)
    rows = [_row("NPM:@types:node:20.1.0", (APP, "NPM:@types:node:20.1.0"), component_id=7)]
    found = Manifests(rows, str(tmp_path)).declaration("another name", "", "7")
    assert found.location.begin_line == 9


@pytest.mark.parametrize(
    "path, text, project, package, line",
    [
        (
            "docs/requirements.txt",
            "# my-lib is old\nother==1\nMy_Lib>=2\n",
            "PyPI::docs/requirements.txt:N/A:",
            "PyPI::my-lib:2.0",
            3,
        ),
        (
            "pyproject.toml",
            '[project]\nname = "app"\nkeywords = ["requests"]\n'
            'dependencies = [\n  "requests>=2",\n]\n',
            "PyPI::app:1.0:",
            "PyPI::requests:2.32",
            5,
        ),
        ("setup.py", "setup(\n  name='app',\n  install_requires=['six'])", "PyPI::app:1:", None, 1),
        (
            "Cargo.toml",
            '[package]\nname = "game"\n\n[dependencies]\nrand = "0.8"\n',
            "Cargo::game:0.1.0:",
            "Cargo::rand:0.8.5",
            5,
        ),
        (
            "go.mod",
            "module github.com/me/app\n\nrequire github.com/x/yaml/v2 v2.0.0\n"
            "require github.com/x/yaml v1.0.0\n",
            "GoMod::github.com/me/app:1.22:",
            "GoMod::github.com/x/yaml:v1.0.0",
            4,
        ),
    ],
)
def test_other_package_managers(tmp_path, path, text, project, package, line):
    _write(tmp_path, path, text)
    package = package or "PyPI::unlisted:1"
    row = _row(package, (project, package))
    found = Manifests([row], str(tmp_path)).declaration(row["name"], row["version"])
    assert found.location == Location(path, line)


def test_workbenchs_own_lines_are_used_as_they_are():
    pom = json.dumps([{"path": "pom.xml", "lines": [32, 33, 34]}])
    rows = [
        _row("Maven:g:direct:1", ("Maven::pom.xml:N/A:", "Maven:g:direct:1"), manifest_path=pom),
        _row("Maven:g:deep:2", ("Maven::pom.xml:N/A:", "Maven:g:direct:1", "Maven:g:deep:2")),
    ]
    manifests = Manifests(rows, "/nowhere")
    assert manifests.declaration("direct", "1").location == Location("pom.xml", 32, 34)
    assert manifests.declaration("deep", "2").location == Location("pom.xml", 32, 34)
    assert manifests.declaration("deep", "2").brought_in_by == "direct 1"


def test_a_named_project_needs_the_checkout(tmp_path):
    rows = [_row(LODASH, (APP, LODASH))]
    assert Manifests(rows, str(tmp_path)).declaration("lodash", "4.17.4") is None
    _write(tmp_path, "package.json", '{"name": "another-app", "dependencies": {"lodash": "1"}}')
    assert Manifests(rows, str(tmp_path)).declaration("lodash", "4.17.4") is None


def test_the_nearest_manifest_wins_and_installed_packages_are_skipped(tmp_path):
    for folder in ("node_modules/x", ".cache", "web/app", "web"):
        _write(tmp_path, f"{folder}/package.json", PACKAGE_JSON)
    found = Manifests([_row(LODASH, (APP, LODASH))], str(tmp_path)).declaration("lodash", "4.17.4")
    assert found.location.path == "web/package.json"


def test_a_manifest_missing_from_the_checkout_is_not_used(tmp_path):
    row = _row("PyPI::six:1", ("PyPI::docs/requirements.txt:N/A:", "PyPI::six:1"))
    alone = Manifests([row], str(tmp_path)).declaration("six", "1")
    assert alone.location == Location("docs/requirements.txt", 1)  # no checkout to compare with
    _write(tmp_path, "package.json", PACKAGE_JSON)
    assert Manifests([row], str(tmp_path)).declaration("six", "1") is None


@pytest.mark.parametrize("path", ["../secrets/requirements.txt", "/etc/requirements.txt"])
def test_paths_outside_the_repository_are_not_used(tmp_path, path):
    row = _row("PyPI::six:1", ("", "PyPI::six:1"), manifest_path=json.dumps([{"path": path}]))
    assert Manifests([row], str(tmp_path)).declaration("six", "1") is None


def test_a_link_out_of_the_checkout_is_not_read(tmp_path):
    _write(tmp_path, "outside/package.json", PACKAGE_JSON)
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo/package.json").symlink_to(tmp_path / "outside/package.json")
    manifests = Manifests([_row(LODASH, (APP, LODASH))], str(tmp_path / "repo"))
    assert manifests.declaration("lodash", "4.17.4") is None


@pytest.mark.parametrize("info", [None, "", "not json", "[]", '{"a": 1}', "null"])
@pytest.mark.parametrize("manifest", [None, "x", "[]", "[1]", '[{"lines": [1]}]', "{}"])
def test_odd_rows_have_no_place(tmp_path, info, manifest):
    row = {"package_id": LODASH, "name": "lodash", "version": "4.17.4"}
    row.update(detailed_dependency_info=info, manifest_path=manifest)
    assert Manifests([row, None], str(tmp_path)).declaration("lodash", "4.17.4") is None


def test_a_component_that_is_no_dependency_has_no_place():
    assert Manifests([], "/nowhere").declaration("zlib", "1.3") is None


def test_the_search_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(module, "MAX_FOLDERS", 1)
    _write(tmp_path, "web/package.json", PACKAGE_JSON)
    rows = [_row(LODASH, (APP, LODASH))]
    assert Manifests(rows, str(tmp_path)).declaration("lodash", "4.17.4") is None


# ------------------------------------------------- the parts of grouped findings


def _cve(cve, severity, component="lodash", version="4.17.4", score=None):
    return {
        "cve": cve,
        "severity": severity,
        "component_name": component,
        "component_version": version,
        "base_score": score,
    }


def _vulnerable(*rows):
    return GateRead("ok", True, False, len(rows), items=list(rows))


def test_vulnerable_dependencies_are_parts_of_their_finding(tmp_path):
    _write(tmp_path, "package.json", PACKAGE_JSON)
    read = _vulnerable(
        _cve("CVE-1", "high", score="7.5"), _cve("CVE-2", "low"), _cve("CVE-3", "high", "zlib", "1")
    )
    rows = [_row(LODASH, (APP, "NPM:@types:node:20.1.0", LODASH))]
    (finding,) = vulnerabilities.build_findings(
        read, rows, GateOptions(vuln_threshold="high"), None, str(tmp_path)
    )
    assert len(finding.details["components"]) == 2 and finding.location is None
    (part,) = finding.parts  # zlib is no dependency
    assert part.summary == (
        "lodash 4.17.4 has 1 high and 1 low vulnerabilities. @types/node 20.1.0 brings it in."
    )
    assert part.location == Location("package.json", 9)
    assert "- CVE-1: high, CVSS 7.5\n- CVE-2: low" in part.message
    assert part.id != finding.id


def test_policy_dependencies_are_parts_of_their_finding(tmp_path):
    _write(tmp_path, "package.json", PACKAGE_JSON)
    rule = PolicyRule(category="STRONG_COPYLEFT")
    lists = PolicyLists(
        dependencies=[
            PolicyDependency("lodash", "4.17.4", "GPL-3.0-only", [rule]),
            PolicyDependency("other", "1", "", [rule]),
        ],
        dependency_rows=[_row(LODASH, (APP, LODASH)), _row("NPM::other:1", (APP, "NPM::other:1"))],
    )
    read = GateRead("ok", True, False, 2, by_source={"dependencies": 2})
    (finding,) = policy.build_findings(
        read, lists, GateOptions(fail_on_policy=True), None, str(tmp_path)
    )
    first, second = finding.parts
    assert first.summary == (
        "lodash 4.17.4 carries the GPL-3.0-only license, "
        "which triggers the Strong Copyleft policy rule."
    )
    assert second.summary == "other 1 triggers the Strong Copyleft policy rule."
    assert [p.location.begin_line for p in finding.parts] == [8, 1]


def test_dependencies_are_listed_only_when_vulnerabilities_fail_the_job(capsys):
    client = MagicMock()
    run = GateRun(client, "P", "S", GateOptions(vuln_threshold="high"))
    assert vulnerabilities.look_up(run, GateRead("ok", True, True, 1)) is None
    client.dependencies.list_dependencies.assert_not_called()

    client.dependencies.list_dependencies.return_value = [{"name": "a"}]
    assert vulnerabilities.look_up(run, GateRead("ok", True, False, 1)) == [{"name": "a"}]

    client.dependencies.list_dependencies.side_effect = NetworkError("down")
    assert vulnerabilities.look_up(run, GateRead("ok", True, False, 1)) is None
    assert "without the manifest they come from" in capsys.readouterr().out
