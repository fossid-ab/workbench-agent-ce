"""What has policy warnings: the lookups, and the findings made from them."""

from unittest.mock import MagicMock

import pytest

from workbench_agent.api.exceptions import ApiError, NetworkError
from workbench_agent.api.services.dependency_service import DependencyService
from workbench_agent.api.services.links_service import WorkbenchLinks
from workbench_agent.api.services.policy_service import PolicyService
from workbench_agent.services.gate_results import GateOptions, GateRead
from workbench_agent.services.gate_results.gates import policy
from workbench_agent.services.gate_results.lookups import (
    PolicyDependency,
    PolicyFile,
    PolicyLists,
    look_up_policy_lists,
)
from workbench_agent.services.gate_results.model import Location, PolicyRule

GPL = PolicyRule(license="GPL-2.0-only")
STRONG = PolicyRule(category="STRONG_COPYLEFT")
WEAK = PolicyRule(category="WEAK_COPYLEFT")

GPL_ROW = {
    "id": 1,
    "type": "license",
    "license_id": 50,
    "license_category": None,
    "license_info": {"rule_lic_identifier": "GPL-2.0-only"},
}
STRONG_ROW = {"id": 2, "type": "license_category", "license_category": "STRONG_COPYLEFT"}
WEAK_ROW = {"id": 3, "type": "license_category", "license_category": "WEAK_COPYLEFT"}


def _file(path, identification):
    return {"local_path": path, "identification_id": identification}


def _dependency(component_id, name, license_id, category, identifier="X", version="1.0"):
    return {
        "component_id": component_id,
        "name": name,
        "version": version,
        "license_id": license_id,
        "license_category": category,
        "license_identifier": identifier,
    }


def _client(file_rules=(), files=None, dependency_rules=(), dependencies=()):
    """Specced services, so that a call the agent does not have fails the test."""
    client = MagicMock()
    client.policy = MagicMock(spec=PolicyService)
    client.dependencies = MagicMock(spec=DependencyService)
    client.policy.get_scan_identification_policy_warnings_info.return_value = {
        "policy_warnings_list": list(file_rules)
    }
    client.policy.get_files_under_policy_rule.side_effect = lambda _, rule_id: (files or {})[
        rule_id
    ]
    client.policy.get_scan_dependency_policy_warnings_info.return_value = {
        "policy_warnings_list": list(dependency_rules)
    }
    client.dependencies.list_dependencies.return_value = list(dependencies)
    return client


# ------------------------------------------------------------------ lookups


def test_a_file_under_two_rules_is_listed_once_with_both():
    client = _client(
        file_rules=[GPL_ROW, STRONG_ROW],
        files={1: [_file("src/b.c", 11)], 2: [_file("src/b.c", 11), _file("src/a.c", 12)]},
    )
    lists = look_up_policy_lists(client, "SCAN", {"files": 2, "dependencies": 0})

    assert lists.files == [PolicyFile("src/a.c", [STRONG]), PolicyFile("src/b.c", [GPL, STRONG])]
    assert lists.dependencies is None and lists.problems == {}
    client.dependencies.list_dependencies.assert_not_called()


def test_dependencies_match_by_license_or_category_and_count_once():
    client = _client(
        dependency_rules=[GPL_ROW, WEAK_ROW],
        dependencies=[
            _dependency(1, "Zed", 50, "STRONG_COPYLEFT", "GPL-2.0-only"),
            _dependency(1, "Zed", 50, "STRONG_COPYLEFT", "GPL-2.0-only"),  # another manifest
            _dependency(2, "alpha", "7", "weak_copyleft", "N/A"),
            _dependency(3, "fine", 8, "PERMISSIVE"),
            _dependency(4, "unknown", None, None),
        ],
    )
    lists = look_up_policy_lists(client, "SCAN", {"files": 0, "dependencies": 2})

    assert lists.dependencies == [
        PolicyDependency("alpha", "1.0", "", [WEAK]),
        PolicyDependency("Zed", "1.0", "GPL-2.0-only", [GPL]),
    ]
    assert lists.files is None and lists.problems == {}
    client.policy.get_scan_identification_policy_warnings_info.assert_not_called()


def test_a_list_that_does_not_add_up_is_left_out():
    client = _client(
        file_rules=[STRONG_ROW],
        files={2: [_file("a.c", 1)]},
        dependency_rules=[WEAK_ROW],
        dependencies=[_dependency(1, "a", 7, "WEAK_COPYLEFT")],
    )
    lists = look_up_policy_lists(client, "SCAN", {"files": 1, "dependencies": 27})

    assert len(lists.files) == 1
    assert lists.dependencies is None
    assert lists.problems == {"dependencies": "found 1, but Workbench counts 27"}


@pytest.mark.parametrize("error", [ApiError("no such action"), NetworkError("down")])
def test_a_failed_call_leaves_out_its_source_only(error):
    client = _client(
        file_rules=[STRONG_ROW],
        dependency_rules=[WEAK_ROW],
        dependencies=[_dependency(1, "a", 7, "WEAK_COPYLEFT")],
    )
    client.policy.get_files_under_policy_rule.side_effect = error
    lists = look_up_policy_lists(client, "SCAN", {"files": 3, "dependencies": 1})

    assert lists.files is None
    assert list(lists.problems) == ["files"]
    assert len(lists.dependencies) == 1


def test_nothing_is_read_without_a_split():
    client = _client()
    assert look_up_policy_lists(client, "SCAN", {}) == PolicyLists()
    assert client.policy.mock_calls == client.dependencies.mock_calls == []


# ------------------------------------------------------------------ findings


def _links(version="2026.3.1"):
    return WorkbenchLinks("https://wb/api.php", 42, workbench_version=version, project_id=7)


def _findings(lists, by_source, links=None, source_root="/nowhere"):
    read = GateRead("ok", True, False, sum(by_source.values()), by_source=by_source)
    return policy.build_findings(
        read, GateOptions(fail_on_policy=True), links or _links(), lists, source_root
    )


def test_one_finding_per_file_located_at_it():
    files = [PolicyFile("src/a.c", [STRONG]), PolicyFile("src/b.c", [GPL, WEAK])]
    first, second = _findings(PolicyLists(files=files), {"files": 2})

    assert first.location == Location("src/a.c")
    assert first.title == "Policy warning: src/a.c"
    assert first.summary == "This file has a policy warning for strong copyleft licenses."
    assert first.rule_id == "policy-warning/files"
    assert (first.risk, first.blocking) == ("medium", True)
    assert first.links[0].label == "Review this file in Workbench"
    assert "audit/all?path=" in first.links[0].url
    assert first.details == {"source": "files", "rules": [STRONG]}
    assert second.summary == (
        "This file has policy warnings for GPL-2.0-only and weak copyleft licenses."
    )


def test_a_files_id_does_not_depend_on_its_rules_or_clash_with_its_source():
    one, other = (
        _findings(PolicyLists(files=[PolicyFile("files", r)]), {"files": 1})[0].id
        for r in ([STRONG], [GPL, WEAK])
    )
    (count,) = _findings(PolicyLists(), {"files": 1})
    assert one == other != count.id


def test_a_file_without_its_own_page_links_the_identified_tab():
    """Before the new UI a file's link is the pending list, where it no longer is."""
    links = _links("24.3.0")
    assert links.file("a.c") == links.pending
    (finding,) = _findings(PolicyLists(files=[PolicyFile("a.c", [WEAK])]), {"files": 1}, links)
    assert finding.links[0].url == links.identified["url"]


def test_blind_scan_path_is_made_repository_relative(tmp_path):
    (tmp_path / "a.c").write_text("x")
    stored = str(tmp_path.resolve()).lstrip("/") + "/a.c"
    files = PolicyLists(files=[PolicyFile(stored, [WEAK])])
    (finding,) = _findings(files, {"files": 1}, source_root=str(tmp_path))
    assert finding.location.path == "a.c"
    assert finding.details["workbench_path"] == stored


def _dependencies(n):
    return [PolicyDependency(f"lib{i:02}", "1.0", "MPL-2.0", [WEAK]) for i in range(n)]


def test_dependencies_are_one_finding_naming_them():
    (finding,) = _findings(PolicyLists(dependencies=_dependencies(27)), {"dependencies": 27})

    assert finding.summary == (
        "27 dependencies have policy warnings: lib00 1.0, lib01 1.0, lib02 1.0 and 24 more."
    )
    assert "- lib00 1.0 (MPL-2.0): policy warning for weak copyleft licenses" in finding.message
    assert "... and 7 more." in finding.message
    assert "**What to do**: review them in Workbench." in finding.message
    assert finding.location is None
    assert finding.details["count"] == len(finding.details["dependencies"]) == 27


def test_dependencies_id_follows_the_list():
    ids = [
        _findings(PolicyLists(dependencies=_dependencies(n)), {"dependencies": n})[0].id
        for n in (1, 2, 2)
    ]
    assert ids[0] != ids[1] == ids[2]


def test_a_source_without_a_list_is_one_finding_with_its_count():
    by_source = {"files": 2, "dependencies": 27}
    files = [PolicyFile("a.c", [WEAK]), PolicyFile("b.c", [WEAK])]
    findings = _findings(PolicyLists(files=files), by_source)

    assert [f.location and f.location.path for f in findings] == ["a.c", "b.c", None]
    assert findings[-1].summary == "27 dependencies have policy warnings."
    assert findings[-1].details == {"source": "dependencies", "count": 27}
