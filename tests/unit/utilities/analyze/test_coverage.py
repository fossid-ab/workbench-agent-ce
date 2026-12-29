"""Tests for the dependency report reader and the coverage report."""

import json
from pathlib import Path

import pytest

from workbench_agent.exceptions import WorkbenchAgentError
from workbench_agent.utilities.analyze.coverage import (
    find_gaps,
    find_uncovered_packages,
    print_coverage,
    print_dependency_result,
)
from workbench_agent.utilities.analyze.discovery import find_other_manifests, find_unread_manifests
from workbench_agent.utilities.analyze.ecosystem import BAZEL, MAKE, MAVEN
from workbench_agent.utilities.analyze.report import (
    DependencyReport,
    ReportIssue,
    load_dependency_report,
)
from workbench_agent.utilities.upload_data_prep import SkippedFolder

FIXTURES = Path(__file__).parents[3] / "fixtures"


def _report(*issues, packages=("pkg:pypi/a@1",)):
    return DependencyReport(packages=packages, issues=tuple(issues))


def _kb_failure(number, status="401 Unauthorized"):
    return ReportIssue("kb_request_failure", "ERROR", f"request {number} failed with HTTP {status}")


class TestReport:
    def test_report_without_issues_list(self):
        report = load_dependency_report(str(FIXTURES / "analyzer-result.json"))
        assert report.packages
        assert "Maven" in report.graphs

    def test_mixed_report(self, tmp_path, capsys):
        path = tmp_path / "analyzer-result.json"
        result = {
            "projects": [
                {"id": "Maven::pom.xml:N/A", "definition_file_path": "/p/pom.xml"},
                {"id": "NPM::web:1.0", "definition_file_path": "/p/web/package.json"},
            ],
            "packages": [{"package": {"purl": "pkg:npm/express@4.21.2"}}],
            "dependency_graphs": {
                "Maven": {"scopes": {"::pom.xml:N/A:compile": [{"root": 0}, {"root": 1}]}},
                "NPM": {"scopes": {"::web:1.0:dependencies": [{"root": 0}]}},
            },
            "issues": [
                {
                    "kind": "manager_resolution_unavailable",
                    "severity": "WARNING",
                    "message": "resolved against the KB",
                    "source": "/p/web/package.json",
                },
                {"kind": "brand_new", "severity": "ERROR", "message": "something new"},
            ],
        }
        path.write_text(json.dumps({"analyzer": {"result": result}}))

        report = load_dependency_report(str(path))
        print_dependency_result(report, MAVEN)

        out = capsys.readouterr().out
        assert "Found 1 package." in out
        assert "Maven, resolved by Maven: compile 2" in out
        assert "NPM, resolved by the Knowledge Base: dependencies 1" in out
        assert [gap.details for gap in find_gaps(report, MAVEN)] == [("something new",)]

    @pytest.mark.parametrize("contents", ["", "[]", "{}", '{"analyzer": {}}'])
    def test_not_a_report(self, tmp_path, contents):
        path = tmp_path / "analyzer-result.json"
        path.write_text(contents)
        with pytest.raises(WorkbenchAgentError, match="Could not read"):
            load_dependency_report(str(path))


class TestGaps:
    def test_failed_requests_are_one_gap(self):
        gaps = find_gaps(_report(*[_kb_failure(n) for n in range(46)]), None)
        assert len(gaps) == 1
        assert "46 requests" in gaps[0].title
        assert "HTTP 401" in gaps[0].title
        assert "fossid-toolbox auth status" in gaps[0].title

    def test_missing_permission_is_not_an_expired_login(self):
        (gap,) = find_gaps(_report(_kb_failure(1, "403 Forbidden")), None)
        assert "login" in gap.title
        assert "auth status" not in gap.title

    def test_server_error_does_not_blame_the_login(self):
        assert "login" not in find_gaps(_report(_kb_failure(1, "503 Unavailable")), None)[0].title

    def test_unresolved_dependencies(self):
        issues = [ReportIssue("unresolved_dependency", "WARNING", f"lib{n}") for n in range(7)]
        (gap,) = find_gaps(_report(*issues), None)
        assert "7 dependencies" in gap.title
        assert len(gap.details) == 6
        assert "2 more" in gap.details[-1]

    def test_warnings_are_not_gaps(self):
        report = _report(
            ReportIssue("license_inferral_skipped", "WARNING", "x"),
            ReportIssue("manager_resolution_unavailable", "WARNING", "x"),
            ReportIssue("make_library_unowned", "WARNING", "x"),
        )
        assert find_gaps(report, MAVEN) == []
        assert len(find_gaps(report, MAKE)) == 1

    def test_issues_turned_off(self):
        (gap,) = find_gaps(DependencyReport(issues=None), None)
        assert "did not report issues" in gap.title


def test_other_manifests_beside_bazel(tmp_path):
    for name in ("MODULE.bazel", "web/package.json", "web/node_modules/a/package.json"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("")
    found = find_other_manifests(str(tmp_path), [BAZEL])
    assert [Path(name).as_posix() for name in found] == ["web/package.json"]
    (gap,) = find_gaps(_report(), BAZEL, unchecked_manifests=found)
    assert "--buildless" in gap.title and "Toolbox" not in gap.title


class TestUnreadManifests:
    def _project(self, tmp_path):
        for name in ("package.json", "vendor/libx/package.json", "vendor/libx/dist/package.json"):
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{}")
        (tmp_path / "vendor" / "tool").mkdir()
        (tmp_path / "vendor" / "tool" / "pom.xml").write_text("<project/>")

    def test_folder_that_toolbox_does_not_read(self, tmp_path):
        self._project(tmp_path)
        assert find_unread_manifests(str(tmp_path), []) == {"vendor": 3}

    def test_maven_reads_its_own_modules(self, tmp_path):
        self._project(tmp_path)
        assert find_unread_manifests(str(tmp_path), [MAVEN]) == {"vendor": 2}

    def test_folder_the_user_excluded(self, tmp_path):
        self._project(tmp_path)
        assert find_unread_manifests(str(tmp_path), [], "vendor") == {}


def test_node_modules_without_a_manifest(tmp_path):
    for name in ("web", "tools"):
        (tmp_path / name / "node_modules").mkdir(parents=True)
    (tmp_path / "web" / "package.json").write_text("{}")
    skipped = [SkippedFolder(f"{n}/node_modules", "installed packages") for n in ("web", "tools")]
    (gap,) = find_uncovered_packages(str(tmp_path), skipped, _report())
    assert "tools/node_modules" in gap.title

    manifest = str(tmp_path / "tools" / "node_modules" / "a" / "package.json")
    report = DependencyReport(manifests=(manifest,))
    assert find_uncovered_packages(str(tmp_path), skipped, report) == []


class TestPrintCoverage:
    def test_skipped_and_left_out(self, tmp_path, capsys):
        report = _report(
            ReportIssue(
                "manifests_skipped_by_config",
                "WARNING",
                "-e maven limits --resolver manager to the maven build, so 1 other manifest(s) "
                f"were not analyzed: {tmp_path}/web/package.json",
            )
        )
        skipped = [SkippedFolder(".git", "default"), SkippedFolder("target", "Maven output")]
        print_coverage(str(tmp_path), report, [], skipped)
        out = capsys.readouterr().out
        assert "Maven output: target" in out
        assert ".git" not in out
        assert "-e maven covers one build" in out
        assert f"{tmp_path}" not in out
        assert out.endswith("No known gaps.\n")


def test_a_failed_build_is_a_gap():
    message = "Gradle could not resolve the project, so ... instead: pipeline: exit code 1"
    report = _report(ReportIssue("manager_resolution_failed", "WARNING", message))
    (gap,) = find_gaps(report, MAVEN)
    assert gap.title.startswith("The Gradle build failed, so its manifests were read")
    assert gap.details == ("exit code 1",)


def test_a_failed_module_is_not_missing_after_the_fallback():
    module = ReportIssue("maven_module_failed", "ERROR", "module 'core' is missing")
    failed = ReportIssue(
        "manager_resolution_failed",
        "WARNING",
        "Maven could not resolve: pipeline: 1 module failed:\n  - core",
    )
    (gap,) = find_gaps(_report(module, failed), MAVEN)
    assert gap.details == ("1 module failed: - core",)
    # Without the fallback, the module is the gap.
    (gap,) = find_gaps(_report(module), MAVEN)
    assert "maven_module_failed" in gap.title
