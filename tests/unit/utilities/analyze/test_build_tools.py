"""Tests for the Gradle and make plugins, and for detection across build tools."""

import argparse
import os
from unittest.mock import patch

import pytest

from workbench_agent.exceptions import ValidationError
from workbench_agent.utilities.analyze.ecosystem import (
    GRADLE,
    MAKE,
    da_pipeline_kwargs,
    prepare_analyze_run,
)
from workbench_agent.utilities.analyze.report import DependencyReport, ReportIssue


def _params(path, **overrides):
    return argparse.Namespace(**{"path": str(path), "ecosystem": None, **overrides})


@pytest.fixture
def linux():
    with patch("workbench_agent.utilities.analyze.ecosystems.make.sys.platform", "linux"):
        yield


class TestGradle:
    @pytest.mark.parametrize("name", GRADLE.manifests)
    def test_detected(self, tmp_path, name):
        (tmp_path / name).write_text("")
        assert prepare_analyze_run(_params(tmp_path)) is GRADLE

    def test_uses_the_wrapper(self, tmp_path):
        (tmp_path / "build.gradle").write_text("")
        (tmp_path / "gradlew").write_text("")
        (tmp_path / "gradlew.bat").write_text("")
        params = _params(tmp_path, gradle_project=":app,:lib")
        prepare_analyze_run(params)
        assert da_pipeline_kwargs(params) == {
            "ecosystem": "gradle",
            "gradle_path": "./gradlew",
            "gradle_project": ":app,:lib",
        }

    def test_windows_wrapper_first_on_windows(self, tmp_path):
        (tmp_path / "gradlew").write_text("")
        (tmp_path / "gradlew.bat").write_text("")
        params = _params(tmp_path, ecosystem="gradle")
        with patch("workbench_agent.utilities.analyze.ecosystems.gradle.os.name", "nt"):
            prepare_analyze_run(params)
        assert params.gradle_path == "./gradlew.bat"

    def test_explicit_path_wins(self, tmp_path):
        (tmp_path / "gradlew").write_text("")
        params = _params(tmp_path, ecosystem="gradle", gradle_path="/opt/gradle")
        prepare_analyze_run(params)
        assert params.gradle_path == "/opt/gradle"

    def test_says_what_the_source_scan_covers(self, tmp_path):
        assert GRADLE.source_scan_note(_params(tmp_path)) is None
        assert "all of --path" in GRADLE.source_scan_note(_params(tmp_path, gradle_project=":a"))


class TestMakeDetection:
    def test_c_project(self, tmp_path, linux):
        (tmp_path / "Makefile").write_text("")
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "main.c").write_text("")
        assert prepare_analyze_run(_params(tmp_path)) is MAKE

    def test_makefile_that_only_runs_commands(self, tmp_path, linux):
        (tmp_path / "Makefile").write_text("")
        (tmp_path / "pyproject.toml").write_text("")
        params = _params(tmp_path)
        assert prepare_analyze_run(params) is None
        assert params.buildless is True

    def test_other_build_tools_come_first(self, tmp_path, linux):
        for name in ("pom.xml", "Makefile", "native.c"):
            (tmp_path / name).write_text("")
        assert prepare_analyze_run(_params(tmp_path)).name == "maven"

    def test_unconfigured(self, tmp_path, linux, capsys):
        (tmp_path / "configure.ac").write_text("")
        (tmp_path / "main.c").write_text("")
        assert prepare_analyze_run(_params(tmp_path)) is None
        assert "./configure first" in capsys.readouterr().out
        with pytest.raises(ValidationError, match="no Makefile"):
            prepare_analyze_run(_params(tmp_path, ecosystem="make"))

    @pytest.mark.parametrize("platform", ["darwin", "win32"])
    def test_other_systems(self, tmp_path, platform):
        (tmp_path / "Makefile").write_text("")
        with (
            patch("workbench_agent.utilities.analyze.ecosystems.make.sys.platform", platform),
            pytest.raises(ValidationError, match="Linux only"),
        ):
            prepare_analyze_run(_params(tmp_path, ecosystem="make"))


class TestMakeOptions:
    @pytest.fixture
    def log(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        (tmp_path / "build.log").write_text("cc")
        return "build.log"

    def test_log_selects_make(self, tmp_path, linux, log):
        # The log is enough, even beside another build tool.
        (tmp_path / "app").mkdir()
        (tmp_path / "app" / "pom.xml").write_text("")
        params = _params(tmp_path / "app", make_log=log)
        assert prepare_analyze_run(params) is MAKE
        assert params.make_log == os.path.join(os.getcwd(), "build.log")
        assert prepare_analyze_run(params) is MAKE

    @pytest.mark.parametrize(
        "other, flag",
        [
            ({"make_path": "gmake"}, "--make-path"),
            ({"make_target": "all"}, "--make-target"),
            ({"force_pipeline_build": True}, "--install"),
        ],
    )
    def test_log_conflicts(self, tmp_path, linux, log, other, flag):
        with pytest.raises(ValidationError, match=f"--make-log.*{flag}"):
            prepare_analyze_run(_params(tmp_path, make_log=log, **other))

    def test_log_with_another_build_tool(self, tmp_path, linux, log):
        with pytest.raises(ValidationError, match="--make-log cannot be used with -e maven"):
            prepare_analyze_run(_params(tmp_path, ecosystem="maven", make_log=log))

    def test_missing_log(self, tmp_path, linux):
        with pytest.raises(ValidationError, match="not a readable file"):
            prepare_analyze_run(_params(tmp_path, make_log="nope.log"))

    def test_all_problems_at_once(self, tmp_path):
        with (
            patch("workbench_agent.utilities.analyze.ecosystems.make.sys.platform", "darwin"),
            pytest.raises(ValidationError, match="not a readable file.*Linux only"),
        ):
            prepare_analyze_run(_params(tmp_path, make_log="nope.log"))


class TestBuildless:
    def test_make_has_no_manifests(self, tmp_path):
        with pytest.raises(ValidationError, match="not a manifest"):
            prepare_analyze_run(_params(tmp_path, ecosystem="make", buildless=True))

    @pytest.mark.parametrize(
        "attr, flag",
        [
            ("gradle_path", "--gradle-path"),
            ("gradle_project", "--gradle-project"),
            ("make_log", "--make-log"),
            ("maven_path", "--maven-path"),
            ("bazel_target", "--bazel-target"),
            ("force_pipeline_build", "--install"),
        ],
    )
    def test_build_tool_options(self, tmp_path, attr, flag):
        with pytest.raises(ValidationError, match=f"{flag}.*--buildless"):
            prepare_analyze_run(_params(tmp_path, buildless=True, **{attr: "x"}))


class TestMakeReport:
    def _check(self, *kinds, packages=()):
        issues = tuple(ReportIssue(kind, "ERROR", f"{kind} message") for kind in kinds)
        return MAKE.check_report(DependencyReport(packages=packages, issues=issues))

    def test_incomplete_build(self):
        error = self._check("make_build_incomplete", packages=("pkg:deb/a@1",))
        assert "make clean" in error and "--make-log" in error

    def test_no_library_was_found(self):
        assert "where the project is built" in self._check("make_library_unresolved")

    def test_one_library_was_not_found(self):
        assert self._check("make_library_unresolved", packages=("pkg:deb/a@1",)) is None

    def test_nothing_linked(self, capsys):
        assert self._check() is None
        assert "No third-party libraries" in capsys.readouterr().out
