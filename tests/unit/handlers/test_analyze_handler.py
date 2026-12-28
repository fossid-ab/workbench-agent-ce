"""Unit tests for the analyze handler orchestration."""

import argparse
from unittest.mock import MagicMock, patch

import pytest

from workbench_agent.api.exceptions import ProcessError
from workbench_agent.exceptions import ValidationError
from workbench_agent.handlers.analyze import _run_upload_sources, handle_analyze
from workbench_agent.utilities.analyze.first_party import ResolvedFirstParty
from workbench_agent.utilities.analyze.report import DependencyReport, ReportIssue
from workbench_agent.utilities.toolbox_wrapper import DaPipelineResult


@pytest.fixture(autouse=True)
def dependency_report():
    """The Toolbox report every run reads. Tests can set ``return_value``."""
    with patch("workbench_agent.handlers.analyze.load_dependency_report") as mock_load:
        mock_load.return_value = DependencyReport(packages=("pkg:pypi/a@1",), issues=())
        yield mock_load


def _pipeline_result():
    return DaPipelineResult(
        report_path="/tmp/out/analyzer-result.json",
        output_dir="/tmp/out",
        sources_path="/tmp/out/first-party-sources.json",
    )


def _params(**overrides):
    ns = argparse.Namespace(
        command="analyze",
        path="/ws",
        ecosystem="bazel",
        bazel_target="//app:bin",
        bazel_path=None,
        bazel_mode=None,
        maven_path=None,
        force_pipeline_build=False,
        exclude=None,
        da_timeout=3600,
        blind_scan=False,
        no_wait=False,
        fossid_toolbox_path=None,
        fossid_toolbox_timeout=300,
        skip_lac_extraction=False,
        project_name="P",
        scan_name="S",
        scan_number_of_tries=10,
        scan_wait_time=1,
        show_summary=False,
        limit=10,
        sensitivity=10,
        autoid_file_licenses=False,
        autoid_file_copyrights=False,
        autoid_pending_ids=False,
        run_dependency_analysis=False,
        dependency_analysis_only=False,
        delta_scan=False,
        scan_failed_only=False,
        full_file_only=False,
        replace_existing_identifications=False,
        advanced_match_scoring=True,
        match_filtering_threshold=None,
        reuse_any_identification=False,
        reuse_my_identifications=False,
        reuse_scan_ids=None,
        reuse_project_ids=None,
        recursively_extract_archives=True,
        jar_file_extraction=False,
        incremental_upload=False,
    )
    for key, value in overrides.items():
        setattr(ns, key, value)
    return ns


def _stub_toolbox(mock_wrapper_cls, pipeline_result=None):
    mock_wrapper = mock_wrapper_cls.return_value
    mock_wrapper.get_version.return_value = "FossID Toolbox version 1.7.11"
    mock_wrapper.run_da_pipeline.return_value = pipeline_result or _pipeline_result()
    return mock_wrapper


def _staged_sidecar():
    return ResolvedFirstParty(scan_root="/tmp/stage", owned=True)


class TestHandleAnalyze:
    def test_rejects_unknown_ecosystem(self):
        client = MagicMock()
        with pytest.raises(ValidationError, match="supports -e"):
            handle_analyze(client, _params(ecosystem="npm"))

    def test_rejects_missing_target(self):
        client = MagicMock()
        with pytest.raises(ValidationError, match="--bazel-target"):
            handle_analyze(client, _params(bazel_target=None))

    @patch("workbench_agent.handlers.analyze.shutil.rmtree")
    @patch("workbench_agent.handlers.analyze._import_da_report", return_value=True)
    @patch("workbench_agent.handlers.analyze._run_upload_sources", return_value=True)
    @patch(
        "workbench_agent.handlers.analyze.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.handlers.analyze.find_or_create_project_and_scan")
    @patch("workbench_agent.handlers.analyze.ToolboxWrapper")
    @patch(
        "workbench_agent.handlers.analyze.resolve_fossid_toolbox_path",
        return_value="/toolbox",
    )
    def test_default_flow_upload_then_import(
        self,
        _resolve_toolbox,
        mock_wrapper_cls,
        mock_resolve,
        mock_first_party,
        mock_upload,
        mock_import,
        _rmtree,
    ):
        _stub_toolbox(mock_wrapper_cls)
        mock_resolve.return_value = ("PROJ", "SCAN", True)
        client = MagicMock()

        ok = handle_analyze(client, _params())

        assert ok is True
        mock_first_party.assert_called_once()
        mock_upload.assert_called_once()
        mock_import.assert_called_once()
        assert mock_upload.call_args.args[2] == "SCAN"

    @patch("workbench_agent.handlers.analyze.shutil.rmtree")
    @patch("workbench_agent.handlers.analyze._import_da_report", return_value=True)
    @patch("workbench_agent.handlers.analyze._run_upload_sources", return_value=True)
    @patch(
        "workbench_agent.handlers.analyze.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.handlers.analyze.find_or_create_project_and_scan")
    @patch("workbench_agent.handlers.analyze.ToolboxWrapper")
    @patch(
        "workbench_agent.handlers.analyze.resolve_fossid_toolbox_path",
        return_value="/toolbox",
    )
    def test_bazel_emits_source_files(
        self,
        _resolve_toolbox,
        mock_wrapper_cls,
        mock_resolve,
        mock_first_party,
        _upload,
        _import,
        _rmtree,
    ):
        mock_wrapper = _stub_toolbox(mock_wrapper_cls)
        mock_resolve.return_value = ("PROJ", "SCAN", True)

        handle_analyze(MagicMock(), _params())

        assert mock_wrapper.run_da_pipeline.call_args.kwargs["emit_source_files"] is True
        assert mock_first_party.call_args.kwargs["sources_sidecar"] == (
            "/tmp/out/first-party-sources.json"
        )

    @patch("workbench_agent.handlers.analyze.shutil.rmtree")
    @patch("workbench_agent.handlers.analyze._import_da_report", return_value=True)
    @patch("workbench_agent.handlers.analyze._run_upload_sources", return_value=True)
    @patch(
        "workbench_agent.handlers.analyze.resolve_first_party",
        return_value=ResolvedFirstParty(
            scan_root="/ws", owned=False, archive_exclusions={"target", ".git"}
        ),
    )
    @patch("workbench_agent.handlers.analyze.find_or_create_project_and_scan")
    @patch("workbench_agent.handlers.analyze.ToolboxWrapper")
    @patch(
        "workbench_agent.handlers.analyze.resolve_fossid_toolbox_path",
        return_value="/toolbox",
    )
    def test_maven_path_strategy_skips_emit_and_kb_scans_path(
        self,
        _resolve_toolbox,
        mock_wrapper_cls,
        mock_resolve,
        mock_first_party,
        mock_upload,
        mock_import,
        mock_rmtree,
    ):
        mock_wrapper = _stub_toolbox(mock_wrapper_cls)
        mock_resolve.return_value = ("PROJ", "SCAN", True)

        ok = handle_analyze(MagicMock(), _params(ecosystem="maven", bazel_target=None))

        assert ok is True
        assert mock_wrapper.run_da_pipeline.call_args.kwargs["emit_source_files"] is False
        assert mock_wrapper.run_da_pipeline.call_args.kwargs["ecosystem"] == "maven"
        mock_upload.assert_called_once()
        assert mock_upload.call_args.args[4] is mock_first_party.return_value
        # Path strategy does not own the project directory — do not rmtree it.
        for call in mock_rmtree.call_args_list:
            assert call.args[0] != "/ws"
        mock_import.assert_called_once()

    @patch("workbench_agent.handlers.analyze.shutil.rmtree")
    @patch("workbench_agent.handlers.analyze._import_da_report", return_value=True)
    @patch("workbench_agent.handlers.analyze._run_blind_scan_sources", return_value=True)
    @patch(
        "workbench_agent.handlers.analyze.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.handlers.analyze.find_or_create_project_and_scan")
    @patch("workbench_agent.handlers.analyze.ToolboxWrapper")
    @patch(
        "workbench_agent.handlers.analyze.resolve_fossid_toolbox_path",
        return_value="/toolbox",
    )
    def test_blind_scan_opt_in(
        self,
        _resolve_toolbox,
        mock_wrapper_cls,
        mock_resolve,
        mock_first_party,
        mock_blind,
        mock_import,
        _rmtree,
    ):
        _stub_toolbox(mock_wrapper_cls)
        mock_resolve.return_value = ("PROJ", "SCAN", True)
        client = MagicMock()

        with patch("workbench_agent.handlers.analyze._run_upload_sources") as mock_upload:
            ok = handle_analyze(client, _params(blind_scan=True))

        assert ok is True
        mock_blind.assert_called_once()
        mock_upload.assert_not_called()
        mock_import.assert_called_once()

    @patch("workbench_agent.handlers.analyze.shutil.rmtree")
    @patch("workbench_agent.handlers.analyze._import_da_report", return_value=True)
    @patch("workbench_agent.handlers.analyze.find_or_create_project_and_scan")
    @patch("workbench_agent.handlers.analyze.ToolboxWrapper")
    @patch(
        "workbench_agent.handlers.analyze.resolve_fossid_toolbox_path",
        return_value="/toolbox",
    )
    def test_empty_sources_skips_kb_still_imports(
        self,
        _resolve_toolbox,
        mock_wrapper_cls,
        mock_resolve,
        mock_import,
        _rmtree,
    ):
        _stub_toolbox(mock_wrapper_cls)
        mock_resolve.return_value = ("PROJ", "SCAN", True)
        client = MagicMock()

        with (
            patch(
                "workbench_agent.handlers.analyze.resolve_first_party",
                return_value=ResolvedFirstParty(scan_root=None, owned=False),
            ),
            patch("workbench_agent.handlers.analyze._run_upload_sources") as mock_upload,
            patch("workbench_agent.handlers.analyze._run_blind_scan_sources") as mock_blind,
        ):
            ok = handle_analyze(client, _params())

        assert ok is True
        mock_upload.assert_not_called()
        mock_blind.assert_not_called()
        mock_import.assert_called_once()

    @patch("workbench_agent.handlers.analyze.shutil.rmtree")
    @patch("workbench_agent.handlers.analyze._import_da_report", return_value=True)
    @patch("workbench_agent.handlers.analyze.find_or_create_project_and_scan")
    @patch("workbench_agent.handlers.analyze.ToolboxWrapper")
    @patch(
        "workbench_agent.handlers.analyze.resolve_fossid_toolbox_path",
        return_value="/toolbox",
    )
    def test_dependency_analysis_only_skips_emit_and_kb(
        self,
        _resolve_toolbox,
        mock_wrapper_cls,
        mock_resolve,
        mock_import,
        _rmtree,
    ):
        mock_wrapper = _stub_toolbox(mock_wrapper_cls)
        mock_resolve.return_value = ("PROJ", "SCAN", True)
        client = MagicMock()

        with (
            patch("workbench_agent.handlers.analyze.resolve_first_party") as mock_first_party,
            patch("workbench_agent.handlers.analyze._run_upload_sources") as mock_upload,
            patch("workbench_agent.handlers.analyze._run_blind_scan_sources") as mock_blind,
        ):
            ok = handle_analyze(client, _params(dependency_analysis_only=True))

        assert ok is True
        assert mock_wrapper.run_da_pipeline.call_args.kwargs["emit_source_files"] is False
        mock_first_party.assert_not_called()
        mock_upload.assert_not_called()
        mock_blind.assert_not_called()
        mock_import.assert_called_once()

    @patch("workbench_agent.handlers.analyze.shutil.rmtree")
    @patch("workbench_agent.handlers.analyze._import_da_report", return_value=True)
    @patch("workbench_agent.handlers.analyze._run_upload_sources", return_value=True)
    @patch(
        "workbench_agent.handlers.analyze.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.handlers.analyze.find_or_create_project_and_scan")
    @patch("workbench_agent.handlers.analyze.ToolboxWrapper")
    @patch(
        "workbench_agent.handlers.analyze.resolve_fossid_toolbox_path",
        return_value="/toolbox",
    )
    @patch("workbench_agent.handlers.analyze.scan_pre_flight_check")
    def test_new_scan_skips_preflight(
        self,
        mock_preflight,
        _resolve_toolbox,
        mock_wrapper_cls,
        mock_resolve,
        _first_party,
        _upload,
        _import,
        _rmtree,
    ):
        _stub_toolbox(mock_wrapper_cls)
        mock_resolve.return_value = ("PROJ", "SCAN", True)

        handle_analyze(MagicMock(), _params())

        mock_preflight.assert_not_called()

    @patch("workbench_agent.handlers.analyze.shutil.rmtree")
    @patch("workbench_agent.handlers.analyze._import_da_report", return_value=True)
    @patch("workbench_agent.handlers.analyze._run_upload_sources", return_value=True)
    @patch(
        "workbench_agent.handlers.analyze.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.handlers.analyze.find_or_create_project_and_scan")
    @patch("workbench_agent.handlers.analyze.ToolboxWrapper")
    @patch(
        "workbench_agent.handlers.analyze.resolve_fossid_toolbox_path",
        return_value="/toolbox",
    )
    @patch("workbench_agent.handlers.analyze.scan_pre_flight_check")
    def test_existing_scan_runs_scan_preflight_once(
        self,
        mock_preflight,
        _resolve_toolbox,
        mock_wrapper_cls,
        mock_resolve,
        _first_party,
        _upload,
        _import,
        _rmtree,
    ):
        _stub_toolbox(mock_wrapper_cls)
        mock_resolve.return_value = ("PROJ", "SCAN", False)
        client = MagicMock()
        params = _params()

        handle_analyze(client, params)

        mock_preflight.assert_called_once_with(client, "SCAN", params)

    @patch("workbench_agent.handlers.analyze.shutil.rmtree")
    @patch("workbench_agent.handlers.analyze._import_da_report", return_value=True)
    @patch("workbench_agent.handlers.analyze._run_upload_sources", return_value=True)
    @patch(
        "workbench_agent.handlers.analyze.resolve_first_party",
        return_value=ResolvedFirstParty(scan_root="/ws", owned=False, archive_exclusions={".git"}),
    )
    @patch("workbench_agent.handlers.analyze.find_or_create_project_and_scan")
    @patch("workbench_agent.handlers.analyze.ToolboxWrapper")
    @patch(
        "workbench_agent.handlers.analyze.resolve_fossid_toolbox_path",
        return_value="/toolbox",
    )
    def test_buildless_uses_manifest_scan_and_path_kb(
        self,
        _resolve_toolbox,
        mock_wrapper_cls,
        mock_resolve,
        _first_party,
        mock_upload,
        _import,
        _rmtree,
    ):
        mock_wrapper = _stub_toolbox(mock_wrapper_cls)
        mock_resolve.return_value = ("PROJ", "SCAN", True)

        ok = handle_analyze(
            MagicMock(),
            _params(buildless=True, ecosystem="npm", bazel_target=None),
        )

        assert ok is True
        mock_wrapper.run_da_manifest_scan.assert_called_once()
        assert mock_wrapper.run_da_manifest_scan.call_args.kwargs["ecosystem"] == "npm"
        mock_wrapper.run_da_pipeline.assert_not_called()
        mock_upload.assert_called_once()


class TestProjectDaSettings:
    @patch("workbench_agent.handlers.analyze.shutil.rmtree")
    @patch("workbench_agent.handlers.analyze._import_da_report", return_value=True)
    @patch("workbench_agent.handlers.analyze._run_upload_sources", return_value=True)
    @patch(
        "workbench_agent.handlers.analyze.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.handlers.analyze.find_or_create_project_and_scan")
    @patch("workbench_agent.handlers.analyze.prepare_project_da_settings")
    @patch("workbench_agent.handlers.analyze.ToolboxWrapper")
    @patch(
        "workbench_agent.handlers.analyze.resolve_fossid_toolbox_path",
        return_value="/toolbox",
    )
    def test_passes_project_settings_and_cleans_up(
        self,
        _resolve_toolbox,
        mock_wrapper_cls,
        mock_prepare,
        mock_resolve,
        _first_party,
        _upload,
        _import,
        mock_rmtree,
    ):
        from workbench_agent.utilities.analyze.project_da_settings import (
            ProjectDaSettings,
        )

        mock_wrapper = _stub_toolbox(mock_wrapper_cls)
        mock_wrapper.supports_project_settings.return_value = True
        mock_prepare.return_value = ProjectDaSettings(
            path="/tmp/ps/fda-settings.toml", directory="/tmp/ps"
        )
        mock_resolve.return_value = ("PROJ", "SCAN", True)

        assert handle_analyze(MagicMock(), _params()) is True

        kwargs = mock_wrapper.run_da_pipeline.call_args.kwargs
        assert kwargs["project_settings_path"] == "/tmp/ps/fda-settings.toml"
        assert any(c.args[0] == "/tmp/ps" for c in mock_rmtree.call_args_list)

    @patch("workbench_agent.handlers.analyze.shutil.rmtree")
    @patch("workbench_agent.handlers.analyze._import_da_report", return_value=True)
    @patch("workbench_agent.handlers.analyze._run_upload_sources", return_value=True)
    @patch(
        "workbench_agent.handlers.analyze.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.handlers.analyze.find_or_create_project_and_scan")
    @patch("workbench_agent.handlers.analyze.prepare_project_da_settings")
    @patch("workbench_agent.handlers.analyze.ToolboxWrapper")
    @patch(
        "workbench_agent.handlers.analyze.resolve_fossid_toolbox_path",
        return_value="/toolbox",
    )
    def test_older_toolbox_warns_and_continues(
        self,
        _resolve_toolbox,
        mock_wrapper_cls,
        mock_prepare,
        mock_resolve,
        _first_party,
        _upload,
        _import,
        mock_rmtree,
        caplog,
    ):
        from workbench_agent.utilities.analyze.project_da_settings import (
            ProjectDaSettings,
        )

        mock_wrapper = _stub_toolbox(mock_wrapper_cls)
        mock_wrapper.supports_project_settings.return_value = False
        mock_prepare.return_value = ProjectDaSettings(
            path="/tmp/ps/fda-settings.toml", directory="/tmp/ps"
        )
        mock_resolve.return_value = ("PROJ", "SCAN", True)

        with caplog.at_level("WARNING", logger="workbench-agent"):
            assert handle_analyze(MagicMock(), _params()) is True

        assert mock_wrapper.run_da_pipeline.call_args.kwargs["project_settings_path"] is None
        assert "does not support --project-settings" in caplog.text
        assert any(c.args[0] == "/tmp/ps" for c in mock_rmtree.call_args_list)


class TestRunUploadSources:
    def test_nothing_to_upload_keeps_the_existing_content(self, tmp_path):
        (tmp_path / "node_modules").mkdir()
        (tmp_path / "node_modules" / "i.js").write_text("x")
        client = MagicMock()

        with pytest.raises(ValidationError, match="No source files were left to scan"):
            _run_upload_sources(
                client,
                _params(),
                "SCAN",
                False,
                ResolvedFirstParty(scan_root=str(tmp_path), owned=False),
                {},
            )

        client.scan_content.remove_uploaded_content.assert_not_called()
        client.scan_content.upload_scan_target.assert_not_called()

    @patch("workbench_agent.handlers.analyze.execute_scan_workflow", return_value=True)
    def test_existing_content_is_cleared_before_the_upload(self, _workflow, tmp_path):
        (tmp_path / "a.c").write_text("x")
        client = MagicMock()
        client.scan_content.extract_archives.return_value = False

        _run_upload_sources(
            client,
            _params(),
            "SCAN",
            False,
            ResolvedFirstParty(scan_root=str(tmp_path), owned=False),
            {},
        )

        calls = [call[0] for call in client.scan_content.method_calls]
        assert calls == ["remove_uploaded_content", "upload_scan_target", "extract_archives"]


class TestWholeProject:
    """The build tool resolves its build; the Knowledge Base resolves the rest."""

    @pytest.fixture
    def run(self, tmp_path):
        (tmp_path / "pom.xml").write_text("<project/>")
        (tmp_path / "App.java").write_text("class App {}")
        client = MagicMock()

        def _run(version="FossID Toolbox version 1.8.17", **overrides):
            with (
                patch(
                    "workbench_agent.handlers.analyze.resolve_fossid_toolbox_path",
                    return_value="/toolbox",
                ),
                patch("workbench_agent.handlers.analyze.ToolboxWrapper") as wrapper_cls,
                patch("workbench_agent.handlers.analyze.prepare_project_da_settings") as settings,
                patch(
                    "workbench_agent.handlers.analyze.find_or_create_project_and_scan",
                    return_value=("PROJ", "SCAN", True),
                ) as find,
                patch("workbench_agent.handlers.analyze._run_upload_sources", return_value=True),
                patch("workbench_agent.handlers.analyze._import_da_report", return_value=True),
                patch("workbench_agent.handlers.analyze.print_analysis_summary"),
            ):
                settings.return_value = None
                wrapper = wrapper_cls.return_value
                wrapper.get_version.return_value = version
                for name in ("run_da_pipeline", "run_da_resolver", "run_da_manifest_scan"):
                    getattr(wrapper, name).return_value = _pipeline_result()
                params = _params(
                    **{
                        "path": str(tmp_path),
                        "ecosystem": None,
                        "bazel_target": None,
                        "buildless": False,
                        **overrides,
                    }
                )
                try:
                    handle_analyze(client, params)
                finally:
                    wrapper.found = find
                return wrapper

        _run.client = client
        _run.path = tmp_path
        return _run

    def test_detected_build_tool_leaves_other_manifests_to_the_kb(self, run):
        kwargs = run().run_da_resolver.call_args.kwargs
        assert kwargs["build_tool"] == "maven"
        assert kwargs["only_build_tool"] is False

    def test_ecosystem_limits_the_run_to_one_build(self, run):
        kwargs = run(ecosystem="maven", force_pipeline_build=True).run_da_resolver.call_args.kwargs
        assert kwargs["only_build_tool"] is True
        assert kwargs["install"] is True

    def test_older_toolbox_uses_the_pipeline_and_says_what_is_missing(self, run, capsys):
        (run.path / "web").mkdir()
        (run.path / "web" / "package.json").write_text("{}")
        wrapper = run(version="FossID Toolbox version 1.8.6")
        wrapper.run_da_resolver.assert_not_called()
        assert wrapper.run_da_pipeline.call_args.kwargs["ecosystem"] == "maven"
        out = capsys.readouterr().out
        assert "1 manifest outside the Maven build not analyzed" in out
        assert "1.8.14" in out

    def test_older_toolbox_with_nothing_else_to_analyze(self, run, capsys):
        run(version="FossID Toolbox version 1.8.6")
        assert "No known gaps." in capsys.readouterr().out

    def test_buildless_never_builds(self, run):
        wrapper = run(buildless=True)
        assert wrapper.run_da_manifest_scan.call_args.kwargs["pin_resolver"] is True

    def test_failed_build_stops_before_workbench(self, run, dependency_report):
        dependency_report.return_value = DependencyReport(
            packages=("pkg:maven/a/b@1",),
            issues=(
                ReportIssue(
                    "manager_resolution_failed",
                    "WARNING",
                    "Maven could not resolve the project, so its manifests were resolved "
                    "against the KB instead: pipeline: 'mvn' was not found.",
                ),
            ),
        )
        with (
            patch("workbench_agent.handlers.analyze.find_or_create_project_and_scan") as find,
            pytest.raises(ProcessError, match="'mvn' was not found.*JAVA_HOME.*--buildless"),
        ):
            run()
        find.assert_not_called()
        run.client.scan_content.remove_uploaded_content.assert_not_called()

    def test_ends_with_the_coverage_report(self, run, capsys):
        (run.path / "target").mkdir()
        run()
        assert "No known gaps." in capsys.readouterr().out

    def test_import_search_does_not_fail_the_run(self, run, capsys, caplog):
        (run.path / "a.py").write_text("import yaml")
        with patch(
            "workbench_agent.handlers.analyze.name_packages", side_effect=RuntimeError("boom")
        ):
            run(import_search=True)
        assert "boom" in caplog.text
        assert "--- Coverage ---" in capsys.readouterr().out

    def test_import_search_is_skipped_without_results(self, run, capsys):
        (run.path / "a.py").write_text("import yaml")
        with patch("workbench_agent.handlers.analyze.name_packages") as name:
            run(no_wait=True)
        name.assert_not_called()
        assert "Import search was skipped" in capsys.readouterr().out

    @pytest.mark.parametrize(
        "options, searched",
        [
            ({}, True),
            ({"import_search": False}, False),
            ({"dependency_analysis_only": True}, False),
            ({"dependency_analysis_only": True, "import_search": True}, True),
        ],
    )
    def test_import_search_runs_by_default(self, run, options, searched):
        with patch("workbench_agent.handlers.analyze._run_import_search") as search:
            run(**options)
        assert search.called is searched

    def test_import_search_is_silent_without_python_or_go(self, run, capsys):
        run()
        assert "Imported Libraries" not in capsys.readouterr().out

    def test_project_without_a_build_tool_is_analyzed(self, run):
        (run.path / "pom.xml").unlink()
        (run.path / "package.json").write_text("{}")
        wrapper = run()
        assert wrapper.run_da_manifest_scan.called
        assert wrapper.found.called

    def test_another_build_is_a_gap_when_toolbox_cannot_read_it(self, run, capsys):
        (run.path / "WORKSPACE").write_text("")
        run()
        assert "The bazel build was not analyzed" in capsys.readouterr().out

    @patch("workbench_agent.handlers.analyze.drop_unshipped_gradle_packages", return_value=0)
    def test_two_builds_run_together(self, _drop, run):
        (run.path / "build.gradle").write_text("")
        kwargs = run(gradle_path="/opt/gradle").run_da_resolver.call_args.kwargs
        # The option chooses the first one.
        assert kwargs["build_tool"] == "gradle"
        assert kwargs["other_build_tools"] == ["maven"]
        assert kwargs["options"]["gradle_path"] == "/opt/gradle"

    @pytest.mark.parametrize("failed, stops", [("Maven", True), ("Gradle", False)])
    @patch("workbench_agent.handlers.analyze.drop_unshipped_gradle_packages", return_value=0)
    def test_only_the_first_build_stops_the_run(self, _drop, run, dependency_report, failed, stops):
        (run.path / "build.gradle").write_text("")
        issue = ReportIssue("manager_resolution_failed", "WARNING", f"{failed} could not resolve")
        dependency_report.return_value = DependencyReport(issues=(issue,))
        if stops:
            with pytest.raises(ProcessError, match="Nothing was imported"):
                run()
        else:
            assert run().found.called

    def test_gradle_test_packages_are_left_out(self, run, capsys):
        (run.path / "pom.xml").unlink()
        (run.path / "build.gradle").write_text("")
        target = "workbench_agent.handlers.analyze.drop_unshipped_gradle_packages"
        with patch(target, return_value=2) as drop:
            run(gradle_path="gradle")
        assert drop.call_args.kwargs == {"keep_tests": False, "keep_processors": False}
        assert "Left out 2 packages used only by tests" in capsys.readouterr().out

    def test_gradle_follows_the_local_settings_file(self, run):
        (run.path / "pom.xml").unlink()
        (run.path / "build.gradle").write_text("")
        (run.path / "fossid-settings.toml").write_text(
            "[dependency-analysis]\nda_ds_test_dependencies = 1\n"
        )
        target = "workbench_agent.handlers.analyze.drop_unshipped_gradle_packages"
        with patch(target, return_value=0) as drop:
            run(gradle_path="gradle")
        assert drop.call_args.kwargs["keep_tests"] is True

    def test_make_needs_a_later_toolbox(self, run):
        (run.path / "pom.xml").unlink()
        (run.path / "Makefile").write_text("all:\n")
        with (
            patch("workbench_agent.utilities.analyze.ecosystems.make.sys.platform", "linux"),
            pytest.raises(ProcessError, match="1.8.14.*1.8.6"),
        ):
            run(version="FossID Toolbox version 1.8.6", ecosystem="make")
