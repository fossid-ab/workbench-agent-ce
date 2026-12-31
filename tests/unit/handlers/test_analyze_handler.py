"""Unit tests for the analyze handler orchestration."""

import argparse
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from workbench_agent.api.exceptions import ProcessError, ProcessTimeoutError
from workbench_agent.exceptions import ValidationError
from workbench_agent.handlers.analyze import handle_analyze
from workbench_agent.utilities.analyze.first_party import ResolvedFirstParty
from workbench_agent.utilities.analyze.report import DependencyReport, ReportIssue
from workbench_agent.utilities.analyze.source_scan import upload_sources
from workbench_agent.utilities.pre_flight_checks import UPLOAD_OPERATIONS
from workbench_agent.utilities.prepare_scan import TargetScan
from workbench_agent.utilities.toolbox_wrapper import DaPipelineResult


@pytest.fixture(autouse=True)
def dependency_report():
    """The Toolbox report every run reads. Tests can set ``return_value``."""
    with patch(
        "workbench_agent.utilities.analyze.dependencies.load_dependency_report"
    ) as mock_load:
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

    @patch("shutil.rmtree")
    @patch("workbench_agent.handlers.analyze.import_file", return_value=True)
    @patch("workbench_agent.utilities.analyze.source_scan.upload_sources", return_value=True)
    @patch(
        "workbench_agent.utilities.analyze.source_scan.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan")
    @patch("workbench_agent.utilities.toolbox_wrapper.ToolboxWrapper")
    @patch(
        "workbench_agent.utilities.toolbox_wrapper.resolve_fossid_toolbox_path",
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
        assert mock_upload.call_args.args[2].scan_code == "SCAN"

    @patch("shutil.rmtree")
    @patch("workbench_agent.handlers.analyze.import_file", return_value=True)
    @patch("workbench_agent.utilities.analyze.source_scan.upload_sources", return_value=True)
    @patch(
        "workbench_agent.utilities.analyze.source_scan.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan")
    @patch("workbench_agent.utilities.toolbox_wrapper.ToolboxWrapper")
    @patch(
        "workbench_agent.utilities.toolbox_wrapper.resolve_fossid_toolbox_path",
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

    @patch("shutil.rmtree")
    @patch("workbench_agent.handlers.analyze.import_file", return_value=True)
    @patch("workbench_agent.utilities.analyze.source_scan.upload_sources", return_value=True)
    @patch(
        "workbench_agent.utilities.analyze.source_scan.resolve_first_party",
        return_value=ResolvedFirstParty(
            scan_root="/ws", owned=False, archive_exclusions={"target", ".git"}
        ),
    )
    @patch("workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan")
    @patch("workbench_agent.utilities.toolbox_wrapper.ToolboxWrapper")
    @patch(
        "workbench_agent.utilities.toolbox_wrapper.resolve_fossid_toolbox_path",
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
        assert mock_upload.call_args.args[3] is mock_first_party.return_value
        # Path strategy does not own the project directory — do not rmtree it.
        for call in mock_rmtree.call_args_list:
            assert call.args[0] != "/ws"
        mock_import.assert_called_once()

    @patch("shutil.rmtree")
    @patch("workbench_agent.handlers.analyze.import_file", return_value=True)
    @patch("workbench_agent.utilities.analyze.source_scan.blind_scan_sources", return_value=True)
    @patch(
        "workbench_agent.utilities.analyze.source_scan.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan")
    @patch("workbench_agent.utilities.toolbox_wrapper.ToolboxWrapper")
    @patch(
        "workbench_agent.utilities.toolbox_wrapper.resolve_fossid_toolbox_path",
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

        with patch("workbench_agent.utilities.analyze.source_scan.upload_sources") as mock_upload:
            ok = handle_analyze(client, _params(blind_scan=True))

        assert ok is True
        mock_blind.assert_called_once()
        mock_upload.assert_not_called()
        mock_import.assert_called_once()

    @patch("shutil.rmtree")
    @patch("workbench_agent.handlers.analyze.import_file", return_value=True)
    @patch("workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan")
    @patch("workbench_agent.utilities.toolbox_wrapper.ToolboxWrapper")
    @patch(
        "workbench_agent.utilities.toolbox_wrapper.resolve_fossid_toolbox_path",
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
                "workbench_agent.utilities.analyze.source_scan.resolve_first_party",
                return_value=ResolvedFirstParty(scan_root=None, owned=False),
            ),
            patch("workbench_agent.utilities.analyze.source_scan.upload_sources") as mock_upload,
            patch("workbench_agent.utilities.analyze.source_scan.blind_scan_sources") as mock_blind,
        ):
            ok = handle_analyze(client, _params())

        assert ok is True
        mock_upload.assert_not_called()
        mock_blind.assert_not_called()
        mock_import.assert_called_once()

    @patch("shutil.rmtree")
    @patch("workbench_agent.handlers.analyze.import_file", return_value=True)
    @patch("workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan")
    @patch("workbench_agent.utilities.toolbox_wrapper.ToolboxWrapper")
    @patch(
        "workbench_agent.utilities.toolbox_wrapper.resolve_fossid_toolbox_path",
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
            patch(
                "workbench_agent.utilities.analyze.source_scan.resolve_first_party"
            ) as mock_first_party,
            patch("workbench_agent.utilities.analyze.source_scan.upload_sources") as mock_upload,
            patch("workbench_agent.utilities.analyze.source_scan.blind_scan_sources") as mock_blind,
        ):
            ok = handle_analyze(client, _params(dependency_analysis_only=True))

        assert ok is True
        assert mock_wrapper.run_da_pipeline.call_args.kwargs["emit_source_files"] is False
        mock_first_party.assert_not_called()
        mock_upload.assert_not_called()
        mock_blind.assert_not_called()
        mock_import.assert_called_once()

    @patch("shutil.rmtree")
    @patch("workbench_agent.handlers.analyze.import_file", return_value=True)
    @patch("workbench_agent.utilities.analyze.source_scan.upload_sources", return_value=True)
    @patch(
        "workbench_agent.utilities.analyze.source_scan.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan")
    @patch("workbench_agent.utilities.toolbox_wrapper.ToolboxWrapper")
    @patch(
        "workbench_agent.utilities.toolbox_wrapper.resolve_fossid_toolbox_path",
        return_value="/toolbox",
    )
    @patch("workbench_agent.utilities.prepare_scan.wait_until_idle")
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

    @patch("shutil.rmtree")
    @patch("workbench_agent.handlers.analyze.import_file", return_value=True)
    @patch("workbench_agent.utilities.analyze.source_scan.upload_sources", return_value=True)
    @patch(
        "workbench_agent.utilities.analyze.source_scan.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan")
    @patch("workbench_agent.utilities.toolbox_wrapper.ToolboxWrapper")
    @patch(
        "workbench_agent.utilities.toolbox_wrapper.resolve_fossid_toolbox_path",
        return_value="/toolbox",
    )
    @patch("workbench_agent.utilities.prepare_scan.wait_until_idle")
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

        mock_preflight.assert_called_once_with(client, "SCAN", params, UPLOAD_OPERATIONS)

    @patch("shutil.rmtree")
    @patch("workbench_agent.handlers.analyze.import_file", return_value=True)
    @patch("workbench_agent.utilities.analyze.source_scan.upload_sources", return_value=True)
    @patch(
        "workbench_agent.utilities.analyze.source_scan.resolve_first_party",
        return_value=ResolvedFirstParty(scan_root="/ws", owned=False, archive_exclusions={".git"}),
    )
    @patch("workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan")
    @patch("workbench_agent.utilities.toolbox_wrapper.ToolboxWrapper")
    @patch(
        "workbench_agent.utilities.toolbox_wrapper.resolve_fossid_toolbox_path",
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
    @patch("shutil.rmtree")
    @patch("workbench_agent.handlers.analyze.import_file", return_value=True)
    @patch("workbench_agent.utilities.analyze.source_scan.upload_sources", return_value=True)
    @patch(
        "workbench_agent.utilities.analyze.source_scan.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan")
    @patch("workbench_agent.utilities.analyze.dependencies.prepare_project_da_settings")
    @patch("workbench_agent.utilities.toolbox_wrapper.ToolboxWrapper")
    @patch(
        "workbench_agent.utilities.toolbox_wrapper.resolve_fossid_toolbox_path",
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

    @patch("shutil.rmtree")
    @patch("workbench_agent.handlers.analyze.import_file", return_value=True)
    @patch("workbench_agent.utilities.analyze.source_scan.upload_sources", return_value=True)
    @patch(
        "workbench_agent.utilities.analyze.source_scan.resolve_first_party",
        return_value=_staged_sidecar(),
    )
    @patch("workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan")
    @patch("workbench_agent.utilities.analyze.dependencies.prepare_project_da_settings")
    @patch("workbench_agent.utilities.toolbox_wrapper.ToolboxWrapper")
    @patch(
        "workbench_agent.utilities.toolbox_wrapper.resolve_fossid_toolbox_path",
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
            upload_sources(
                client,
                _params(),
                TargetScan("PROJ", "SCAN", is_new=False),
                ResolvedFirstParty(scan_root=str(tmp_path), owned=False),
                {},
            )

        client.scan_content.remove_uploaded_content.assert_not_called()
        client.scan_content.upload_scan_target.assert_not_called()

    @patch("workbench_agent.utilities.analyze.source_scan.execute_scan_workflow", return_value=True)
    def test_existing_content_is_cleared_before_the_upload(self, _workflow, tmp_path):
        (tmp_path / "a.c").write_text("x")
        client = MagicMock()
        client.scan_content.extract_archives.return_value = False

        upload_sources(
            client,
            _params(),
            TargetScan("PROJ", "SCAN", is_new=False),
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

        def _run(
            version="FossID Toolbox version 1.8.17",
            pipeline_error=None,
            manifest_scan=None,
            supports_project_settings=True,
            **overrides,
        ):
            with (
                patch(
                    "workbench_agent.utilities.toolbox_wrapper.resolve_fossid_toolbox_path",
                    return_value="/toolbox",
                ),
                patch("workbench_agent.utilities.toolbox_wrapper.ToolboxWrapper") as wrapper_cls,
                patch(
                    "workbench_agent.utilities.analyze.dependencies.prepare_project_da_settings"
                ) as settings,
                patch(
                    "workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan",
                    return_value=("PROJ", "SCAN", True),
                ) as find,
                patch(
                    "workbench_agent.utilities.analyze.source_scan.upload_sources",
                    return_value=True,
                ),
                patch("workbench_agent.handlers.analyze.import_file", return_value=True),
                patch("workbench_agent.handlers.analyze.print_analysis_summary"),
            ):
                settings.return_value = None
                wrapper = wrapper_cls.return_value
                wrapper.get_version.return_value = version
                for name in ("run_da_pipeline", "run_da_resolver", "run_da_manifest_scan"):
                    getattr(wrapper, name).return_value = _pipeline_result()
                wrapper.run_da_pipeline.side_effect = pipeline_error
                wrapper.run_da_manifest_scan.side_effect = manifest_scan
                wrapper.supports_project_settings.return_value = supports_project_settings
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

    @pytest.mark.parametrize("ecosystem, supported", [("NPM", True), ("npm", False), (None, True)])
    def test_buildless_reads_one_ecosystem(self, run, caplog, ecosystem, supported):
        applied = []

        def scan(**kwargs):
            path = kwargs["project_settings_path"]
            applied.append(Path(path).read_text(encoding="utf-8") if path else "")
            return _pipeline_result()

        wrapper = run(
            buildless=True,
            ecosystem=ecosystem,
            manifest_scan=scan,
            supports_project_settings=supported,
        )
        assert ('value = "npm"' in applied[0]) is bool(ecosystem and supported)
        assert ("cannot limit the analysis" in caplog.text) is not supported
        path = wrapper.run_da_manifest_scan.call_args.kwargs["project_settings_path"]
        assert not path or not os.path.exists(path)

    def test_ecosystem_without_manifests_keeps_earlier_results(self, run, dependency_report):
        dependency_report.return_value = DependencyReport(issues=())
        with pytest.raises(ProcessError, match="No manifests of 'javascript'.*Nothing was"):
            run(buildless=True, ecosystem="javascript")
        assert not run.client.mock_calls

    def test_manifest_without_dependencies_is_imported(self, run, dependency_report):
        dependency_report.return_value = DependencyReport(manifests=("package.json",), issues=())
        assert run(buildless=True, ecosystem="npm").found.called

    FAILED_BUILD = ReportIssue(
        "manager_resolution_failed",
        "WARNING",
        "Maven could not resolve the project, so its manifests were resolved "
        "against the KB instead: pipeline: 'mvn' was not found.",
    )

    def test_failed_build_falls_back_to_the_manifests(self, run, dependency_report, capsys):
        dependency_report.return_value = DependencyReport(
            packages=("pkg:maven/a/b@1",), issues=(self.FAILED_BUILD,)
        )
        wrapper = run()
        assert wrapper.found.called
        # Toolbox did it in the same run.
        wrapper.run_da_manifest_scan.assert_not_called()
        out = capsys.readouterr().out
        assert "Warning: Maven could not resolve the project: 'mvn' was not found." in out
        assert "JAVA_HOME" in out
        assert "The Maven build failed, so its manifests were read instead" in out

    def test_no_buildless_fallback_stops_before_workbench(self, run, dependency_report):
        dependency_report.return_value = DependencyReport(
            packages=("pkg:maven/a/b@1",), issues=(self.FAILED_BUILD,)
        )
        with (
            patch("workbench_agent.utilities.prepare_scan.find_or_create_project_and_scan") as find,
            pytest.raises(ProcessError, match="'mvn' was not found.*Nothing was imported"),
        ):
            run(buildless_fallback=False)
        find.assert_not_called()
        run.client.scan_content.remove_uploaded_content.assert_not_called()

    def test_empty_fallback_does_not_replace_earlier_results(self, run, dependency_report):
        dependency_report.return_value = DependencyReport(issues=(self.FAILED_BUILD,))
        with pytest.raises(ProcessError, match="name no dependencies.*Nothing was imported"):
            run()

    def test_failed_make_build_always_stops(self, run, dependency_report):
        (run.path / "pom.xml").unlink()
        (run.path / "Makefile").write_text("all:\n")
        issue = ReportIssue("manager_resolution_failed", "WARNING", "make: pipeline: exit 2")
        dependency_report.return_value = DependencyReport(
            packages=("pkg:pypi/a@1",), issues=(issue,)
        )
        with (
            patch("workbench_agent.utilities.analyze.ecosystems.make.sys.platform", "linux"),
            pytest.raises(
                ProcessError, match=r"exit 2\. Check that .*--make-log\. Nothing was imported"
            ) as error,
        ):
            run(ecosystem="make")
        assert "fallback" not in str(error.value)

    OLD = "FossID Toolbox version 1.8.6"

    @pytest.mark.parametrize("ecosystem, limited_to", [(None, None), ("maven", "maven")])
    def test_older_toolbox_falls_back_in_a_second_run(self, run, capsys, ecosystem, limited_to):
        (run.path / "web").mkdir()
        (run.path / "web" / "package.json").write_text("{}")
        wrapper = run(
            version=self.OLD, ecosystem=ecosystem, pipeline_error=ProcessError("mvn exited with 1")
        )
        assert wrapper.run_da_manifest_scan.call_args.kwargs["ecosystem"] == limited_to
        assert wrapper.found.called
        out = capsys.readouterr().out
        assert "mvn exited with 1" in out
        # The second run reads all manifests.
        assert "outside the Maven build not analyzed" not in out

    @pytest.mark.parametrize(
        "error, options",
        [
            (ProcessError("mvn exited with 1"), {"buildless_fallback": False}),
            (ProcessTimeoutError("timed out"), {}),
            (ProcessError("bad target"), {"ecosystem": "bazel", "bazel_target": "//a"}),
        ],
    )
    def test_older_toolbox_stops(self, run, error, options):
        with pytest.raises(type(error), match=str(error)):
            run(version=self.OLD, pipeline_error=error, **options)

    @pytest.mark.parametrize(
        "files, options, read",
        [
            (["node_modules/a/package.json"], {}, True),
            (["node_modules/a/package.json"], {"buildless": True}, True),
            (["node_modules/a/package.json"], {"ecosystem": "maven"}, False),
            (["node_modules/a/package.json", "package.json"], {}, False),
        ],
    )
    def test_node_modules_without_a_manifest_is_read(self, run, files, options, read):
        for name in files:
            (run.path / name).parent.mkdir(parents=True, exist_ok=True)
            (run.path / name).write_text("{}")
        wrapper = run(**options)
        call = wrapper.run_da_manifest_scan.call_args or wrapper.run_da_resolver.call_args
        path = call.kwargs["project_settings_path"]
        assert bool(path) is read
        # Removed when the run ends.
        assert not path or not os.path.exists(path)

    def test_ends_with_the_coverage_report(self, run, capsys):
        (run.path / "target").mkdir()
        run()
        assert "No known gaps." in capsys.readouterr().out

    def test_import_search_does_not_fail_the_run(self, run, capsys, caplog):
        (run.path / "a.py").write_text("import yaml")
        with patch(
            "workbench_agent.utilities.analyze.import_search.name_packages",
            side_effect=RuntimeError("boom"),
        ):
            run(import_search=True)
        assert "boom" in caplog.text
        assert "--- Coverage ---" in capsys.readouterr().out

    def test_import_search_is_skipped_without_results(self, run, capsys):
        (run.path / "a.py").write_text("import yaml")
        with patch("workbench_agent.utilities.analyze.import_search.name_packages") as name:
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
        with patch("workbench_agent.handlers.analyze.run_import_search") as search:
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

    def test_two_builds_run_together(self, run):
        (run.path / "build.gradle").write_text("")
        kwargs = run(gradle_path="/opt/gradle").run_da_resolver.call_args.kwargs
        # The option chooses the first one.
        assert kwargs["build_tool"] == "gradle"
        assert kwargs["other_build_tools"] == ["maven"]
        assert kwargs["options"]["gradle_path"] == "/opt/gradle"

    @pytest.mark.parametrize("failed", ["Maven", "Gradle"])
    @pytest.mark.parametrize("fallback", [True, False])
    def test_a_failure_of_either_build(self, run, dependency_report, fallback, failed):
        (run.path / "build.gradle").write_text("")
        issue = ReportIssue("manager_resolution_failed", "WARNING", f"{failed} could not resolve")
        dependency_report.return_value = DependencyReport(
            packages=("pkg:maven/a/b@1",), issues=(issue,)
        )
        if fallback:
            assert run().found.called
        else:
            with pytest.raises(ProcessError, match=f"^{failed} could not.*Nothing was imported"):
                run(buildless_fallback=False)

    @pytest.mark.parametrize(
        "failed, manifest, is_gap",
        [
            ("Gradle", "pom.xml", False),
            ("Gradle", "build.gradle", True),
            ("Maven", "pom.xml", True),
            ("Maven", "build.gradle", False),
        ],
    )
    def test_only_the_failed_build_leaves_manifests_unread(
        self, run, dependency_report, capsys, failed, manifest, is_gap
    ):
        """Toolbox skips ``vendor``, but a build that ran read its own modules there."""
        (run.path / "build.gradle").write_text("")
        (run.path / "vendor" / "lib").mkdir(parents=True)
        (run.path / "vendor" / "lib" / manifest).write_text("")
        issue = ReportIssue("manager_resolution_failed", "WARNING", f"{failed} could not resolve")
        dependency_report.return_value = DependencyReport(
            packages=("pkg:maven/a/b@1",), issues=(issue,)
        )
        run()
        assert ("vendor: 1 manifest not analyzed" in capsys.readouterr().out) is is_gap

    def test_make_needs_a_later_toolbox(self, run):
        (run.path / "pom.xml").unlink()
        (run.path / "Makefile").write_text("all:\n")
        with (
            patch("workbench_agent.utilities.analyze.ecosystems.make.sys.platform", "linux"),
            pytest.raises(ProcessError, match="1.8.14.*1.8.6"),
        ):
            run(version="FossID Toolbox version 1.8.6", ecosystem="make")
