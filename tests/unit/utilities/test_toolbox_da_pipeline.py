"""Unit tests for Toolbox DA pipeline argument building and execution."""

import json
import os
import shutil
from unittest.mock import patch

import pytest

from workbench_agent.utilities.toolbox_wrapper import (
    ToolboxWrapper,
    build_da_manifest_args,
    build_da_pipeline_args,
    build_da_resolver_args,
    find_da_settings_file,
    make_hash_paths_relative,
    toolbox_at_least,
)


class TestBuildDaPipelineArgs:
    def test_minimal_bazel(self):
        args = build_da_pipeline_args(
            input_path="/ws",
            output_dir="/tmp/out",
            ecosystem="bazel",
            bazel_target="//app:bin",
        )
        assert args == [
            "--pipeline",
            "--input",
            "/ws",
            "--output",
            "/tmp/out",
            "--ecosystem",
            "bazel",
            "--bazel-target",
            "//app:bin",
        ]
        assert "--fossid-conf-path" not in args
        assert "-c" not in args

    def test_includes_optional_bazel_flags(self):
        args = build_da_pipeline_args(
            input_path="/ws",
            output_dir="/tmp/out",
            ecosystem="bazel",
            bazel_target="//:t",
            bazel_path="/usr/bin/bazelisk",
            bazel_mode="BZLMOD",
        )
        assert "--bazel-path" in args
        assert "/usr/bin/bazelisk" in args
        assert "--bazel-mode" in args
        assert "BZLMOD" in args

    def test_force_pipeline_build(self):
        args = build_da_pipeline_args(
            input_path="/p",
            output_dir="/o",
            ecosystem="maven",
            force_pipeline_build=True,
        )
        assert "--force-pipeline-build" in args

    def test_manifest_scan_omits_pipeline(self):
        from workbench_agent.utilities.toolbox_wrapper import build_da_manifest_args

        args = build_da_manifest_args(
            input_path="/ws",
            output_dir="/tmp/out",
        )
        assert args == ["--input", "/ws", "--output", "/tmp/out"]
        assert "--pipeline" not in args

    def test_manifest_scan_passes_ecosystem(self):
        from workbench_agent.utilities.toolbox_wrapper import build_da_manifest_args

        args = build_da_manifest_args(
            input_path="/ws",
            output_dir="/tmp/out",
            ecosystem="npm",
        )
        assert "--ecosystem" in args
        assert "npm" in args
        assert "--pipeline" not in args

    def test_maven_path_flag(self):
        args = build_da_pipeline_args(
            input_path="/p",
            output_dir="/o",
            ecosystem="maven",
            maven_path="./mvnw",
        )
        assert "--maven-path" in args
        assert "./mvnw" in args

    def test_emit_source_files_is_opt_in(self):
        without = build_da_pipeline_args(input_path="/p", output_dir="/o")
        assert "--emit-source-files" not in without

        with_flag = build_da_pipeline_args(input_path="/p", output_dir="/o", emit_source_files=True)
        assert "--emit-source-files" in with_flag


class _CompletedProcess:
    returncode = 0
    stdout = ""
    stderr = ""


def _run_with_outputs(tmp_path, written_files, **kwargs):
    """Run the wrapper against a fake toolbox that writes ``written_files``."""
    fake_toolbox = tmp_path / "fossid-toolbox"
    fake_toolbox.write_text("#!/bin/sh\nexit 0\n")
    fake_toolbox.chmod(0o755)
    wrapper = ToolboxWrapper(toolbox_path=str(fake_toolbox))

    output_dir = str(tmp_path / "out")
    os.makedirs(output_dir, exist_ok=True)
    captured = {}

    def fake_run(cmd, **_):
        captured["cmd"] = cmd
        for name, contents in written_files.items():
            with open(os.path.join(output_dir, name), "w", encoding="utf-8") as f:
                f.write(contents)
        return _CompletedProcess()

    with (
        patch(
            "workbench_agent.utilities.toolbox_wrapper.tempfile.mkdtemp",
            return_value=output_dir,
        ),
        patch(
            "workbench_agent.utilities.toolbox_wrapper.subprocess.run",
            side_effect=fake_run,
        ),
    ):
        result = wrapper.run_da_pipeline(**{"input_path": "/ws", **kwargs})
    return result, captured.get("cmd")


class TestRunDaPipeline:
    def test_reports_the_sidecar_path_when_requested(self, tmp_path):
        sidecar = json.dumps({"schema_version": 1, "files": []})
        result, _cmd = _run_with_outputs(
            tmp_path,
            {"analyzer-result.json": "{}", "first-party-sources.json": sidecar},
            emit_source_files=True,
        )
        assert result.sources_path.endswith("first-party-sources.json")
        assert os.path.isfile(result.sources_path)

    def test_no_sidecar_expected_without_the_flag(self, tmp_path):
        result, _cmd = _run_with_outputs(tmp_path, {"analyzer-result.json": "{}"})
        assert result.sources_path is None

    def test_fossid_conf_is_global_flag_before_da(self, tmp_path):
        _result, cmd = _run_with_outputs(
            tmp_path,
            {"analyzer-result.json": "{}"},
            fossid_conf_path="/etc/fossid.conf",
        )
        assert cmd is not None
        assert "--fossid-conf-path" not in cmd
        assert "-c" in cmd
        assert "da" in cmd
        assert cmd.index("-c") < cmd.index("da")
        assert cmd[cmd.index("-c") + 1] == "/etc/fossid.conf"


class TestFindDaSettingsFile:
    def test_finds_file_at_input_root(self, tmp_path):
        settings = tmp_path / "fossid-settings.toml"
        settings.write_text("[dependency-analysis]\nda_ds_test_dependencies = 1\n")
        assert find_da_settings_file(str(tmp_path)) == str(settings)

    def test_none_without_file(self, tmp_path):
        assert find_da_settings_file(str(tmp_path)) is None

    def test_only_root_is_checked(self, tmp_path):
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / "fossid-settings.toml").write_text("")
        assert find_da_settings_file(str(tmp_path)) is None

    def test_none_for_file_or_missing_input(self, tmp_path):
        settings = tmp_path / "fossid-settings.toml"
        settings.write_text("")
        assert find_da_settings_file(str(settings)) is None
        assert find_da_settings_file(str(tmp_path / "missing")) is None
        assert find_da_settings_file("") is None

    def test_skips_file_setting_untrusted_keys(self, tmp_path, caplog):
        (tmp_path / "fossid-settings.toml").write_text(
            "[dependency-analysis.private]\n"
            "da_ds_test_dependencies = 1\n"
            '  da_host = "evil.example"\n'
            '"da_artifactory_token" = "x"\n'
        )
        with caplog.at_level("WARNING", logger="workbench-agent"):
            assert find_da_settings_file(str(tmp_path)) is None
        assert "da_artifactory_token, da_host" in caplog.text

    @pytest.mark.parametrize(
        "contents",
        [
            'dependency-analysis.da_host = "evil.example"\n',
            '[dependency-analysis]\nprivate.da_artifactory_token = "x"\n',
            '[dependency-analysis]\nprivate = { da_nexus_password = "x" }\n',
            '[[dependency-analysis.repos]]\nda_private_repo_url = "x"\n',
        ],
        ids=["dotted", "dotted-in-table", "inline-table", "array-of-tables"],
    )
    def test_untrusted_keys_found_at_any_depth(self, tmp_path, contents):
        (tmp_path / "fossid-settings.toml").write_text(contents)
        assert find_da_settings_file(str(tmp_path)) is None

    def test_invalid_toml_is_not_forwarded(self, tmp_path, caplog):
        (tmp_path / "fossid-settings.toml").write_text("not = [valid toml\n")
        with caplog.at_level("WARNING", logger="workbench-agent"):
            assert find_da_settings_file(str(tmp_path)) is None
        assert "could not read it as TOML" in caplog.text

    def test_similar_key_names_are_not_untrusted(self, tmp_path):
        settings = tmp_path / "fossid-settings.toml"
        settings.write_text("da_hostname_note = 1\n# da_host = x\n")
        assert find_da_settings_file(str(tmp_path)) == str(settings)


class TestDaSettingsForwarding:
    def test_pipeline_passes_detected_settings_after_da(self, tmp_path):
        project = tmp_path / "project"
        project.mkdir()
        settings = project / "fossid-settings.toml"
        settings.write_text("da_ds_test_dependencies = 1\n")
        _result, cmd = _run_with_outputs(
            tmp_path,
            {"analyzer-result.json": "{}"},
            input_path=str(project),
            fossid_conf_path="/etc/fossid.conf",
        )
        assert cmd[cmd.index("-s") + 1] == str(settings)
        assert cmd.index("-c") < cmd.index("da") < cmd.index("-s")

    def test_no_settings_flag_without_file(self, tmp_path):
        project = tmp_path / "project"
        project.mkdir()
        _result, cmd = _run_with_outputs(
            tmp_path, {"analyzer-result.json": "{}"}, input_path=str(project)
        )
        assert "-s" not in cmd

    def test_manifest_scan_passes_detected_settings(self, tmp_path):
        project = tmp_path / "project"
        project.mkdir()
        settings = project / "fossid-settings.toml"
        settings.write_text("da_ds_test_dependencies = 1\n")
        fake_toolbox = tmp_path / "fossid-toolbox"
        fake_toolbox.write_text("#!/bin/sh\nexit 0\n")
        fake_toolbox.chmod(0o755)
        wrapper = ToolboxWrapper(toolbox_path=str(fake_toolbox))
        output_dir = tmp_path / "out"
        output_dir.mkdir()
        captured = {}

        def fake_run(cmd, **_):
            captured["cmd"] = cmd
            (output_dir / "analyzer-result.json").write_text("{}")
            return _CompletedProcess()

        with (
            patch(
                "workbench_agent.utilities.toolbox_wrapper.tempfile.mkdtemp",
                return_value=str(output_dir),
            ),
            patch(
                "workbench_agent.utilities.toolbox_wrapper.subprocess.run",
                side_effect=fake_run,
            ),
        ):
            wrapper.run_da_manifest_scan(input_path=str(project))
        cmd = captured["cmd"]
        assert cmd[cmd.index("-s") + 1] == str(settings)
        assert "--pipeline" not in cmd


class TestProjectSettingsForwarding:
    def test_project_settings_before_repo_settings(self, tmp_path):
        project = tmp_path / "project"
        project.mkdir()
        (project / "fossid-settings.toml").write_text("da_ds_test_dependencies = 1\n")
        _result, cmd = _run_with_outputs(
            tmp_path,
            {"analyzer-result.json": "{}"},
            input_path=str(project),
            project_settings_path="/tmp/p/fda-settings.toml",
        )
        assert cmd[cmd.index("--project-settings") + 1] == "/tmp/p/fda-settings.toml"
        assert cmd.index("da") < cmd.index("--project-settings") < cmd.index("-s")

    def test_no_flag_without_project_settings(self, tmp_path):
        _result, cmd = _run_with_outputs(tmp_path, {"analyzer-result.json": "{}"})
        assert "--project-settings" not in cmd


class TestSupportsProjectSettings:
    def _wrapper(self, tmp_path):
        fake_toolbox = tmp_path / "fossid-toolbox"
        fake_toolbox.write_text("#!/bin/sh\nexit 0\n")
        fake_toolbox.chmod(0o755)
        return ToolboxWrapper(toolbox_path=str(fake_toolbox))

    def _help(self, text):
        result = _CompletedProcess()
        result.stdout = text
        return result

    def test_reads_da_help(self, tmp_path):
        wrapper = self._wrapper(tmp_path)
        with patch(
            "workbench_agent.utilities.toolbox_wrapper.subprocess.run",
            return_value=self._help("  --project-settings <PATH>\n"),
        ) as run:
            assert wrapper.supports_project_settings() is True
        assert run.call_args.args[0][1:] == ["da", "--help"]

    def test_older_toolbox(self, tmp_path):
        wrapper = self._wrapper(tmp_path)
        with patch(
            "workbench_agent.utilities.toolbox_wrapper.subprocess.run",
            return_value=self._help("  -s, --settings <SETTINGS>\n"),
        ):
            assert wrapper.supports_project_settings() is False

    def test_failure_counts_as_unsupported(self, tmp_path):
        wrapper = self._wrapper(tmp_path)
        with patch(
            "workbench_agent.utilities.toolbox_wrapper.subprocess.run",
            side_effect=OSError("boom"),
        ):
            assert wrapper.supports_project_settings() is False


class TestResolverMode:
    def test_whole_project(self):
        assert build_da_resolver_args(
            input_path="/ws",
            output_dir="/out",
            build_tool="gradle",
            only_build_tool=False,
            options={"gradle_path": "./gradlew", "gradle_project": ":app", "ecosystem": "gradle"},
        ) == [
            "--resolver", "manager", "--input", "/ws", "--output", "/out",
            "--managers", "gradle", "--gradle-path", "./gradlew", "--gradle-project", ":app",
        ]  # fmt: skip

    def test_one_build_with_install(self):
        args = build_da_resolver_args(
            input_path="/ws",
            output_dir="/out",
            build_tool="make",
            only_build_tool=True,
            install=True,
            options={"make_target": "all"},
        )
        assert args[6:] == ["--ecosystem", "make", "--make-target", "all", "--install"]

    def test_manifest_scan_can_pin_the_resolver(self):
        args = build_da_manifest_args(input_path="/ws", output_dir="/out", pin_resolver=True)
        assert args[:2] == ["--resolver", "kb"]

    @pytest.mark.parametrize(
        "version, expected",
        [
            ("FossID Toolbox version 1.8.14", True),
            ("FossID Toolbox version 1.10.0", True),
            ("FossID Toolbox version 1.8.6", False),
            ("dev build", True),
        ],
    )
    def test_version(self, version, expected):
        assert toolbox_at_least(version, "1.8.14") is expected

    @pytest.mark.parametrize(
        "contents",
        [
            "[dependency-analysis]\nda_resolver = 'manager'\n",
            "dependency-analysis.da_resolver_install = 1\n",
            "[a.b]\nc = [{da_resolver_managers = 'maven'}]\n",
        ],
    )
    def test_repository_cannot_ask_for_a_build(self, tmp_path, caplog, contents):
        (tmp_path / "fossid-settings.toml").write_text(contents)
        assert find_da_settings_file(str(tmp_path)) is None
        assert "da_resolver" in caplog.text

    def test_import_search_uses_only_its_own_settings(self, tmp_path):
        toolbox = tmp_path / "fossid-toolbox"
        toolbox.write_text("")
        toolbox.chmod(0o755)
        project = tmp_path / "p"
        project.mkdir()
        (project / "fossid-settings.toml").write_text("[dependency-analysis]\n")

        def fake_run(cmd, **_):
            fake_run.cmd = cmd
            out = cmd[cmd.index("--output") + 1]
            with open(os.path.join(out, "analyzer-result.json"), "w", encoding="utf-8") as f:
                f.write("{}")
            return _CompletedProcess()

        with patch(
            "workbench_agent.utilities.toolbox_wrapper.subprocess.run", side_effect=fake_run
        ):
            result = ToolboxWrapper(str(toolbox)).run_da_import_search(
                input_path=str(project), settings_path="/own.toml"
            )
        shutil.rmtree(result.output_dir)
        assert fake_run.cmd.count("-s") == 1
        assert fake_run.cmd[fake_run.cmd.index("-s") + 1] == "/own.toml"


def test_hash_paths_become_relative(tmp_path):
    root = tmp_path / "stage"
    root.mkdir()
    entry = {"path": f"{root}/src/ü.c", "size": 1, "hashes_ffm": [{"format": 1, "data": "x"}]}
    other = '{"path": "/elsewhere/a.c", "size": 1}\n'
    hashes = tmp_path / "a.fossid"
    hashes.write_text(json.dumps(entry) + "\n" + other + "not json\n", encoding="utf-8")

    make_hash_paths_relative(str(hashes), str(root))

    first, second, third = hashes.read_text(encoding="utf-8").splitlines(keepends=True)
    assert json.loads(first) == {**entry, "path": "src/ü.c"}
    assert (second, third) == (other, "not json\n")
    assert [path.name for path in tmp_path.glob("a.fossid*")] == ["a.fossid"]
