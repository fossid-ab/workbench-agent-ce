"""Unit tests for applying Workbench project DA settings in analyze."""

import argparse
import os
import shutil
import stat
import tomllib
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from workbench_agent.api.exceptions import ApiError, ProjectNotFoundError
from workbench_agent.utilities.analyze.discovery import find_orphan_packages
from workbench_agent.utilities.analyze.languages import JAVASCRIPT
from workbench_agent.utilities.analyze.project_da_settings import (
    SECRET_MASK,
    ProjectDaSettings,
    limited_to_ecosystem,
    prepare_project_da_settings,
    render_project_settings,
    with_setting_on,
)


def _delta():
    return {
        "settings": {"da_gd_maven": "5", "da_os_type": ""},
        "languages": {
            "java": {
                "enabled": "",
                "settings": {"da_ds_test_dependencies": "1"},
                "managers": {
                    "gradle": {"enabled": "0", "settings": {}},
                    "maven": {"enabled": "", "settings": {"da_maven_profiles": "prod, ci"}},
                    "sbt": {"enabled": "", "settings": {}},
                },
            },
            "python": {"enabled": "0", "settings": {}, "managers": {}},
            "ruby": {"enabled": "", "settings": {}, "managers": {}},
        },
    }


class TestRenderProjectSettings:
    def test_renders_only_overrides_as_a_catalog(self):
        text, skipped = render_project_settings(_delta())
        doc = tomllib.loads(text)

        assert skipped == []
        assert doc["setting"] == [{"key": "da_gd_maven", "value": "5"}]
        java, python = doc["language"]
        assert java["id"] == "java"
        assert java["enabled"] == ""
        assert java["setting"] == [{"key": "da_ds_test_dependencies", "value": "1"}]
        assert java["ecosystem"] == [
            {"id": "gradle", "enabled": "0"},
            {
                "id": "maven",
                "enabled": "",
                "setting": [{"key": "da_maven_profiles", "value": "prod, ci"}],
            },
        ]
        assert python == {"id": "python", "enabled": "0"}

    def test_masked_secrets_are_skipped_and_named(self):
        delta = {
            "settings": {"da_proxy_password": SECRET_MASK, "da_gd_npm": "3"},
            "languages": {
                "java": {
                    "enabled": "",
                    "settings": {},
                    "managers": {
                        "maven": {"enabled": "", "settings": {"da_artifactory_token": SECRET_MASK}}
                    },
                }
            },
        }
        text, skipped = render_project_settings(delta)

        assert skipped == ["da_proxy_password", "java.maven.da_artifactory_token"]
        assert SECRET_MASK not in text
        assert tomllib.loads(text)["setting"] == [{"key": "da_gd_npm", "value": "3"}]
        assert "language" not in tomllib.loads(text)

    def test_nothing_to_apply(self):
        assert render_project_settings({"settings": {}, "languages": {}}) == (None, [])
        assert render_project_settings({"settings": {"da_gd_npm": ""}}) == (None, [])

    def test_values_are_escaped(self):
        text, _ = render_project_settings({"settings": {"da_ignore_folders": 'a "b"\\c\nd'}})
        assert tomllib.loads(text)["setting"][0]["value"] == 'a "b"\\c\nd'


def _params(**overrides):
    ns = argparse.Namespace(project_name="P", project_code=None)
    for key, value in overrides.items():
        setattr(ns, key, value)
    return ns


def _client(projects=None, fda=None):
    client = MagicMock()
    client.projects.list_projects.return_value = projects or [
        {"project_name": "P", "project_code": "P_1"}
    ]
    if isinstance(fda, Exception):
        client.projects.get_fda_settings.side_effect = fda
    else:
        client.projects.get_fda_settings.return_value = fda
    return client


class TestPrepareProjectDaSettings:
    def test_writes_private_file_for_saved_settings(self):
        client = _client(fda={"has_saved_config": True, "delta": _delta()})

        result = prepare_project_da_settings(client, _params())
        try:
            client.projects.get_fda_settings.assert_called_once_with("P_1")
            assert os.path.basename(result.path) == "fda-settings.toml"
            assert stat.S_IMODE(os.stat(result.path).st_mode) == 0o600
            with open(result.path, encoding="utf-8") as f:
                assert tomllib.loads(f.read())["setting"][0]["key"] == "da_gd_maven"
        finally:
            shutil.rmtree(result.directory)

    def test_uses_project_code_when_given(self):
        client = _client(fda={"has_saved_config": False})

        params = _params(project_name=None, project_code="C_9")
        assert prepare_project_da_settings(client, params) is None
        client.projects.get_information.assert_called_once_with("C_9")
        client.projects.get_fda_settings.assert_called_once_with("C_9")

    def test_new_project_has_nothing_to_apply(self):
        client = _client(projects=[{"project_name": "Other", "project_code": "O"}])

        assert prepare_project_da_settings(client, _params()) is None
        client.projects.get_fda_settings.assert_not_called()

    def test_no_saved_config(self):
        client = _client(fda={"has_saved_config": False, "legacy_flat_file": False})
        assert prepare_project_da_settings(client, _params()) is None

    def test_legacy_flat_file_warns(self, caplog):
        client = _client(fda={"has_saved_config": False, "legacy_flat_file": True})
        with caplog.at_level("WARNING", logger="workbench-agent"):
            assert prepare_project_da_settings(client, _params()) is None
        assert "older DA settings file" in caplog.text

    @pytest.mark.parametrize("error", [ApiError("no_valid_action"), ProjectNotFoundError("gone")])
    def test_fetch_errors_do_not_stop_the_run(self, caplog, error):
        client = _client(fda=error)
        with caplog.at_level("WARNING", logger="workbench-agent"):
            assert prepare_project_da_settings(client, _params()) is None
        assert "continuing without them" in caplog.text

    def test_only_secrets_saved(self, caplog):
        client = _client(
            fda={
                "has_saved_config": True,
                "delta": {"settings": {"da_proxy_password": SECRET_MASK}, "languages": {}},
            }
        )
        with caplog.at_level("WARNING", logger="workbench-agent"):
            assert prepare_project_da_settings(client, _params()) is None
        assert "da_proxy_password" in caplog.text


class TestNodeModules:
    KEY = "da_allow_node_modules_processing"

    @pytest.mark.parametrize(
        "files, excluded, expected",
        [
            (["tools/node_modules/a/package.json"], None, ["tools/node_modules"]),
            (["tools/node_modules/a/package.json"], "tools", []),
            (["node_modules/a/package.json", "package.json"], None, []),
            # The setting covers the whole project, so one with a manifest rules it out.
            (["a/node_modules/x", "b/node_modules/x", "b/package.json"], None, []),
        ],
    )
    def test_finds_folders_that_no_manifest_describes(self, tmp_path, files, excluded, expected):
        for name in files:
            (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / name).write_text("{}")
        assert (
            find_orphan_packages(str(tmp_path), JAVASCRIPT.installed_packages, excluded) == expected
        )

    def _read(self, settings):
        result = with_setting_on(settings, "da_allow_node_modules_processing")
        try:
            with open(result.path, "rb") as f:
                return tomllib.load(f)
        finally:
            shutil.rmtree(result.directory)

    def test_new_file(self):
        assert self._read(None) == {"setting": [{"key": self.KEY, "value": "1"}]}

    def test_workbench_settings_are_kept(self):
        settings = prepare_project_da_settings(
            _client(fda={"has_saved_config": True, "delta": _delta()}), _params()
        )
        before = tomllib.loads(Path(settings.path).read_text(encoding="utf-8"))
        after = self._read(settings)
        assert after["setting"].pop() == {"key": self.KEY, "value": "1"}
        assert after == before

    def test_value_from_workbench_wins(self):
        delta = {"settings": {}, "languages": {"javascript": {"settings": {self.KEY: "0"}}}}
        settings = prepare_project_da_settings(
            _client(fda={"has_saved_config": True, "delta": delta}), _params()
        )
        assert "setting" not in self._read(settings)


@pytest.mark.parametrize("chosen_in_workbench", [None, "maven, pypi"])
def test_one_ecosystem_replaces_the_choice_in_workbench(chosen_in_workbench):
    settings = None
    if chosen_in_workbench:
        delta = {"settings": {"supported_package_managers": chosen_in_workbench}}
        settings = prepare_project_da_settings(
            _client(fda={"has_saved_config": True, "delta": delta}), _params()
        )
    result = limited_to_ecosystem(settings, "npm")
    try:
        entries = tomllib.loads(Path(result.path).read_text(encoding="utf-8"))["setting"]
    finally:
        shutil.rmtree(result.directory)
    # FDA uses the last one.
    assert entries[-1] == {"key": "supported_package_managers", "value": "npm"}
