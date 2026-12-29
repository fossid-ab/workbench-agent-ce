"""Paths that ``blind-scan`` sends to Workbench."""

import json
import os
from unittest.mock import MagicMock, patch

import pytest

from workbench_agent.cli.parser import parse_cmdline_args
from workbench_agent.handlers.blind_scan import handle_blind_scan

HANDLER = "workbench_agent.handlers.blind_scan"
CONNECTION = ["--api-url", "https://wb.example/api.php", "--api-user", "u", "--api-token", "t"]


def _entry(path):
    return json.dumps({"path": path, "size": 1, "hashes_ffm": []}) + "\n"


@pytest.fixture
def uploaded_paths(tmp_path, monkeypatch):
    """Run the command and return the paths in the uploaded file."""
    (tmp_path / "app" / "src").mkdir(parents=True)
    monkeypatch.chdir(tmp_path / "app")
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    generated = tmp_path / "generated.fossid"

    def generate_hashes(path, **_options):
        # Toolbox writes paths the way its argument is written.
        generated.write_text(_entry(f"{path}/main.c") + _entry(f"{path}/lib/a.c"))
        return str(generated)

    def run(path):
        uploaded = []

        def upload(_scan_code, file_path):
            with open(file_path, encoding="utf-8") as stream:
                uploaded.extend(json.loads(line)["path"] for line in stream)

        client = MagicMock()
        client.scan_content.upload_scan_target.side_effect = upload
        target = ["--project-name", "P", "--scan-name", "S", "--path", path]
        params = parse_cmdline_args(["blind-scan", *CONNECTION, *target])
        with (
            patch(f"{HANDLER}.resolve_fossid_toolbox_path", return_value="/toolbox"),
            patch(f"{HANDLER}.ToolboxWrapper") as wrapper,
            patch(f"{HANDLER}.find_or_create_project_and_scan", return_value=("P", "S", True)),
            patch(f"{HANDLER}.execute_scan_workflow", return_value=True),
        ):
            wrapper.return_value.generate_hashes.side_effect = generate_hashes
            assert handle_blind_scan(client, params) is True
        assert not generated.exists()
        return uploaded

    return run


@pytest.mark.parametrize("path", ["src", "./src/", "../app/src", "ABSOLUTE"])
def test_paths_are_relative_to_the_project(uploaded_paths, path):
    path = os.path.abspath("src") if path == "ABSOLUTE" else path
    assert uploaded_paths(path) == ["main.c", "lib/a.c"]


def test_a_hash_file_of_the_user_is_not_changed(uploaded_paths, tmp_path):
    own = tmp_path / "own.fossid"
    own.write_text(_entry(f"{tmp_path}/app/src/main.c"))
    before = own.read_bytes()
    assert uploaded_paths(str(own)) == [f"{tmp_path}/app/src/main.c"]
    assert own.read_bytes() == before
