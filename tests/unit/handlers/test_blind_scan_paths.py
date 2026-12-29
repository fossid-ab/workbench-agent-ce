"""Paths that ``blind-scan`` sends to Workbench."""

import json
import sys

import pytest

TOOLBOX = ("--fossid-toolbox-path", sys.executable)


@pytest.mark.parametrize("path", ["app", "./app/", "../{parent}/app", "{absolute}"])
def test_paths_are_relative_to_the_project(workbench, monkeypatch, path):
    parent = workbench.source.parent
    monkeypatch.chdir(parent)
    path = path.format(parent=parent.name, absolute=workbench.source)
    assert workbench.run("blind-scan", "--path", path, *TOOLBOX) is True
    ((_, hashes),) = workbench.uploads
    assert json.loads(hashes)["path"] == "main.c"


def test_a_hash_file_of_the_user_is_not_changed(workbench, tmp_path):
    own = tmp_path / "own.fossid"
    entry = {"path": f"{workbench.source}/main.c", "size": 1, "hashes_ffm": []}
    own.write_text(json.dumps(entry) + "\n")
    before = own.read_bytes()
    assert workbench.run("blind-scan", "--path", str(own)) is True
    assert workbench.uploads == [("own.fossid", before)]
    assert own.read_bytes() == before
