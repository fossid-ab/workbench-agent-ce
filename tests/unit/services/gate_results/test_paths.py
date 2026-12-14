"""Workbench paths made relative to the scanned checkout."""

import os

import pytest

from workbench_agent.services.gate_results.paths import repository_path


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "a.c").write_text("int a;\n")
    return os.path.realpath(root)


def test_regular_scan_path_is_unchanged(repo):
    assert repository_path("src/a.c", repo) == "src/a.c"


def test_dot_prefix_is_dropped(repo):
    assert repository_path("./src/a.c", repo) == "src/a.c"


def test_absolute_path_without_leading_slash_is_made_relative(repo):
    assert repository_path(repo.lstrip("/") + "/src/a.c", repo) == "src/a.c"


def test_hashed_folder_name_is_dropped_when_the_rest_exists(repo):
    assert repository_path("repo/src/a.c", repo) == "src/a.c"


def test_folder_named_like_the_root_is_kept_when_it_exists(repo):
    os.makedirs(os.path.join(repo, "repo", "src"))
    open(os.path.join(repo, "repo", "src", "a.c"), "w").close()
    assert repository_path("repo/src/a.c", repo) == "repo/src/a.c"


def test_unknown_path_is_unchanged(repo):
    assert repository_path("elsewhere/b.c", repo) == "elsewhere/b.c"
    assert repository_path("", repo) == ""


def test_default_root_is_the_working_directory(repo, monkeypatch):
    monkeypatch.chdir(repo)
    assert repository_path("./src/a.c") == "src/a.c"


def test_absolute_path_matches_the_root_through_a_symlink(repo, tmp_path):
    link = tmp_path / "link"
    link.symlink_to(repo)
    assert repository_path(str(link).lstrip("/") + "/src/a.c", repo) == "src/a.c"


def test_absolute_path_matches_the_root_case_insensitively_where_the_os_does(repo):
    stored = repo.lstrip("/").upper() + "/src/a.c"
    if not os.path.exists(os.sep + stored):
        pytest.skip("case-sensitive file system")
    assert repository_path(stored, repo) == "src/a.c"
