"""Tests for analyze first-party strategies."""

import os
import shutil
import zipfile

import pytest

from workbench_agent.utilities.analyze.first_party import (
    FirstPartyStrategy,
    path_exclusion_names,
    resolve_first_party,
    stage_filtered_tree,
)
from workbench_agent.utilities.upload_data_prep import prepare_scan_target


def test_path_exclusion_names_include_defaults_and_user():
    names = path_exclusion_names("foo,bar")
    assert "foo" in names
    assert "bar" in names
    assert ".git" in names
    # Common package names are only skipped by location.
    assert not names & {"target", "build", "dist", "out"}


def test_resolve_path_upload_uses_project_root(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.java").write_text("class A {}")
    resolved = resolve_first_party(
        strategy=FirstPartyStrategy.PATH,
        project_path=str(tmp_path),
        sources_sidecar=None,
        user_excludes=None,
        blind_scan=False,
    )
    assert resolved.scan_root == str(tmp_path)
    assert resolved.owned is False
    assert resolved.archive_exclusions is not None
    assert resolved.folder_rules


def test_stage_filtered_tree_skips_excluded_dirs(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.java").write_text("class A {}")
    (tmp_path / "target").mkdir()
    (tmp_path / "target" / "A.class").write_text("bytes")

    staged = stage_filtered_tree(str(tmp_path), {"target", ".git"})
    assert staged is not None
    assert os.path.isfile(os.path.join(staged, "src", "A.java"))
    assert not os.path.exists(os.path.join(staged, "target", "A.class"))
    shutil.rmtree(staged, ignore_errors=True)


def _tree(root, *files):
    for name in files:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name)
    return root


def _scanned(project, *, blind_scan, exclude=None):
    """Files that reach the source scan, and the folders reported as skipped."""
    sources = resolve_first_party(
        strategy=FirstPartyStrategy.PATH,
        project_path=str(project),
        sources_sidecar=None,
        user_excludes=exclude,
        blind_scan=blind_scan,
    )
    if blind_scan:
        root = sources.scan_root
        try:
            files = {
                os.path.relpath(os.path.join(folder, name), root).replace(os.sep, "/")
                for folder, _, names in os.walk(root)
                for name in names
            }
        finally:
            shutil.rmtree(root, ignore_errors=True)
    else:
        with prepare_scan_target(
            sources.scan_root,
            exclusions=sources.archive_exclusions,
            folder_rules=sources.folder_rules,
            skipped=sources.skipped,
        ) as archive:
            with zipfile.ZipFile(archive) as zipped:
                files = set(zipped.namelist())
    return files, {(s.path.replace(os.sep, "/"), s.reason) for s in sources.skipped}


@pytest.mark.parametrize("blind_scan", [False, True], ids=["upload", "blind"])
class TestSourceScanFolders:
    def test_maven_output_is_skipped_and_packages_are_kept(self, tmp_path, blind_scan):
        _tree(
            tmp_path,
            "pom.xml",
            "core/pom.xml",
            "core/target/core.jar",
            "core/src/main/java/com/acme/target/Goal.java",
            "core/src/main/java/com/acme/build/Planner.java",
            ".mvn/wrapper/maven-wrapper.jar",
            ".mvn/extensions.xml",
        )
        files, skipped = _scanned(tmp_path, blind_scan=blind_scan)

        assert files == {
            "pom.xml",
            "core/pom.xml",
            "core/src/main/java/com/acme/target/Goal.java",
            "core/src/main/java/com/acme/build/Planner.java",
            ".mvn/extensions.xml",
        }
        assert skipped == {("core/target", "Maven output"), (".mvn/wrapper", "Maven wrapper")}

    @pytest.mark.parametrize("build_file", ["build.gradle", "settings.gradle.kts"])
    def test_gradle_output_and_wrapper(self, tmp_path, blind_scan, build_file):
        _tree(
            tmp_path,
            build_file,
            "build/libs/app.jar",
            ".gradle/cache.bin",
            "gradle/wrapper/gradle-wrapper.jar",
            "gradle/libs/foo.jar",
            "src/main/java/com/acme/build/Planner.java",
        )
        files, skipped = _scanned(tmp_path, blind_scan=blind_scan)

        assert files == {
            build_file,
            "gradle/libs/foo.jar",
            "src/main/java/com/acme/build/Planner.java",
        }
        assert skipped == {
            ("build", "Gradle output"),
            ("gradle/wrapper", "Gradle wrapper"),
            (".gradle", "Gradle cache"),
        }

    def test_folders_without_a_build_file_are_kept(self, tmp_path, blind_scan):
        names = {"build/a.c", "dist/jquery.js", "out/b.c", "target/c.c", "gradle/wrapper/d.jar"}
        files, skipped = _scanned(_tree(tmp_path, *names), blind_scan=blind_scan)

        assert files == names
        assert skipped == set()

    def test_user_exclude_is_reported(self, tmp_path, blind_scan):
        _tree(tmp_path, "a.c", "docs/x.md", "node_modules/m/i.js")
        files, skipped = _scanned(tmp_path, blind_scan=blind_scan, exclude="docs")

        assert files == {"a.c"}
        assert skipped == {("docs", "--exclude"), ("node_modules", "installed packages")}

    @pytest.mark.parametrize("parent", ["build", "target", ".vscode", "node_modules"])
    def test_folders_above_the_project_do_not_matter(self, tmp_path, blind_scan, parent):
        project = _tree(tmp_path / parent / "app", "pom.xml", "src/A.java")
        files, _ = _scanned(project, blind_scan=blind_scan)

        assert files == {"pom.xml", "src/A.java"}


def test_gitignored_folder_is_reported(tmp_path):
    _tree(tmp_path, "a.c", "third_party/b.c")
    (tmp_path / ".gitignore").write_text("third_party/\n")
    files, skipped = _scanned(tmp_path, blind_scan=False)

    assert files == {"a.c", ".gitignore"}
    assert skipped == {("third_party", ".gitignore")}
