"""Tests for the language rules, on trees laid out the way each build tool leaves them."""

import os

import pytest

from workbench_agent.utilities.analyze.first_party import (
    FirstPartyStrategy,
    path_exclusion_names,
    resolve_first_party,
)
from workbench_agent.utilities.analyze.languages import (
    LANGUAGES,
    all_folder_rules,
    import_search_languages,
)
from workbench_agent.utilities.upload_data_prep import UploadArchivePrep, walk_source_tree


def _create(root, *files):
    for name in files:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")


def _scan(root):
    skipped = []
    tree = walk_source_tree(str(root), path_exclusion_names(), all_folder_rules(), skipped)
    kept = {path.replace(os.sep, "/") for path, included in tree if included}
    return kept, {folder.path.replace(os.sep, "/"): folder.reason for folder in skipped}


# (files of the built project, skipped folders with their reason)
BUILT_TREES = {
    "maven": (
        ["pom.xml", "target/app.jar", "src/main/java/target/Goal.java", ".mvn/wrapper/w.jar"],
        {"target": "Maven output", ".mvn/wrapper": "Maven wrapper"},
    ),
    "gradle": (
        [
            "settings.gradle.kts",
            "app/build.gradle.kts",
            "app/build/libs/app.jar",
            "app/src/main/java/com/acme/build/Planner.java",
            "nobuildfile/src/main/java/A.java",
            "nobuildfile/build/classes/A.class",
            "gradle/wrapper/gradle-wrapper.jar",
            "gradle/libs/foo.jar",
            ".gradle/8/cache.bin",
        ],
        {
            "app/build": "Gradle output",
            "nobuildfile/build": "Gradle output",
            "gradle/wrapper": "Gradle wrapper",
            ".gradle": "Gradle cache",
        },
    ),
    "sbt": (
        [
            "build.sbt",
            "src/main/scala/target/Goal.scala",
            "target/scala-3/app.jar",
            "project/build.properties",
            "project/target/x.class",
            "core/src/main/scala/A.scala",
            "core/target/a.class",
        ],
        {"target": "sbt output", "project/target": "sbt output", "core/target": "sbt output"},
    ),
    "python": (
        [
            "pyproject.toml",
            "app/build/render.py",
            "build/lib/app/a.py",
            "dist/app-1.0-py3-none-any.whl",
            "myenv/pyvenv.cfg",
            "myenv/lib/python3/site-packages/requests/api.py",
            "app.egg-info/PKG-INFO",
            ".tox/py/a.py",
        ],
        {
            "build": "Python output",
            "dist": "Python output",
            "myenv": "installed packages",
            "app.egg-info": "Python output",
            ".tox": "installed packages",
        },
    ),
    "go": (
        ["go.mod", "internal/build/a.go", "vendor/modules.txt", "vendor/github.com/a/b/b.go"],
        {"vendor": "installed packages"},
    ),
    "rust": (
        ["Cargo.toml", "src/target/mod.rs", "target/debug/app"],
        {"target": "Cargo output"},
    ),
    "dotnet": (
        ["App/App.csproj", "App/Program.cs", "App/bin/Debug/App.dll", "App/obj/a.json"],
        {"App/bin": ".NET output", "App/obj": ".NET output"},
    ),
    "php": (
        ["composer.json", "index.php", "vendor/composer/installed.json", "vendor/a/b/b.php"],
        {"vendor": "installed packages"},
    ),
    "javascript": (
        ["package.json", "src/index.js", "node_modules/a/index.js", ".next/server/a.js"],
        {"node_modules": "installed packages", ".next": "Next.js output"},
    ),
}


@pytest.mark.parametrize("name", BUILT_TREES)
def test_built_tree(tmp_path, name):
    files, expected = BUILT_TREES[name]
    _create(tmp_path, *files)

    kept, skipped = _scan(tmp_path)

    assert skipped == expected
    assert kept == {
        path for path in files if not any(path.startswith(folder + "/") for folder in expected)
    }


@pytest.mark.parametrize(
    "files",
    [
        # Same folder names, but nothing says that they are output.
        ["build/planner.py", "dist/a.js", "target/a.rs", "bin/run.sh", "obj/model.c"],
        # A package named "build" in the root of a Python project.
        ["pyproject.toml", "build/__init__.py", "build/env.py"],
        # The published files of a copied library.
        ["vendor/jquery/package.json", "vendor/jquery/dist/jquery.js"],
        # A vendor folder that no package manager wrote.
        ["go.mod", "vendor/libx/x.go"],
        ["composer.json", "vendor/libx/x.php"],
    ],
)
def test_third_party_and_own_source_is_kept(tmp_path, files):
    _create(tmp_path, *files)
    kept, skipped = _scan(tmp_path)
    assert kept == set(files)
    assert skipped == {}


def test_object_files_are_skipped_and_libraries_kept(tmp_path):
    _create(tmp_path, "main.c", "main.o", "x.lo", "vendor/libfoo.a", "libbar.so")
    kept, _ = _scan(tmp_path)
    assert kept == {"main.c", "vendor/libfoo.a", "libbar.so"}


def test_wrapper_scripts_are_skipped(tmp_path):
    _create(tmp_path, "gradlew", "gradlew.bat", "mvnw", "mvnw.cmd", "run.sh")
    assert _scan(tmp_path)[0] == {"run.sh"}


def test_cmake_build_folder_with_downloaded_sources_is_kept(tmp_path):
    _create(tmp_path, "CMakeLists.txt", "out/_deps/fmt-src/fmt.cc", "out/CMakeFiles/a.txt")
    kept, skipped = _scan(tmp_path)
    assert "out/_deps/fmt-src/fmt.cc" in kept
    assert skipped == {"out/CMakeFiles": "CMake output"}


def test_blind_scan_covers_the_same_files_as_an_upload(tmp_path):
    project = tmp_path / "p"
    _create(project, "a.c", "secret/key.txt", "libs/a.jar", "libs/keep.jar", "Cargo.toml")
    _create(project, "target/debug/app")
    (project / ".gitignore").write_text("secret/\n*.jar\n!libs/keep.jar\n")

    resolved = resolve_first_party(
        strategy=FirstPartyStrategy.PATH,
        project_path=str(project),
        sources_sidecar=None,
        blind_scan=True,
    )

    staged = {
        os.path.relpath(os.path.join(root, name), resolved.scan_root).replace(os.sep, "/")
        for root, _, names in os.walk(resolved.scan_root)
        for name in names
    }
    assert staged == {"a.c", "libs/keep.jar", "Cargo.toml", ".gitignore"}
    assert {(s.path, s.reason) for s in resolved.skipped} == {
        ("secret", ".gitignore"),
        ("target", "Cargo output"),
    }


@pytest.mark.parametrize(
    "patterns, path, is_dir, excluded",
    [
        (["build/", "!**/src/main/**/build/"], "app/src/main/java/a/build", True, False),
        (["build/", "!**/src/main/**/build/"], "app/build", True, True),
        (["*.jar", "!libs/*.jar"], "libs/a.jar", False, False),
        (["*.jar", "!libs/*.jar"], "other/a.jar", False, True),
        (["*.jar", "!gradle-wrapper.jar"], "gradle/wrapper/gradle-wrapper.jar", False, False),
        # The last matching pattern decides.
        (["!keep.log", "*.log"], "keep.log", False, True),
    ],
)
def test_gitignore_exceptions(patterns, path, is_dir, excluded):
    assert UploadArchivePrep._is_excluded_by_gitignore(path, patterns, is_dir) is excluded


def test_languages_are_consistent():
    assert len({language.name for language in LANGUAGES}) == len(LANGUAGES)
    assert [language.name for language in import_search_languages()] == ["python", "go"]
    assert all(lang.import_setting and lang.purl_type for lang in import_search_languages())
