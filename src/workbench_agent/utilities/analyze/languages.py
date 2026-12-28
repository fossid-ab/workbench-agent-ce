"""Language rules for the ``analyze`` command.

A build tool plugin (``ecosystems/``) says how dependencies are resolved. A
language says what its source tree looks like, whichever build tool is used:
which folders and files are output or installed packages, and whether its
imports can be searched. All languages apply to every run, so mixed and
``--buildless`` projects are covered.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional, Set, Tuple

from workbench_agent.utilities.upload_data_prep import FolderRule

_GRADLE_SETTINGS = ("settings.gradle", "settings.gradle.kts")
_GRADLE_FILES = ("build.gradle", "build.gradle.kts", *_GRADLE_SETTINGS)
_DOTNET_PROJECTS = ("*.csproj", "*.vbproj", "*.fsproj")


@dataclass(frozen=True)
class Language:
    """What ``analyze`` knows about the source tree of one language."""

    name: str
    label: str
    #: Dependency manifests and lock files. ``*`` patterns are accepted.
    manifests: Tuple[str, ...] = ()
    #: Folders that are build output or installed packages.
    folder_rules: Tuple[FolderRule, ...] = ()
    #: Files that are not part of the application, as a name or ``*.ext``.
    file_patterns: Tuple[str, ...] = ()
    #: Source files whose imports can be searched. Empty: not supported.
    import_suffixes: Tuple[str, ...] = ()
    #: FDA setting that turns on import search for this language.
    import_setting: Optional[str] = None
    #: purl type of this language's packages, e.g. ``pypi``.
    purl_type: Optional[str] = None


JAVA = Language(
    name="java",
    label="Java",
    manifests=(
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "gradle.lockfile",
        "build.sbt",
        "ivy.xml",
    ),
    folder_rules=(
        FolderRule("target", ("pom.xml",), "Maven output"),
        # Wrappers do not ship, and a file scan matches gradle-wrapper.jar as
        # an unrelated component.
        FolderRule(os.path.join(".mvn", "wrapper"), ("pom.xml",), "Maven wrapper"),
        FolderRule("build", _GRADLE_FILES, "Gradle output"),
        # A subproject can be configured by its parent and have no build file.
        FolderRule("build", ("src",), "Gradle output", under=_GRADLE_SETTINGS),
        FolderRule(os.path.join("gradle", "wrapper"), _GRADLE_FILES, "Gradle wrapper"),
        FolderRule(".gradle", (), "Gradle cache"),
        FolderRule("target", ("build.sbt",), "sbt output"),
        FolderRule("target", ("src",), "sbt output", under=("build.sbt",)),
        FolderRule(os.path.join("project", "target"), ("build.sbt",), "sbt output"),
        FolderRule(os.path.join("project", "project"), ("build.sbt",), "sbt output"),
    ),
    # Wrapper scripts are in thousands of projects and match unrelated ones.
    file_patterns=("mvnw", "mvnw.cmd", "gradlew", "gradlew.bat"),
    purl_type="maven",
)

# ``dist``, ``build`` and ``out`` are kept: beside a package.json they are often
# the published files of a copied library, which nothing else would report.
JAVASCRIPT = Language(
    name="javascript",
    label="JavaScript",
    manifests=(
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bower.json",
    ),
    folder_rules=(
        FolderRule("bower_components", ("bower.json",), "installed packages"),
        FolderRule(os.path.join(".yarn", "cache"), ("yarn.lock",), "installed packages"),
        FolderRule(".next", ("package.json",), "Next.js output"),
        FolderRule(".nuxt", ("package.json",), "Nuxt output"),
    ),
    purl_type="npm",
)

_PYTHON_PROJECTS = ("pyproject.toml", "setup.py", "setup.cfg")

PYTHON = Language(
    name="python",
    label="Python",
    manifests=(
        "pyproject.toml",
        "requirements.txt",
        "setup.py",
        "setup.cfg",
        "Pipfile",
        "Pipfile.lock",
        "poetry.lock",
        "uv.lock",
    ),
    folder_rules=(
        FolderRule("*", (), "installed packages", containing=("pyvenv.cfg", "conda-meta")),
        FolderRule("dist", _PYTHON_PROJECTS, "Python output", containing=("*.whl", "*.tar.gz")),
        # setuptools output. A package can also be named "build".
        FolderRule("build", _PYTHON_PROJECTS, "Python output", containing=("lib", "bdist.*")),
        FolderRule("*.egg-info", (), "Python output", containing=("PKG-INFO",)),
        FolderRule(".eggs", (), "installed packages"),
        FolderRule(".tox", (), "installed packages"),
        FolderRule(".nox", (), "installed packages"),
        FolderRule(".mypy_cache", (), "Python cache"),
        FolderRule(".pytest_cache", (), "Python cache"),
        FolderRule(".ruff_cache", (), "Python cache"),
    ),
    import_suffixes=(".py",),
    import_setting="da_py_import_search",
    purl_type="pypi",
)

GO = Language(
    name="go",
    label="Go",
    manifests=("go.mod", "go.sum"),
    folder_rules=(
        # Written by "go mod vendor". A vendor folder without it is hand-made.
        FolderRule("vendor", ("go.mod",), "installed packages", containing=("modules.txt",)),
    ),
    import_suffixes=(".go",),
    import_setting="da_go_import_search",
    purl_type="golang",
)

RUST = Language(
    name="rust",
    label="Rust",
    manifests=("Cargo.toml", "Cargo.lock"),
    folder_rules=(FolderRule("target", ("Cargo.toml",), "Cargo output"),),
    purl_type="cargo",
)

DOTNET = Language(
    name="dotnet",
    label=".NET",
    manifests=(*_DOTNET_PROJECTS, "packages.config", "packages.lock.json"),
    folder_rules=(
        FolderRule("bin", _DOTNET_PROJECTS, ".NET output"),
        FolderRule("obj", _DOTNET_PROJECTS, ".NET output"),
        FolderRule("packages", ("*.sln", "*.slnx"), "installed packages", containing=("*.*",)),
    ),
    purl_type="nuget",
)

# Archives and shared libraries are kept: they can be third-party binaries. So
# are CMake build trees, which can hold sources downloaded by FetchContent.
C_CPP = Language(
    name="c-cpp",
    label="C/C++",
    manifests=("conanfile.txt", "conanfile.py", "conan.lock", "vcpkg.json"),
    folder_rules=(FolderRule("CMakeFiles", (), "CMake output"),),
    file_patterns=("*.o", "*.lo"),
)

PHP = Language(
    name="php",
    label="PHP",
    manifests=("composer.json", "composer.lock"),
    folder_rules=(
        FolderRule(
            "vendor",
            ("composer.json",),
            "installed packages",
            containing=(os.path.join("composer", "installed.json"),),
        ),
    ),
    purl_type="composer",
)

RUBY = Language(
    name="ruby",
    label="Ruby",
    manifests=("Gemfile", "Gemfile.lock"),
    folder_rules=(
        FolderRule(os.path.join("vendor", "bundle"), ("Gemfile",), "installed packages"),
    ),
    purl_type="gem",
)

LANGUAGES: Tuple[Language, ...] = (
    JAVA,
    JAVASCRIPT,
    PYTHON,
    GO,
    RUST,
    DOTNET,
    C_CPP,
    PHP,
    RUBY,
)


def all_folder_rules() -> Tuple[FolderRule, ...]:
    """Folders every source scan of a project tree leaves out."""
    return tuple(rule for language in LANGUAGES for rule in language.folder_rules)


def all_file_patterns() -> Set[str]:
    """Files every source scan of a project tree leaves out."""
    return {pattern for language in LANGUAGES for pattern in language.file_patterns}


def import_search_languages() -> Tuple[Language, ...]:
    """Languages whose imports can be searched."""
    return tuple(language for language in LANGUAGES if language.import_suffixes)
