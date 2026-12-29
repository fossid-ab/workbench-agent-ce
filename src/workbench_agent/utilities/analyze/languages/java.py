"""Java and the other JVM languages."""

import os

from workbench_agent.utilities.analyze.languages.language import Language
from workbench_agent.utilities.upload_data_prep import FolderRule

_GRADLE_SETTINGS = ("settings.gradle", "settings.gradle.kts")
_GRADLE_FILES = ("build.gradle", "build.gradle.kts", *_GRADLE_SETTINGS)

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
