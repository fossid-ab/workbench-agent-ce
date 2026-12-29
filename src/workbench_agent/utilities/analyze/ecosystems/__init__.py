"""Register all ``analyze`` ecosystem plugins."""

from workbench_agent.utilities.analyze.ecosystems.bazel import BAZEL
from workbench_agent.utilities.analyze.ecosystems.gradle import GRADLE
from workbench_agent.utilities.analyze.ecosystems.make import MAKE
from workbench_agent.utilities.analyze.ecosystems.maven import MAVEN

__all__ = ["BAZEL", "GRADLE", "MAKE", "MAVEN"]
