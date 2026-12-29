# analyze-maven Specification

## Purpose
Define how `analyze` handles a Maven project. General behavior is in `analyze-command` and `analyze-ecosystems-and-first-party`.

## Requirements

### Requirement: Maven project
Maven MUST be detected by `pom.xml`, need no other option, and use the path first-party strategy. All reactor modules under `--path` SHALL be analyzed.

#### Scenario: Default run
- **WHEN** `analyze` runs in a directory with `pom.xml` and no other build tool
- **THEN** Maven resolves the dependencies and the tree under `--path` is the source scan

#### Scenario: Maven with other manifests
- **WHEN** the project also has `web/package.json` and `-e` is omitted
- **THEN** the npm packages are in the same scan, resolved by the Knowledge Base

### Requirement: Maven executable
Without `--maven-path`, `analyze` SHALL use the wrapper in the project directory when there is one, and `mvn` on the `PATH` otherwise. On Windows it MUST look for `mvnw.cmd` before `mvnw`. When Maven cannot start, the message SHALL suggest to check the build and `JAVA_HOME`.

#### Scenario: Wrapper present
- **WHEN** the project has `mvnw` and `--maven-path` is not set
- **THEN** Toolbox is asked to run `./mvnw`

#### Scenario: No Java
- **WHEN** `./mvnw --version` fails
- **THEN** a warning suggests to check the build and `JAVA_HOME`, and the manifests are read instead, or `analyze` fails with `--no-buildless-fallback`

### Requirement: Maven output
The source scan SHALL skip `target` and `.mvn/wrapper` when they are next to a `pom.xml`, and MUST scan any other folder named `target`.

#### Scenario: Module output
- **WHEN** the project has `core/pom.xml` and `core/target/`
- **THEN** `core/target` is skipped

#### Scenario: Package named target
- **WHEN** the project has `core/src/main/java/com/acme/target/Goal.java`
- **THEN** the file is scanned

### Requirement: Failed Maven module
When Maven cannot resolve a reactor module, `analyze` SHALL name the module and read the manifests instead. With `--no-buildless-fallback` it MUST stop before it changes Workbench. When the FDA settings allow the run to continue, the module MUST be a coverage gap.

#### Scenario: Default settings
- **WHEN** module `bad` cannot be resolved
- **THEN** a warning and a gap name `bad` and the cause, and the manifests are read instead

#### Scenario: Settings allow it
- **WHEN** `da_pipeline_on_module_failure = warn` is set
- **THEN** the other modules are imported and `bad` is listed under "Not covered"
