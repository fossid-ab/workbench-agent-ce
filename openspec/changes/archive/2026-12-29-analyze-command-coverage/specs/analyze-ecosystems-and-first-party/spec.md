# Spec Delta

## REMOVED Requirements

### Requirement: Ecosystem plugin registry
**Reason**: It mixed the contract for every build tool with the rules for Bazel and Maven.
**Migration**: The contract is "Registered analyzers" and "Build tool detection" below. The rules are in `analyze-bazel` and `analyze-maven`.

## ADDED Requirements

### Requirement: Registered analyzers
Each build tool SHALL be a registered analyzer that provides its build files, options, Toolbox request, report check and first-party strategy. Its behavior MUST be specified in its own capability, `analyze-<build tool>`. The handler MUST stay generic.

#### Scenario: Several problems
- **WHEN** an analyzer finds a missing option and an unsupported host
- **THEN** one `ValidationError` names both

#### Scenario: Required option is missing
- **WHEN** an analyzer requires an option and it is not passed
- **THEN** validation raises `ValidationError` before Toolbox starts

### Requirement: Build tool detection
When `--ecosystem` is omitted, CE SHALL detect the build tool from the registered build files at the root of `--path`. An analyzer MAY require more than its build file, and MAY step back when another one matches. With no build, the manifests SHALL be analyzed as with `--buildless`; if build tool options were passed, validation MUST fail instead.

#### Scenario: One build tool
- **WHEN** the directory has the build file of one registered analyzer
- **THEN** that analyzer is used and its name is printed

#### Scenario: Only manifests
- **WHEN** the directory has only `package.json`
- **THEN** the manifest is analyzed without a build tool, and the output says that no build was found

#### Scenario: Build options without a build
- **WHEN** `--gradle-project :app` is passed and there is no Gradle build
- **THEN** validation raises `ValidationError`

### Requirement: Several build tools
When several build tools are detected, CE MUST name them and choose the one whose options were passed, else the first of Maven, Gradle, Bazel and make. Maven and Gradle MUST run together when both are found. A build that was found but not run MUST be a coverage gap.

#### Scenario: Maven and Gradle
- **WHEN** the directory has `pom.xml` and `build.gradle`
- **THEN** one Toolbox run lets each resolve its own build

#### Scenario: Maven and Bazel
- **WHEN** the directory has `pom.xml` and `MODULE.bazel`, and no option is passed
- **THEN** Maven runs, and the Bazel build is a coverage gap

### Requirement: Build before the analysis
`analyze` SHALL accept `--install` to let the build tool build the project before the graph is read, and SHALL accept `--force-pipeline-build` as another name for it.

#### Scenario: Old name
- **WHEN** `analyze -e maven --force-pipeline-build` is run
- **THEN** it behaves the same as `--install`

### Requirement: Minimum Toolbox version per build tool
An analyzer MAY need a later Toolbox than `toolbox-runtime` does. `analyze` SHALL check it before the Toolbox run and name the build tool, the needed version and the one found.

#### Scenario: Toolbox too old
- **WHEN** the analyzer needs 1.8.14 and Toolbox is 1.8.6
- **THEN** `analyze` raises `ProcessError` that names both versions

### Requirement: Build tool options with buildless
`--buildless` MUST be rejected with any option that applies only to a build tool, for every registered analyzer.

#### Scenario: Build tool path
- **WHEN** `analyze --buildless --maven-path ./mvnw` is run
- **THEN** validation raises `ValidationError` that names both options
