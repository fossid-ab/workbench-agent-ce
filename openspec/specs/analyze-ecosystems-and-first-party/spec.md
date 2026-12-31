# analyze-ecosystems-and-first-party Specification

## Purpose
Select an analyze ecosystem plugin, validate its required flags, and choose which first-party files are knowledge-base scanned before the Toolbox dependency graph is imported.

## Requirements

### Requirement: Buildless overrides ecosystem strategy
`--buildless` SHALL force the path first-party strategy and MUST NOT require an ecosystem plugin.

#### Scenario: Buildless Maven tree
- **WHEN** `analyze --buildless` points at a tree without a registered ecosystem
- **THEN** Toolbox manifest scanning still runs and first-party selection uses the project path

### Requirement: One ecosystem with buildless
With `--buildless`, `--ecosystem` SHALL limit the analysis to the manifests of that package manager, in place of the package managers chosen in the Workbench project. When none of its manifests were found, `analyze` MUST raise `ProcessError` before it changes Workbench. A Toolbox without `--project-settings` MUST give a warning and read all manifests.

#### Scenario: npm in a mixed project
- **WHEN** `analyze --buildless -e npm` runs on a project with `pom.xml` and `package.json`
- **THEN** only the npm dependencies are imported

#### Scenario: Unknown name
- **WHEN** `-e javascript` matches no manifest
- **THEN** `analyze` fails, the message names the value, and earlier results in Workbench are kept

### Requirement: First-party strategies
`resolve_first_party` SHALL support sidecar, path, and none. Sidecar MUST stage files named by the Toolbox source list into an owned temporary directory. Path upload MUST scan the project path with archive exclusions. Path blind-scan MUST stage a filtered tree so hashes include only the selected files. None, or a sidecar list with no files, MUST return no scan root.

#### Scenario: Sidecar list is empty
- **WHEN** the sidecar strategy produces no first-party files
- **THEN** `analyze` skips the KB scan and imports the dependency graph only

#### Scenario: Owned staging directory
- **WHEN** sidecar resolution creates a temporary tree
- **THEN** `analyze` deletes that tree after success or failure

### Requirement: Dependency-analysis-only shortcut
`--dependency-analysis-only` SHALL skip first-party discovery and the KB scan. The command MUST still import the Toolbox dependency report.

#### Scenario: Dependencies only
- **WHEN** `analyze --dependency-analysis-only` completes Toolbox analysis
- **THEN** no source upload or hash upload occurs and the dependency report is imported

### Requirement: Combined summary
After the optional KB scan and dependency import, `analyze` SHALL print one analysis summary through `print_analysis_summary`. The summary MUST record whether a KB scan ran and whether dependency import was waited for.

#### Scenario: No-wait import
- **WHEN** dependency import is started with `--no-wait`
- **THEN** the summary records that dependency import was not waited for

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

### Requirement: Detected build that cannot run
When a detected build tool cannot be used as called, such as Bazel without a target or make outside Linux, the error MUST say that `--buildless` reads the manifests instead. It MUST NOT say so when `--ecosystem` or a build option was given.

#### Scenario: Bazel without a target
- **WHEN** `analyze` detects `MODULE.bazel` and `--bazel-target` is missing
- **THEN** the error names `--bazel-target` and `--buildless`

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
