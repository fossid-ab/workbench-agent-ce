# Spec Delta

## MODIFIED Requirements

### Requirement: Dependency-analysis modes
`analyze` SHALL let the build tool resolve its own build by default, and SHALL scan manifests when `--buildless` is set or a Maven or Gradle build failed. For every ecosystem except Bazel it MUST use Toolbox manager mode. Without `--ecosystem`, manifests outside the build MUST be resolved against the Knowledge Base in the same report; with `--ecosystem`, only that build is analyzed. Bazel MUST use pipeline mode, and MUST emit the first-party source sidecar only when a KB scan will run. With a Toolbox older than 1.8.14, it SHALL use pipeline mode and say that other manifests are not analyzed. All modes MUST honor `--fossid-conf-path` and `--da-timeout`, whose default is 3600 seconds. Success MUST produce `analyzer-result.json` under a temporary Toolbox output directory.

#### Scenario: Mixed repository
- **WHEN** `analyze` runs without `-e` on a Maven project with an npm frontend
- **THEN** Maven resolves its modules, the Knowledge Base resolves the frontend, and one report has both

#### Scenario: One build only
- **WHEN** `analyze -e maven` runs on the same project
- **THEN** only the Maven build is analyzed and the user is told which manifests were left out

#### Scenario: Buildless analysis
- **WHEN** `analyze` is invoked with `--buildless`
- **THEN** Toolbox scans manifests instead of running the build tool

#### Scenario: Sidecar emission
- **WHEN** Bazel is analyzed and a KB scan will follow
- **THEN** Toolbox runs in pipeline mode and is asked to emit the first-party source sidecar

#### Scenario: Dependency-analysis-only skips sidecar emit
- **WHEN** `analyze --dependency-analysis-only` runs on a Bazel project
- **THEN** Toolbox is not asked to emit the first-party source sidecar

#### Scenario: Older Toolbox
- **WHEN** `analyze` runs on a Maven project with Toolbox 1.8.6
- **THEN** Toolbox runs in pipeline mode and one line says that other manifests are not analyzed

## ADDED Requirements

### Requirement: Resolver keys in a repository settings file
A `fossid-settings.toml` at the root of the analyzed directory that sets any `da_resolver` key at any depth MUST NOT be passed to Toolbox. The agent SHALL log a warning that names the keys and continue without the file. Only the command line decides whether a build runs.

#### Scenario: Repository asks for a build
- **WHEN** the repository's `fossid-settings.toml` sets `da_resolver_install = 1` and `--install` is not passed
- **THEN** the file is not passed, a warning names the key, and no build runs

### Requirement: Report issues
After a successful Toolbox run, CE SHALL read the packages, scopes and issues in `analyzer-result.json`. An issue kind that CE does not know MUST be kept and logged with its own message. A report without an issues list MUST be accepted. CE MUST NOT change the report before it is imported.

#### Scenario: Unknown issue kind
- **WHEN** the report has an issue of a kind that CE does not know
- **THEN** its message is kept and written to the log

#### Scenario: Issues turned off
- **WHEN** Toolbox ran with `da_include_errors_in_report = 0`
- **THEN** the package and scope counts are printed, the coverage report says that Toolbox issues were not available, and the run continues
