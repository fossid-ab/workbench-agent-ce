# toolbox-dependency-analysis Specification

## Purpose
Run FossID Toolbox dependency analysis for managed dependencies and leave behind the report that `analyze` imports into Workbench. Callers MUST follow `toolbox-runtime` before invoking Toolbox.

## Requirements

### Requirement: Dependency-analysis modes
`analyze` SHALL let the build tool resolve its own build by default, and SHALL scan manifests when `--buildless` is set or a Maven or Gradle build failed. For every ecosystem except Bazel it MUST use Toolbox manager mode. Without `--ecosystem`, manifests outside the build MUST be resolved against the Knowledge Base in the same report; with `--ecosystem`, only that build is analyzed. Bazel MUST use pipeline mode, and MUST emit the first-party source sidecar only when a KB scan will run. With a Toolbox older than 1.8.14, it SHALL use pipeline mode and say that other manifests are not analyzed. All modes MUST honor `--fossid-conf-path` and `--da-timeout`, whose default is 3600 seconds. Success MUST produce `analyzer-result.json` under a temporary Toolbox output directory.

#### Scenario: Mixed repository
- **WHEN** `analyze` runs without `-e` on a Maven project with an npm frontend
- **THEN** Maven resolves its modules, the Knowledge Base resolves the frontend, and one report has both

#### Scenario: One build only
- **WHEN** `analyze -e maven` runs on the same project with Toolbox 1.8.14 or later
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

### Requirement: Toolbox output cleanup
`analyze` SHALL remove the Toolbox output directory after the command finishes, including when a later step fails. Cleanup MUST NOT delete the user-supplied project path.

#### Scenario: Import fails after Toolbox succeeds
- **WHEN** dependency-analysis import raises after Toolbox wrote its output
- **THEN** the Toolbox output directory is still removed

### Requirement: Project FDA settings file
When the analyzed path is a directory with a `fossid-settings.toml` at its root, every dependency-analysis mode SHALL pass that file to Toolbox with `da -s <absolute path>`, print a one-line notice that a local FDA settings file was applied, and log the file path at debug level. Only the root SHALL be checked. A file that sets `da_host`, `da_artifactory_*`, `da_nexus_*` or `da_private_repo_*` at any depth (plain, dotted or inline-table keys), or that is not readable TOML, MUST NOT be passed; the agent SHALL log a warning and continue without it.

#### Scenario: Settings file at the project root
- **WHEN** `analyze` runs on a directory containing `fossid-settings.toml`
- **THEN** Toolbox is invoked with `da -s <that file>`

#### Scenario: No settings file
- **WHEN** the analyzed directory has no `fossid-settings.toml` at its root
- **THEN** Toolbox is invoked without `-s`

#### Scenario: Settings file sets untrusted keys
- **WHEN** the root `fossid-settings.toml` sets `da_host` or a private-repository key
- **THEN** the file is not passed and a warning names the keys

#### Scenario: Untrusted key in a nested or dotted form
- **WHEN** the root `fossid-settings.toml` sets `dependency-analysis.da_host` as a dotted key, or a private-repository key inside an inline table
- **THEN** the file is not passed and a warning names the keys

#### Scenario: Invalid TOML
- **WHEN** the root `fossid-settings.toml` is not valid TOML
- **THEN** the file is not passed, a warning is logged, and the analysis continues

### Requirement: Workbench project DA settings
Before the Toolbox DA run, `analyze` SHALL look up the target project without creating it and read its settings with `projects.get_fda_settings`. When the project has saved settings, every dependency-analysis mode SHALL pass them in a temporary file with `da --project-settings <path>`, ahead of any `-s` file, and SHALL delete the file after the command. The file SHALL hold only the overridden values, and the setting that `analyze-javascript` needs to read `node_modules`. Masked secret values MUST NOT be written; the agent SHALL warn and name the skipped keys. A missing project, no saved settings, an API error or a Toolbox without `--project-settings` MUST NOT fail the run.

#### Scenario: Project with saved settings
- **WHEN** the target project has saved DA settings and Toolbox supports `--project-settings`
- **THEN** Toolbox is invoked with `da --project-settings <file>` and the file holds only the overridden values

#### Scenario: Repository settings file present
- **WHEN** the project has saved settings and the analyzed directory has a root `fossid-settings.toml`
- **THEN** `--project-settings` comes before `-s` on the Toolbox command line

#### Scenario: Project does not exist yet
- **WHEN** `analyze` targets a project that does not exist, and no `node_modules` has to be read
- **THEN** no settings are fetched and Toolbox runs without `--project-settings`

#### Scenario: Toolbox without project settings
- **WHEN** the project has saved settings but `fossid-toolbox da --help` does not list `--project-settings`
- **THEN** the agent warns and runs Toolbox without them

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
