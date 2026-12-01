# toolbox-dependency-analysis Specification

## Purpose
Run FossID Toolbox dependency analysis for managed dependencies and leave behind the report that `analyze` imports into Workbench. Callers MUST follow `toolbox-runtime` before invoking Toolbox.

## Requirements

### Requirement: Dependency-analysis modes
`analyze` SHALL use `run_da_pipeline` by default and `run_da_manifest_scan` when `--buildless` is set. Pipeline mode MUST emit the first-party source sidecar only for a sidecar strategy when a KB scan will run. Both modes MUST honor `--fossid-conf-path` and `--da-timeout`, whose default is 3600 seconds. Success MUST produce `analyzer-result.json` under a temporary Toolbox output directory.

#### Scenario: Buildless analysis
- **WHEN** `analyze` is invoked with `--buildless`
- **THEN** Toolbox scans manifests instead of running the build pipeline

#### Scenario: Sidecar emission
- **WHEN** pipeline mode runs for a sidecar ecosystem and a KB scan will follow
- **THEN** Toolbox is asked to emit the first-party source sidecar

#### Scenario: Dependency-analysis-only skips sidecar emit
- **WHEN** `analyze --dependency-analysis-only` runs pipeline mode
- **THEN** Toolbox is not asked to emit the first-party source sidecar

### Requirement: Toolbox output cleanup
`analyze` SHALL remove the Toolbox output directory after the command finishes, including when a later step fails. Cleanup MUST NOT delete the user-supplied project path.

#### Scenario: Import fails after Toolbox succeeds
- **WHEN** dependency-analysis import raises after Toolbox wrote its output
- **THEN** the Toolbox output directory is still removed

### Requirement: Project FDA settings file
When the analyzed path is a directory with a `fossid-settings.toml` at its root, both dependency-analysis modes SHALL pass that file to Toolbox with `da -s <absolute path>`, print a one-line notice that a local FDA settings file was applied, and log the file path at debug level. Only the root SHALL be checked. A file that sets `da_host`, `da_artifactory_*`, `da_nexus_*` or `da_private_repo_*` at any depth (plain, dotted or inline-table keys), or that is not readable TOML, MUST NOT be passed; the agent SHALL log a warning and continue without it.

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
Before the Toolbox DA run, `analyze` SHALL look up the target project without creating it and read its settings with `projects.get_fda_settings`. When the project has saved settings, both dependency-analysis modes SHALL pass them in a temporary file with `da --project-settings <path>`, ahead of any `-s` file, and SHALL delete the file after the command. Masked secret values MUST NOT be written; the agent SHALL warn and name the skipped keys. A missing project, no saved settings, an API error or a Toolbox without `--project-settings` MUST NOT fail the run.

#### Scenario: Project with saved settings
- **WHEN** the target project has saved DA settings and Toolbox supports `--project-settings`
- **THEN** Toolbox is invoked with `da --project-settings <file>` and the file holds only the overridden values

#### Scenario: Repository settings file present
- **WHEN** the project has saved settings and the analyzed directory has a root `fossid-settings.toml`
- **THEN** `--project-settings` comes before `-s` on the Toolbox command line

#### Scenario: Project does not exist yet
- **WHEN** `analyze` targets a project that does not exist
- **THEN** no settings are fetched and Toolbox runs without `--project-settings`

#### Scenario: Toolbox without project settings
- **WHEN** the project has saved settings but `fossid-toolbox da --help` does not list `--project-settings`
- **THEN** the agent warns and runs Toolbox without them
