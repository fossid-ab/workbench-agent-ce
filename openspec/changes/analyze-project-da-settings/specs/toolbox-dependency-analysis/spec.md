# Spec Delta

## ADDED Requirements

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
