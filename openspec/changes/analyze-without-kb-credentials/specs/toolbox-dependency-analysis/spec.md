# Spec Delta

## ADDED Requirements

### Requirement: Dependency analysis without KB credentials
When FossID Toolbox has no usable KB host, `analyze` SHALL NOT require KB credentials. With `--buildless` it SHALL generate a manifest snapshot locally and have Workbench complete the analysis. In pipeline mode it SHALL upload the report produced without the KB and warn when the Workbench server will not add package metadata. With KB credentials, `analyze` SHALL behave as before.

#### Scenario: Buildless without KB credentials
- **WHEN** `analyze --buildless` runs and Toolbox has no KB host
- **THEN** the agent uploads `manifest-snapshot.json` and Workbench runs the snapshot import into the scan

#### Scenario: Pipeline without KB credentials
- **WHEN** `analyze` runs in pipeline mode and Toolbox has no KB host
- **THEN** the full dependency graph is imported and package metadata is completed by Workbench

#### Scenario: Credentials present
- **WHEN** Toolbox has a usable KB host
- **THEN** `analyze` runs the full analysis locally and imports the complete report, as today
