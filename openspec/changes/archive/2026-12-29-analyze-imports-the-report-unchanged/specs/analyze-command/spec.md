## MODIFIED Requirements

### Requirement: Dependency scopes
Which scopes are reported, such as development, test and build dependencies, SHALL be decided by FDA's settings only: `fossid.conf`, the project's Dependency Analysis settings in Workbench, and `fossid-settings.toml` in the project, where later ones win. `analyze` MUST NOT have its own option for it, and MUST import the scopes that Toolbox reports.

#### Scenario: Default
- **WHEN** Maven resolves the project and no setting turns on test dependencies
- **THEN** packages used only by tests are not in the imported report

#### Scenario: Project setting in Workbench
- **WHEN** Maven resolves the project, and it turns on test dependencies for Java in Workbench
- **THEN** the packages that only Java tests use are in the imported report

### Requirement: Known gaps
These SHALL be gaps: manifests and installed packages that `analyze-languages` and `analyze-javascript` name as not analyzed, manifests outside the build that could not be checked, a build that failed or was not run, a dependency that could not be resolved, a failed KB request, and any other issue that Toolbox marks as an error. When Toolbox reports no issues list, that MUST be a gap too. Failed KB requests MUST be one entry with the count and the error.

#### Scenario: Knowledge Base refuses the login
- **WHEN** 46 KB requests failed with 401
- **THEN** the report has one gap that names the count, the error, Toolbox's access to dependency data, and that a saved Toolbox login is used before the token in `fossid.conf`

#### Scenario: Second build fails
- **WHEN** Maven succeeds and the Gradle build next to it fails
- **THEN** the run continues, and a gap says that the Gradle manifests were read instead and why

#### Scenario: Manifests of the build that succeeded
- **WHEN** Maven succeeds, Gradle fails, and `vendor/lib` has a `pom.xml`
- **THEN** the `pom.xml` is not a gap, because Maven reads its own modules

#### Scenario: Unknown error
- **WHEN** the report has an error of a kind that CE does not know
- **THEN** it is listed with Toolbox's own message
