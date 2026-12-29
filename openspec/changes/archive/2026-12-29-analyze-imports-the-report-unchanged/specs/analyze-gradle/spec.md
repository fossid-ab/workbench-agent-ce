## ADDED Requirements

### Requirement: Gradle configurations
`analyze` SHALL import every configuration of a Gradle build that Toolbox reports, also those for tests and annotation processors. It MUST show them by name in the dependency result.

#### Scenario: Test library
- **WHEN** Gradle resolves the project and only `testImplementation` has `junit`
- **THEN** `junit` is imported, and `testRuntimeClasspath` is among the scopes shown

## REMOVED Requirements

### Requirement: Gradle configurations that do not ship
**Reason**: FDA decides which dependencies are reported.
**Migration**: None. Scope settings apply when the manifests are read, as with `--buildless`.
