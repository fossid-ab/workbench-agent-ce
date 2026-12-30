# Spec Delta

## ADDED Requirements

### Requirement: Dependency parts
A finding that groups dependencies SHALL have in `parts` one entry per dependency whose manifest is known: a stable id, the component, a summary, action and message, and the manifest's location. Every other finding's `parts` MUST be empty. A part SHALL be at the line that names the direct dependency, or line 1 when none does, and its summary SHALL name the direct dependency when that is another one. The finding itself MUST still cover every dependency.

#### Scenario: Transitive dependency
- **WHEN** a vulnerable dependency comes with `tap`, which `package.json` lists on line 42
- **THEN** its part is at `package.json` line 42 and says that `tap` brings it in

### Requirement: Manifests are never guessed
The manifest MUST be one that Workbench reports, or one in the checkout that declares the project's name. When there is none, the dependency MUST have no part. A path outside the checkout MUST NOT be used or read.

#### Scenario: Another repository's checkout
- **WHEN** `evaluate-gates` runs in a checkout whose manifests declare other projects
- **THEN** the dependencies have no parts

### Requirement: Dependency list only for failing gates
The dependency list SHALL be fetched for vulnerabilities only in `detailed` mode when that gate fails. If it cannot be fetched, the command MUST warn and report the findings without parts.

#### Scenario: Dependencies cannot be listed
- **WHEN** the vulnerabilities gate fails and the dependency list returns an error
- **THEN** its findings are reported with empty `parts` and the command prints a warning
