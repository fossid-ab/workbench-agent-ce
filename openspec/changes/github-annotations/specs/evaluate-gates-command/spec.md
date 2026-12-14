# Spec Delta

## ADDED Requirements

### Requirement: GitHub annotate target
`--annotate` SHALL accept `github`, which runs the GitHub annotator whether or not GitHub Actions is detected.

#### Scenario: Named GitHub target
- **WHEN** `--annotate github` is given outside GitHub Actions
- **THEN** the GitHub annotator prints its workflow commands
