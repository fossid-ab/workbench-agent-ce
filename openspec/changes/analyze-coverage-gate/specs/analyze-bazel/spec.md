# Spec Delta

## ADDED Requirements

### Requirement: Target in the coverage report
The coverage report MUST name the Bazel target next to the number of scanned files.

#### Scenario: Files outside the target
- **WHEN** the workspace has files that `//myapp:app` does not use
- **THEN** the report says that the scanned files were listed by `//myapp:app`
