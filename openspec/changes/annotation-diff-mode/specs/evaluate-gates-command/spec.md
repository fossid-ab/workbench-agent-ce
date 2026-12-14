# Spec Delta

## ADDED Requirements

### Requirement: Annotation mode option
`--annotation-mode` SHALL take `all` or `diff` and default to `all`. `--diff-base REF` SHALL set the base for `diff`. `--annotation-mode` without `--annotate`, or `--diff-base` without `--annotation-mode diff`, MUST be a usage error. The annotation mode MUST NOT change gate results, the return value, or which findings the gate results JSON holds.

#### Scenario: Diff mode does not change gates
- **WHEN** a file outside the merge request is pending, `--fail-on-pending` is set, and `--annotate --annotation-mode diff` is given
- **THEN** the command returns false and the gate results JSON holds that file's finding

#### Scenario: Diff base without diff mode
- **WHEN** `--annotate --diff-base main` is given without `--annotation-mode diff`
- **THEN** the command exits with code 2
