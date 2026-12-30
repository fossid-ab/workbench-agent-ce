# Spec Delta

## ADDED Requirements

### Requirement: GitLab annotate target
`--annotate` SHALL accept `gitlab`, which runs the GitLab annotator whether or not GitLab CI is detected, writing to `--annotation-file-path` when given.

#### Scenario: Bare flag in GitLab CI
- **WHEN** `--annotate` is given without a value and `GITLAB_CI` is `true`
- **THEN** the GitLab annotator writes `fossid-code-quality.json`

#### Scenario: Output path
- **WHEN** `--annotate gitlab --annotation-file-path cq.json` is given
- **THEN** the Code Quality report is written to `cq.json`
