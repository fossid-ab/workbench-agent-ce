# Spec Delta

## ADDED Requirements

### Requirement: GitHub change base
The GitHub annotator SHALL treat a run as a change request when `GITHUB_EVENT_NAME` is `pull_request` or `pull_request_target`. Its base MUST be `HEAD^1` when `HEAD` is the pull request's merge commit, and the event's `pull_request.base.sha` otherwise.

#### Scenario: GitHub pull request merge commit
- **WHEN** `GITHUB_EVENT_NAME` is `pull_request` and `HEAD` is the pull request's merge commit
- **THEN** the changed files are those between `HEAD^1` and `HEAD`

### Requirement: GitHub step summary in diff mode
In `diff` mode with a determined change, the GitHub step summary SHALL still list every finding that fails the job, with findings outside the change in their own section.

#### Scenario: Summary keeps outside findings
- **WHEN** one finding is in the change and two are outside it
- **THEN** the step summary lists all three, the two outside ones under their own heading
