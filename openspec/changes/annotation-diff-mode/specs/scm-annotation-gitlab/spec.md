# Spec Delta

## ADDED Requirements

### Requirement: GitLab change base
The GitLab annotator SHALL treat a run as a change request when `CI_PIPELINE_SOURCE` is `merge_request_event`. Its base MUST be `HEAD^1` in a merged results pipeline and `CI_MERGE_REQUEST_DIFF_BASE_SHA` otherwise.

#### Scenario: GitLab merge request pipeline
- **WHEN** `CI_PIPELINE_SOURCE` is `merge_request_event` in a pipeline that is not merged results
- **THEN** the changed files are those between `CI_MERGE_REQUEST_DIFF_BASE_SHA` and `HEAD`
