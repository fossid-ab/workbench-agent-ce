# Proposal

## Why

Code scanning shows only results at a file, so vulnerable dependencies and dependencies with policy warnings never reached it. Vulnerabilities had no severity there either. And only main's scan uploaded to it: the pull request examples, which people copy, did not.

## What Changes

- **Dependencies get a place.** A finding that groups dependencies gains `parts`: one per dependency whose manifest is known, at the line of the direct dependency that brings it in.
- **SARIF has a result per part.** Workflow commands, the step summary, GitLab and the console keep the groups.
- **Vulnerability rules have a `security-severity`**, so GitHub ranks them critical to low. License and review rules have none: they are not security problems.
- **Both pull request examples upload to code scanning.**

`parts` is an added field; `schema_version` stays `1`.

## Capabilities

### Modified Capabilities

- `gate-results`: `parts`.
- `scm-annotations`: SARIF results for parts, and severity.

## Impact

- New: `services/gates/manifests.py`.
- Changed: the policy and vulnerabilities gates, `model`, the schema, `annotators/sarif.py`, the pull request workflows.
- One more Workbench call, in `detailed` mode, when the vulnerabilities gate fails: the dependency list.
