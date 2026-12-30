# scm-annotation-sarif Specification

## Purpose
Write findings with a file as SARIF for code scanning, for `--annotate sarif` and for the GitHub annotator. Callers MUST follow `scm-annotations`. This is the collaboration surface for `services/annotators/sarif.py`.

## Requirements

### Requirement: GitHub SARIF
In `detailed` mode, the GitHub annotator SHALL also write SARIF 2.1.0 to `--annotation-file-path`, default `fossid-gate-results.sarif`: one result per finding with a location, with its rule, level `error`, risk as a property, file relative to `%SRCROOT%`, lines, and the finding's `id` as a partial fingerprint. Whole-scan findings MUST NOT be written to it. It SHALL hold at most 25,000 results, GitHub's limit for a run, highest risk first, and the command SHALL print how many were left out.

#### Scenario: Detailed run
- **WHEN** `--annotate github --annotation-mode detailed` is given with a pending snippet and a vulnerability group that both fail the job
- **THEN** the SARIF has one result, for the snippet's file and lines, and both gates get a workflow command

### Requirement: SARIF results for dependency parts
SARIF SHALL have one result per part of a finding, at the part's location and with the part's id as fingerprint, beside those of findings with a location. Parts MUST count towards the limit on results.

#### Scenario: Two vulnerable dependencies
- **WHEN** a high severity finding has two parts
- **THEN** the SARIF has two results with rule `vulnerability/high`, each at its manifest

### Requirement: SARIF security severity
Vulnerability rules in SARIF SHALL have the `security` tag and a `security-severity` in GitHub's range for their severity. Other rules MUST NOT have either.

#### Scenario: High vulnerabilities and pending files
- **WHEN** the SARIF has the rules `vulnerability/high` and `pending-identification/file`
- **THEN** only `vulnerability/high` has a `security-severity`, between 7 and 9
