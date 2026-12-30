# evaluate-gates-command Specification

## Purpose
Evaluate pending-file, license-policy, vulnerability, and component-approval gates for an existing scan and return whether all gates passed. This is the collaboration surface for `handlers/evaluate_gates.py`.

## Requirements

### Requirement: Read-only gate setup
`evaluate-gates` MUST follow `target-resolution-and-scan-reuse` with creation disabled, `preflight-and-status-waiting`, and `handler-errors-and-redaction`. Pre-flight MUST wait until KB scan and dependency analysis are idle. A pre-flight failure returns false, as required by the pre-flight capability, without running gate checks. The command MUST NOT write to Workbench unless `--request-approvals` is set.

#### Scenario: Existing scan is ready
- **WHEN** the scan exists and its pre-flight check completes
- **THEN** the command evaluates all four gates and does not create a project or scan

#### Scenario: Pre-flight wait fails
- **WHEN** the shared read pre-flight wait times out, raises an API or network error, or finds that the KB scan or dependency analysis failed or was cancelled
- **THEN** the command returns false and does not evaluate pending files, policy, vulnerabilities, or component approvals

#### Scenario: No approval requests by default
- **WHEN** the command runs without `--request-approvals`
- **THEN** it does not request component approvals

### Requirement: Shared gate behavior
`evaluate-gates` MUST evaluate the gates of `gate-pending`, `gate-policy`, `gate-vulnerabilities` and `gate-approvals`, in that order, follow `gate-results`, and with `--annotate` also `scm-annotations`. A gate whose `--fail-on-*` option is not given MUST pass.

#### Scenario: No fail options
- **WHEN** every gate finds something and no `--fail-on-*` option is given
- **THEN** the command reports what was found and returns true

### Requirement: Overall result
The handler SHALL return true only when all four gates pass. The gates SHALL be read at once and reported in gate order.

#### Scenario: Gates read at once
- **WHEN** the command reads the gates
- **THEN** each gate's read starts without waiting for the others, and the blocks still come in gate order

### Requirement: Console summary
The command MUST print one block per gate, from the gate results: whether it fails the job, passes, could not be checked, was not checked or is not supported, then the gate's summary, in the annotations' words. The block MUST NOT repeat what to do in Workbench, which Next Steps covers; a gate that could not be read or is not supported SHALL say what to do about it. A gate that could not be read MUST NOT show as passing or as nothing found.

#### Scenario: A gate that cannot be read
- **WHEN** reading pending files returns an API error and `--fail-on-pending` is not set
- **THEN** the gate passes and its block says it could not be checked, without a pass mark

### Requirement: What fails the job
When a gate fails, the command SHALL then list what fails the job, up to 20 findings, and how many more there are; this MUST make no Workbench call beyond the gates' own unless `--annotation-mode detailed` is given.

#### Scenario: Many findings
- **WHEN** 25 pending files fail the job in `detailed` mode
- **THEN** 20 are listed, and the output says that there are 5 more

### Requirement: Next steps
The command SHALL then print one Next Steps section, after the gates and what fails the job, listing each Workbench page once, in gate order. When gates fail, it MUST list the pages of those gates and of what fails them. When none fails, it SHALL list the pages of gates that found something to do. With nothing to do, it MUST print no Next Steps. It MUST request Workbench links once, and a link lookup failure MUST be ignored.

#### Scenario: Only pending files need action
- **WHEN** pending files exist and fail the job, the policy, vulnerability and approvals gates pass, and links are available
- **THEN** Next Steps lists the pending files page and no other

### Requirement: Gate results output
With `--annotate json`, the command SHALL write the gate results JSON defined by `gate-results` after the console summary, whether the gates pass or fail. A pre-flight failure MUST NOT write gate results. The command SHALL build the gate results on every run, for the console, without Workbench calls beyond the gates' own; without `--annotate` it MUST NOT write them. The console summary and the return value MUST be the same with or without `--annotate` in `summary` mode.

#### Scenario: Gates fail and results are saved
- **WHEN** a file is pending, `--fail-on-pending` is set, and `--annotate json --annotation-file-path out.json` is given
- **THEN** the command returns false and writes `out.json`

#### Scenario: Pre-flight fails
- **WHEN** the pre-flight wait fails and `--annotate json` is given
- **THEN** the command returns false and writes no file

#### Scenario: No output option
- **WHEN** `--annotate` is not given
- **THEN** the command makes no Workbench calls beyond the gates' own and writes no file

### Requirement: Scans that never ran
Running only a KB scan or only a dependency analysis is a normal choice: it MUST NOT fail the job, whatever `--fail-on-*` options are given. The command MUST NOT report a gate as passing or as nothing found when nothing it covers was ever scanned. Pending files come from the KB scan only; the other gates cover both. A gate of which one part was scanned keeps its result, and the console SHALL say which part was checked. An imported SBOM or dependency report counts as a dependency analysis.

#### Scenario: Dependency analysis only
- **WHEN** only dependency analysis has run, and no gate has its option
- **THEN** the command returns true, pending files show as not checked, and the other gates say that only dependencies were checked

#### Scenario: Fail option without a KB scan
- **WHEN** only dependency analysis has run, and `--fail-on-pending` is given
- **THEN** the command returns true and warns to run a KB scan to use this gate
