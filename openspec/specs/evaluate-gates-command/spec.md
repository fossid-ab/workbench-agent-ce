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

### Requirement: Pending-file gate
The command SHALL count pending identification files. With `--fail-on-pending`, a count above zero or an API/network error MUST fail the gate. Without that flag, pending files or a check error MUST keep the gate passing while still reporting the count or error.

#### Scenario: Pending files fail the build
- **WHEN** pending files exist and `--fail-on-pending` is set
- **THEN** the pending gate fails and the overall result is false

#### Scenario: Pending files are informational
- **WHEN** pending files exist and `--fail-on-pending` is absent
- **THEN** the pending gate passes and the summary still shows the count

### Requirement: Policy gate
The command SHALL read `policy_warnings_total` from either the nested `data` object or the top-level payload, falling back to `total`. A response without a count MUST be a failed read, never zero. With `--fail-on-policy`, a positive count or a failed read MUST fail the gate. Without that flag, warnings or failed reads MUST keep the gate passing.

#### Scenario: Policy warnings fail the build
- **WHEN** the warning count is positive and `--fail-on-policy` is set
- **THEN** the policy gate fails

#### Scenario: No count in the response
- **WHEN** Workbench answers without a policy warning count and `--fail-on-policy` is set
- **THEN** the policy gate fails and the summary shows the check as failed

### Requirement: Vulnerability gate
The command SHALL count vulnerabilities as `critical`, `high`, `medium`, `low`, or `other`, in that severity order. `--fail-on-vuln-severity` MUST fail the gate when any vulnerability at the named severity or higher has a count above zero. A missing, null or unrecognized severity MUST count as `other`, and `other` MUST NOT satisfy a severity threshold. Without the flag, any vulnerability count MUST leave the gate passing. An API/network error MUST fail the gate only when the severity flag is set. The summary SHALL give the components with vulnerabilities by their worst severity, and the number of CVEs VEX suppressed.

By default, a vulnerability whose scan-level VEX state (`vuln_exp_status`, compared lower-cased and trimmed) is `not_affected`, `false_positive`, `resolved`, `resolved_with_pedigree` or `fixed` MUST NOT be counted. Any other state, including `exploitable` whatever its response, or no VEX, MUST be counted. The command SHALL report how many vulnerabilities VEX suppressed, by state. With `--ignore-vex`, VEX MUST NOT change the counts.

#### Scenario: High threshold
- **WHEN** a critical vulnerability exists and the threshold is `high`
- **THEN** the vulnerability gate fails

#### Scenario: Below threshold
- **WHEN** only low vulnerabilities exist and the threshold is `high`
- **THEN** the vulnerability gate passes

#### Scenario: Unscored vulnerability
- **WHEN** a vulnerability row has a null severity
- **THEN** it counts as `other` and the command does not fail with an error

#### Scenario: VEX not_affected suppresses a critical
- **WHEN** the only critical vulnerability has VEX state `not_affected` and the threshold is `high`
- **THEN** the vulnerability gate passes and the output reports one vulnerability suppressed by VEX

#### Scenario: Exploitable is still counted
- **WHEN** a critical vulnerability has VEX state `exploitable` with response `will_not_fix` and the threshold is `high`
- **THEN** the vulnerability gate fails

#### Scenario: Opting out with --ignore-vex
- **WHEN** the only critical vulnerability has VEX state `resolved`, the threshold is `high`, and `--ignore-vex` is set
- **THEN** the vulnerability gate fails

#### Scenario: Workbench returns no VEX fields
- **WHEN** no row has `vuln_exp_status`
- **THEN** every row is counted

### Requirement: Overall result and next steps
The handler SHALL return true only when all four gates pass. The gates SHALL be read at once and reported in gate order. The command MUST print one block per gate, from the gate results: whether it fails the job, passes, could not be checked or is not supported, then the gate's summary, in the annotations' words. The block MUST NOT repeat what to do in Workbench, which Next Steps covers; a gate that could not be read or is not supported SHALL say what to do about it. A gate that could not be read MUST NOT show as passing or as nothing found. When a gate fails, the command SHALL then list what fails the job, up to 20 findings, and how many more there are; this MUST make no Workbench call beyond the gates' own unless `--annotation-mode detailed` is given.

The command SHALL then print one Next Steps section, after the gates and what fails the job, listing each Workbench page once, in gate order. When gates fail, it MUST list the pages of those gates and of what fails them. When none fails, it SHALL list the pages of gates that found something to do. With nothing to do, it MUST print no Next Steps. It MUST request Workbench links once, and a link lookup failure MUST be ignored.

#### Scenario: Only pending files need action
- **WHEN** pending files exist and fail the job, the policy, vulnerability and approvals gates pass, and links are available
- **THEN** Next Steps lists the pending files page and no other

#### Scenario: A gate that cannot be read
- **WHEN** reading pending files returns an API error and `--fail-on-pending` is not set
- **THEN** the gate passes and its block says it could not be checked, without a pass mark

#### Scenario: Gates read at once
- **WHEN** the command reads the gates
- **THEN** each gate's read starts without waiting for the others, and the blocks still come in gate order

### Requirement: Component approvals gate
The command SHALL read the project approval status of the scan's components: its identified components and its dependencies included in reports. Components only other scans of the project contain MUST NOT be counted. A missing status MUST count as `not_requested`. The command SHALL print the count for `approved`, `pending`, `rejected` and `not_requested`. A scan component missing from the project's component list MUST NOT be counted, and the command SHALL warn how many there are.

#### Scenario: Informational by default
- **WHEN** the scan has rejected components and `--fail-on-approval-status` is not set
- **THEN** the approvals gate passes and the output shows the count for each status

#### Scenario: Other scans' components
- **WHEN** a rejected component belongs only to another scan of the same project and `--fail-on-approval-status rejected` is set
- **THEN** the approvals gate passes

### Requirement: Approval status threshold
`--fail-on-approval-status` SHALL take a comma-separated list of `pending`, `rejected` and `not_requested`; any other value, including `approved`, MUST be a usage error. The approvals gate MUST fail when any component of the scan has a listed status, and what fails the job SHALL name each rejected component with its reason, and the components of each other listed status. Without the flag the gate MUST pass.

#### Scenario: Failing status
- **WHEN** a component of the scan is `rejected` and `--fail-on-approval-status pending,rejected` is set
- **THEN** the approvals gate fails, the overall result is false, and the component is named

#### Scenario: Approved is not a gate status
- **WHEN** `--fail-on-approval-status approved` is given
- **THEN** the command exits with a usage error

### Requirement: Requesting approvals
With `--request-approvals`, the command SHALL request project approval for the scan's components that have none before it reads their statuses. A failed request MUST NOT stop the gate; the command SHALL warn and read the statuses as they are. Without the flag, the command SHALL note how many components have no approval request and name `--request-approvals`.

#### Scenario: Requesting approvals first
- **WHEN** `--request-approvals` is set
- **THEN** the command requests approvals for the scan before it reads the approval statuses

#### Scenario: Request fails
- **WHEN** `--request-approvals` is set and the request returns an API error
- **THEN** the command warns and still evaluates the approvals gate

### Requirement: Approvals gate availability and errors
The approvals gate requires Workbench 2026.3.0 or later. On an older server it MUST NOT call Workbench for approvals, SHALL print that the gate is not supported, and MUST fail only when `--fail-on-approval-status` is set. An API or network error reading approvals MUST fail the gate only when that flag is set, and the summary MUST show the check as failed, not as passing.

#### Scenario: Workbench before 2026.3.0
- **WHEN** the server is older than 2026.3.0 and `--fail-on-approval-status` is set
- **THEN** the approvals gate fails with a notice that it is not supported

#### Scenario: Approvals cannot be read
- **WHEN** reading approvals returns a permission error and `--fail-on-approval-status` is not set
- **THEN** the approvals gate passes and the summary shows the check as failed

### Requirement: Approval next steps
When the approvals gate fails, Next Steps SHALL link to the project's Components tab when components wait for a decision, and to the project's scan list, where approval is requested, when components without an approval request fail the job. Without `--request-approvals`, the command SHALL note how many components have no approval request and name `--request-approvals`. Project links MUST be omitted when the scan's project id is unknown.

#### Scenario: Components without an approval request
- **WHEN** components have no approval request and `--request-approvals` is not set
- **THEN** the command notes how many and suggests re-running with `--request-approvals`

#### Scenario: Rejected components
- **WHEN** the approvals gate fails on `rejected`
- **THEN** Next Steps links to the project's Components tab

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

### Requirement: Output never changes the gate result
Failing to write the gate results JSON MUST print a warning and MUST NOT change the command's return value.

#### Scenario: Unwritable results path
- **WHEN** the gates pass and `--annotate json --annotation-file-path` names a path that cannot be written
- **THEN** the command warns and returns true

### Requirement: Opt-in annotation
`--annotate` SHALL take an optional target: `auto` or a registered annotator's name; given without a value it MUST mean `auto`. Any other value MUST be a usage error. Without `--annotate`, the command MUST NOT run an annotator. A target SHALL write only its own output.

#### Scenario: Bare flag
- **WHEN** `--annotate` is given without a value and `GITHUB_ACTIONS` is `true`
- **THEN** the GitHub annotator runs

#### Scenario: No JSON unless asked for
- **WHEN** `--annotate github` is given
- **THEN** no gate results JSON is written

#### Scenario: Unknown target
- **WHEN** `--annotate jira` is given
- **THEN** argument parsing fails with exit code 2

### Requirement: Annotator output path
`--annotation-file-path PATH` SHALL set the output file of an annotator that writes one in the chosen mode, instead of its default path. It MUST be a usage error without `--annotate`. An annotator that writes no file in that mode MUST ignore it.

#### Scenario: Path without annotate
- **WHEN** `--annotation-file-path out.json` is given without `--annotate`
- **THEN** the command exits with code 2

### Requirement: Annotation mode
`--annotation-mode` SHALL take `summary` or `detailed`, default `summary`, and MUST be a usage error without `--annotate`. `summary` mode MUST make no Workbench calls beyond the gates' own. `detailed` mode SHALL add the findings that fail the job, and MUST make extra Workbench calls only for gates that fail. An annotator without the mode SHALL use its first mode, deciding the lookups, and print a warning when the mode was given.

#### Scenario: Default summary mode
- **WHEN** `--annotate github` is given with pending files and `--fail-on-pending`
- **THEN** no top match is looked up

#### Scenario: Gate that cannot fail the job
- **WHEN** files are pending, `--fail-on-pending` is not set, and `--annotate --annotation-mode detailed` is given
- **THEN** no top match is looked up and no pending file is listed

#### Scenario: Mode without annotate
- **WHEN** `--annotation-mode detailed` is given without `--annotate`
- **THEN** the command exits with code 2

#### Scenario: Mode the annotator lacks
- **WHEN** an annotator supports only `summary` and `--annotation-mode detailed` is given
- **THEN** it runs in `summary` mode after a warning

### Requirement: Annotation never changes the gate result
`auto` detecting no supported CI, or an annotator error, MUST print a warning naming what was skipped and MUST NOT change the command's return value.

#### Scenario: No CI detected
- **WHEN** `--annotate` is given, the gates pass, and no supported CI is detected
- **THEN** the command warns that no annotator ran and returns true

#### Scenario: Unwritable results path
- **WHEN** `--annotate json --annotation-file-path` names a path that cannot be written
- **THEN** the command warns and returns the gates' result

### Requirement: GitHub annotate target
`--annotate` SHALL accept `github`, which runs the GitHub annotator whether or not GitHub Actions is detected.

#### Scenario: Named GitHub target
- **WHEN** `--annotate github` is given outside GitHub Actions
- **THEN** the GitHub annotator prints its workflow commands

### Requirement: File targets
`--annotate` SHALL accept `json` and `sarif`, which write a file whether or not a CI is detected; `auto` MUST NOT select them. `json` SHALL write the gate results JSON to `--annotation-file-path`, default `fossid-gate-results.json`, with findings in `detailed` mode only. `sarif` SHALL write SARIF to `--annotation-file-path`, default `fossid-gate-results.sarif`, and support only `detailed`.

#### Scenario: Summary JSON
- **WHEN** `--annotate json` is given with a pending file and `--fail-on-pending`
- **THEN** `fossid-gate-results.json` holds the pending files gate with its count and an empty findings list

#### Scenario: Detailed JSON
- **WHEN** `--annotation-mode detailed` is added
- **THEN** it also holds the file's finding with its top match

#### Scenario: SARIF alone
- **WHEN** `--annotate sarif` is given without `--annotation-mode`
- **THEN** `fossid-gate-results.sarif` is written in `detailed` mode without a warning, and no JSON is written

### Requirement: GitLab annotate target
`--annotate` SHALL accept `gitlab`, which runs the GitLab annotator whether or not GitLab CI is detected, writing to `--annotation-file-path` when given.

#### Scenario: Bare flag in GitLab CI
- **WHEN** `--annotate` is given without a value and `GITLAB_CI` is `true`
- **THEN** the GitLab annotator writes `fossid-code-quality.json`

#### Scenario: Output path
- **WHEN** `--annotate gitlab --annotation-file-path cq.json` is given
- **THEN** the Code Quality report is written to `cq.json`

### Requirement: No gate can fail the job
When details are asked for, by `--annotation-mode detailed` or a target that has only details, and no `--fail-on-*` option is given, the command SHALL print that there are no details because no gate can fail the job, and SHALL still run the annotator.

#### Scenario: Detailed without fail options
- **WHEN** `--annotate gitlab --annotation-mode detailed` is given without any `--fail-on-*` option
- **THEN** the command prints the notice and the report holds the gate notes only

### Requirement: Details never cost the summary
When building or fetching details fails, the command MUST print a warning, MUST annotate as in `summary` mode, and MUST NOT change its return value. It MUST NOT write a SARIF file then, since code scanning would take one without results to mean that everything is fixed.

#### Scenario: Unexpected error in a finding
- **WHEN** building a vulnerability finding raises an error in `detailed` mode
- **THEN** the command warns and the GitHub annotator still prints one workflow command per gate note
