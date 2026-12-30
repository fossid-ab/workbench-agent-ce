# handler-errors-and-redaction Specification

## Purpose
Give every command handler one error path and exit-code policy, and keep credentials out of the debug log.

## Requirements

### Requirement: Handler return and exception contract
Each handler SHALL return true for success. `evaluate-gates` MUST return false when a gate fails or the scan cannot be checked, `scan`, `scan-git`, `blind-scan` and `analyze` when the scan workflow returns false, and `download-reports` when every requested report fails. The handler wrapper MUST log exceptions, wrap unexpected exceptions as `WorkbenchAgentError`, and re-raise them. Handlers MUST NOT print the shared error panel themselves.

#### Scenario: Unexpected handler exception
- **WHEN** a wrapped handler raises `RuntimeError`
- **THEN** the wrapper logs it and re-raises `WorkbenchAgentError` for `main` to present

### Requirement: Process exit codes
`main` SHALL exit 0 when a handler returns true. It MUST exit 1 when a handler returns false, and print that the agent finished with errors, or for `evaluate-gates` the gates-failed message. Validation, configuration, and authentication errors MUST exit 2. Other handled command errors MUST exit 1. A non-gates success MUST print the generic success line. Gates success MUST print the gates-passed line.

#### Scenario: Gates fail
- **WHEN** `evaluate-gates` returns false
- **THEN** the process exits 1 and prints `Gates FAILED`

#### Scenario: Scan did not finish
- **WHEN** `scan` returns false because the KB scan was cancelled
- **THEN** the process exits 1 and prints `Workbench Agent finished with errors.`

#### Scenario: Invalid CLI input
- **WHEN** parsing or validation raises `ValidationError`
- **THEN** the process exits 2 and prints the formatted error

### Requirement: Interruption
On the first SIGINT or SIGTERM, the process SHALL stop the running command, remove the temporary files it created, and exit with 128 plus the signal number. A second signal MUST exit at once. A signal the parent process set to be ignored MUST stay ignored. Handlers MUST NOT turn an interruption into another error or continue after it.

#### Scenario: CI job cancelled during a scan
- **WHEN** SIGTERM arrives while `scan` waits for Workbench
- **THEN** the process exits 143 and leaves no temporary archive

#### Scenario: Second signal
- **WHEN** a second signal arrives while the first is being handled
- **THEN** the process exits at once

### Requirement: Interruption message
An interrupted command SHALL print which signal stopped it, without a traceback or the error panel. It MUST say whether the Workbench operation was asked to cancel or could not be. Otherwise, for commands that start work in Workbench, it MUST say that anything already started there keeps running.

#### Scenario: Scan interrupted
- **WHEN** SIGTERM stops `scan` while it waits for the KB scan
- **THEN** the output names SIGTERM and says Workbench was asked to cancel the scan

### Requirement: Cancelling Workbench operations
When a signal interrupts the start of, or the wait for, a KB scan, dependency analysis or SBOM import that the command started, the process SHALL make one `scans/cancel_run` request for it with a 5-second timeout. A failed request MUST be reported and MUST NOT change the exit code. The process MUST NOT cancel an operation it did not start, nor any operation with `--no-wait`.

#### Scenario: Waiting for someone else's scan
- **WHEN** a signal arrives while `scan` waits in pre-flight, or while `evaluate-gates` waits
- **THEN** no cancel request is made

#### Scenario: Cancel request fails
- **WHEN** the cancel request raises
- **THEN** the output says the operation may still be running in Workbench and the process exits with 128 plus the signal number

### Requirement: Request timeouts
JSON API requests SHALL give up after 10 seconds without a connection. Once connected, they SHALL wait 15 seconds for the start-up version check, 600 seconds when Workbench contacts a Git server before answering, 1800 seconds for actions listed as long-running, and 120 seconds otherwise.

#### Scenario: Workbench hangs at start-up
- **WHEN** Workbench accepts the connection but does not answer the version check
- **THEN** the command fails with a network error after 15 seconds

#### Scenario: Create request times out
- **WHEN** a request that changes something in Workbench gets no answer in time
- **THEN** the error says Workbench may still complete the request

### Requirement: Read-only missing-target text
`format_and_print_error` SHALL treat `show-results`, `evaluate-gates`, and `download-reports` as read-only. Project and scan not-found errors for those commands MUST say the requested target does not exist and MUST NOT suggest that the command could create it.

#### Scenario: Show-results misses a project
- **WHEN** `show-results` raises `ProjectNotFoundError`
- **THEN** the message says the project was not found and does not offer to create it

### Requirement: Credential redaction
Startup debug logging SHALL pass parsed arguments through `redact_cli_args_for_logging`. Attributes named `api_token`, `password`, or `token`, and names ending in `_token`, `_password`, `_secret`, or `_key`, MUST be replaced with `***REDACTED***`. `None` values MUST remain `None`.

#### Scenario: Token logged at debug
- **WHEN** the process starts with an API token
- **THEN** the debug argument dump contains `***REDACTED***` instead of the token

### Requirement: Sectioned terminal output
Command handlers SHALL use `print_section` for major phase headings. Section formatting MUST NOT change a command's success or failure result.

#### Scenario: Command starts
- **WHEN** any command handler begins
- **THEN** it prints a titled section naming that command
