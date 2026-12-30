## Why

Code scanning takes an alert that a new SARIF file leaves out as fixed. When Workbench could not be read, `evaluate-gates` still wrote the file, without the results of that gate, so a short outage could close real alerts.

## What Changes

- No SARIF is written when a gate that can fail the job could not be read, by `--annotate sarif` and by the GitHub annotator. The output says so and names the gate.
- The gate result, the exit code, the workflow commands and the step summary do not change.

## Impact

- Spec: `scm-annotation-sarif`.
- A workflow that uploads the file must allow for it to be missing, as the examples do.

## Non-goals

- Lists that cannot be read while the gate itself can: the files with policy warnings, and the dependencies.
- Removing a file that an earlier run left at the same path.
