# Spec Delta

## ADDED Requirements

### Requirement: Workbench calls for a baseline
With `--baseline-scan`, the command SHALL also read the baseline scan, and the lists behind the gates in either scan that the comparison needs, in every mode. It MUST wait until the baseline scan is idle, as for the evaluated scan, and MUST NOT write to it.

#### Scenario: Summary mode with a baseline
- **WHEN** `--annotate --baseline-scan main` is given without `--annotation-mode`
- **THEN** the command lists the policy warnings of both scans, and shows the gate notes only
